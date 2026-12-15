using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Threading;
using System.Threading.Tasks;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Tunnel;

// Internal candidate factory. Runtime evidence, paths and token provider MUST
// originate from protected service configuration; no live host registration.
// Endpoint probe must use the separately approved exact-origin method and
// bounded sanitized response handling. No provider credentials sent by probe.
[SupportedOSPlatform("windows")]
internal sealed class WindowsNgrokFactory(AgentRelease release,Uri origin,string executable,string config,
    string leasePath,IProtectedPathVerifier inputPaths,IProtectedPathVerifier statePaths,
    Func<TunnelLaunchEvidence> current,Func<string> tokenProvider,
    Func<Uri,CancellationToken,Task<bool>> approvedEndpointProbe,Action? invalidateChildProof=null):IOwnedTunnelFactory
{
    public Task<IOwnedTunnel?> StartAsync(CancellationToken ct)
    {
        if(ct.IsCancellationRequested||!current().Ready)return Task.FromResult<IOwnedTunnel?>(null);
        invalidateChildProof?.Invoke();
        var lease=TunnelOwnershipLease.Acquire(leasePath,statePaths);
        bool attempted=false;
        WindowsOwnedJob? child=null;
        try
        {
            using var inputs=TunnelInputGuard.Open(release,origin,executable,config,inputPaths);
            if(ct.IsCancellationRequested||!current().Ready||InspectorListening())
            {lease.ConfirmClean();lease.Dispose();return Task.FromResult<IOwnedTunnel?>(null);}
            var spec=TunnelLaunchPolicy.BuildLaunch(executable,config,tokenProvider(),current());
            try
            {
                if(ct.IsCancellationRequested||!current().Ready)
                {lease.ConfirmClean();lease.Dispose();return Task.FromResult<IOwnedTunnel?>(null);}
                attempted=true;
                child=WindowsOwnedJob.Start(spec,ProbeAsync);
                return Task.FromResult<IOwnedTunnel?>(new LeasedChild(child,lease,invalidateChildProof));
            }
            finally{spec.Environment.Remove("NGROK_AUTHTOKEN");}
        }
        catch
        {
            // If creation has been attempted, leave durable dirty marker even
            // on a native failure. Never infer process absence from exception.
            try
            {
                if(child is not null)child.DisposeAsync().AsTask().GetAwaiter().GetResult();
                if(!attempted)lease.ConfirmClean();
            }
            finally{lease.Dispose();}
            throw;
        }
    }
    private async Task<bool> ProbeAsync(CancellationToken ct)
    {
        if(!current().Ready||InspectorListening())return false;
        bool healthy=await approvedEndpointProbe(origin,ct).ConfigureAwait(false);
        return healthy&&current().Ready&&!InspectorListening();
    }
    // Conservative: even an unrelated local listener on 4040 blocks operation.
    private static bool InspectorListening()=>IPGlobalProperties.GetIPGlobalProperties()
        .GetActiveTcpListeners().Any(ep=>ep.Port==4040);

    private sealed class LeasedChild(WindowsOwnedJob child,TunnelOwnershipLease lease,Action? invalidate):IOwnedTunnel
    {
        private int disposed;
        public Task<TunnelObservation> ObserveAsync(CancellationToken ct)=>child.ObserveAsync(ct);
        public async ValueTask DisposeAsync()
        {
            if(Interlocked.Exchange(ref disposed,1)!=0)return;
            try
            {
                invalidate?.Invoke();
                await child.DisposeAsync().ConfigureAwait(false);
                if(!child.CleanupVerified)throw new InvalidOperationException("TUNNEL_JOB_CLEANUP_UNCERTAIN");
                lease.ConfirmClean();
            }
            finally{lease.Dispose();}
        }
    }
}
