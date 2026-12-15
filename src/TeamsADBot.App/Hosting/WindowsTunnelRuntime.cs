using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Runtime.Versioning;
using TeamsADBot.App.Directory;
using TeamsADBot.App.Setup;
using TeamsADBot.App.Tunnel;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Tunnel;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Hosting;

// Separate short-lived closed or approved read-only endpoint. No reset route
// or AD write. The read-only runtime independently enforces actor authorization. No automatic approval creation,
// agent acquisition, lease reset or provider spend. Missing evidence = no launch.
[SupportedOSPlatform("windows")]
internal static class WindowsTunnelRuntime
{
    internal const string ApprovalName="tunnel-pilot-approval.json";
    internal const string ReadOnlyApprovalName="read-only-tunnel-approval.json";
    internal static async Task RunAsync(InstallLayoutPlan layout,ClosedEndpointProbe probe,CancellationToken stop,WindowsReadOnlyRuntime? readOnly=null)
    {
        try
        {
            // Wait for SCM to report Running after the host's ready receipt.
            for(int n=0;n<10&&LocalPreflight.ReadServiceState()!=ObservedServiceState.Running;n++)
                await Task.Delay(TimeSpan.FromSeconds(1),stop).ConfigureAwait(false);
            if(stop.IsCancellationRequested||!WindowsDisabledServiceStartup.TryVerify(layout)||
                readOnly is not null&&!readOnly.ReadyForTunnel())return;
            var plan=WindowsLocalRoleApproval.ReadServicePlan(layout);
            if(plan is null)return;
            var role=WindowsLocalRoleApproval.Read(plan);
            if(role is null)return;
            string sid=plan.AccountSid,approvalFile=Path.Combine(layout.DataRoot,readOnly is null?ApprovalName:ReadOnlyApprovalName);
            string yaml=Path.Combine(layout.DataRoot,"ngrok.yml"),state=Path.GetDirectoryName(layout.TunnelLease)!;
            var paths=new WindowsConfigPathVerifier(layout.DataRoot,sid);
            var audit=new AuditStorageFilePolicy(sid);
            var dirs=new InstallDirectoryAcl(sid);
            bool Storage()
            {
                try
                {
                    using var impersonated=WindowsIdentity.GetCurrent(true);
                    using var identity=WindowsIdentity.GetCurrent();
                    var principal=new WindowsPrincipal(identity);
                    var serviceGroup=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
                    return impersonated is null&&identity.IsAuthenticated&&identity.User?.Value==sid&&
                        !principal.IsInRole(WindowsBuiltInRole.Administrator)&&principal.IsInRole(serviceGroup)&&
                        string.Equals(Environment.ProcessPath,layout.Executable,StringComparison.OrdinalIgnoreCase)&&
                        dirs.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead)&&audit.VerifyExisting(layout);
                }
                catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
            }
            bool Protected(string file)=>paths.IsApproved(file,false)&&WindowsLocalRoleRecordStore.ExactFileAcl(file,sid);
            if(!Storage()||!Protected(approvalFile)||!Protected(layout.Config)||!Protected(yaml)||
                !Protected(layout.EmergencyMarker))return;
            // Pin config, but never hold the STOP marker open for the tunnel
            // lifetime: the authorized emergency writer needs exclusive access.
            // Each check is a short-lived read and fails closed on contention.
            var latch=new EmergencyWriteLatch(layout.DataRoot,paths);
            bool Stopped()=>Protected(layout.EmergencyMarker)&&latch.ConfirmPersistedStop();
            using var config=new FileStream(layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(config.Length is <1 or >512*1024||!Stopped())return;
            byte[] encrypted=new byte[(int)config.Length];config.ReadExactly(encrypted);
            byte[]? plain=null;
            try
            {
                string configHash=Convert.ToHexString(SHA256.HashData(encrypted));
                plain=ProtectedConfigurationEnvelope.Decrypt(encrypted);
                FreshInstallConfiguration.Validate(plain,sid);
                using var doc=JsonDocument.Parse(plain);
                var tunnel=doc.RootElement.GetProperty("tunnel");
                string Get(string k)=>tunnel.GetProperty(k).GetString()??"";
                string agent=Get("agentPath"),origin=Get("assignedHttpsOrigin"),version=Get("agentVersion"),hash=Get("agentSha256");
                string token=Get("authToken");
                if(token.Length is <1 or >8192||token.Any(char.IsWhiteSpace)||token.Any(char.IsControl))return;
                _=FirstRunAgentPath.Select(agent,layout.ProgramRoot,layout.DataRoot);
                var agentFolder=Path.GetDirectoryName(agent)!;
                var binaryPaths=new WindowsConfigPathVerifier(agentFolder,sid);
                var input=new ExactPaths((path,directory)=>
                    directory?path==agentFolder&&binaryPaths.IsApproved(path,true)||path==layout.DataRoot&&paths.IsApproved(path,true):
                    path==agent&&binaryPaths.IsApproved(path,false)||path==yaml&&Protected(yaml));
                var leasePaths=new ExactPaths((path,directory)=>{
                    if(!dirs.VerifyDirectory(state,InstallDirectoryAccess.ServiceModify))return false;
                    if(directory)return path==state;
                    if(path!=layout.TunnelLease||(File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)return false;
                    var sd=new RawSecurityDescriptor(new FileInfo(path).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access)
                        .GetSecurityDescriptorBinaryForm(),0);
                    return audit.Matches(sd);
                });
                byte[] ReadApproval()
                {
                    if(!Protected(approvalFile))throw new UnauthorizedAccessException("TUNNEL_PILOT_PATH");
                    using var f=new FileStream(approvalFile,FileMode.Open,FileAccess.Read,FileShare.Read);
                    if(f.Length is <1 or >TunnelPilotApproval.MaximumBytes)throw new InvalidDataException("TUNNEL_PILOT_SIZE");
                    byte[] data=new byte[(int)f.Length];f.ReadExactly(data);
                    if(!Protected(approvalFile))throw new UnauthorizedAccessException("TUNNEL_PILOT_PATH");
                    return data;
                }
                byte[] approvalBytes=ReadApproval();
                var approval=TunnelPilotApproval.Parse(approvalBytes,Environment.MachineName,sid,role.InstallationReference,
                    plan.ExecutableSha256.ToUpperInvariant(),configHash,origin,agent,version,hash,DateTimeOffset.UtcNow,readOnly?.TunnelBinding);
                byte[] approvalDigest=SHA256.HashData(approvalBytes);
                bool BaseCurrent()
                {
                    try
                    {
                        return !stop.IsCancellationRequested&&Storage()&&approval.Current(DateTimeOffset.UtcNow)&&
                            (readOnly is null?!WindowsReadOnlyRevision.Footprint(layout):readOnly.RuntimeScopeCurrent())&&
                            role.SameAs(WindowsLocalRoleApproval.Read(plan))&&Protected(layout.Config)&&Protected(layout.EmergencyMarker)&&
                            Protected(yaml)&&input.IsApproved(agent,false)&&leasePaths.IsApproved(layout.TunnelLease,false)&&
                            CryptographicOperations.FixedTimeEquals(approvalDigest,SHA256.HashData(ReadApproval()));
                    }
                    catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
                }
                if(!BaseCurrent()||!Stopped())return;
                // Hold original SCM process and installed binary proof; do not
                // create a child unless current role/install evidence is valid.
                using var proof=WindowsInstalledServiceProof.Open(plan,BaseCurrent);
                bool ScopeCurrent()=>BaseCurrent()&&proof.Verify((uint)Environment.ProcessId);
                // Closed-only stays STOP-bound. The installed read-only
                // runtime owns the sole bounded, audited activation transition.
                bool Current()=>ScopeCurrent()&&(readOnly is null?Stopped():readOnly.TransportAllowed());
                if(!Current()||!WindowsAgentTrust.Verify(agent,approval.Acquisition))return;
                // Validate exact pinned binary and generated secret-free YAML
                // before consuming the single-use test approval.
                using(var verified=TunnelInputGuard.Open(approval.Acquisition.Release,approval.Origin,agent,yaml,input)){}
                var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
                int endpointProven=0;
                // Never allow read requests just because the child was started.
                // The separate proof stays false until a denied public probe and
                // its durable receipt succeed; revocation and cleanup deny reads.
                if(readOnly is not null)
                {
                    bool EndpointScope()=>Volatile.Read(ref endpointProven)==1&&ScopeCurrent()&&
                        ledger.IsCurrentReadOnlyTunnelProof(approval.ApprovalId,sid)&&Volatile.Read(ref endpointProven)==1;
                    readOnly.BindPublicGate(EndpointScope);
                    var binding=readOnly.TunnelBinding;
                    var unlockScope=new UnlockPilotScope(Environment.MachineName,sid,role.InstallationReference,
                        plan.ExecutableSha256.ToUpperInvariant(),binding.PackageSha256,approval.ApprovalId,
                        Convert.ToHexString(approvalDigest),approval.ExpiresUtc);
                    // Separate read-only observation for future activation;
                    // this does not authorize releasing STOP or dispatch.
                    readOnly.BindVerifiedTunnelScope(()=>EndpointScope()?unlockScope:null);
                }
                ledger.RecordTunnelPilot(approval.ApprovalId,sid,"PREPARED",DateTimeOffset.UtcNow,Current,readOnly is not null);
                string outcome="OUTCOME_UNKNOWN";
                try
                {
                    // SOT startup order: signed/sealed service-context RootDSE
                    // read against the exact approved writable DC first. No
                    // employee lookup, password check or LDAP modification.
                    var ad=doc.RootElement.GetProperty("activeDirectory");
                    var endpoint=new ApprovedDirectoryEndpoint(ad.GetProperty("domainControllerFqdn").GetString()!,
                        ad.GetProperty("baseDn").GetString()!,sid,true,true);
                    if(!Current())throw new UnauthorizedAccessException("TUNNEL_PILOT_REVOKED");
                    using(var ldap=KerberosConnectionFactory.OpenReadOnlySession(endpoint)){}
                    if(!Current())throw new UnauthorizedAccessException("TUNNEL_PILOT_REVOKED");
                    // Written refs were separately reviewed and scope-bound.
                    // Actual signature/PE, exact config bytes, paths, owned job
                    // and external TLS probe are also enforced by native adapters.
                    TunnelLaunchEvidence Evidence()=>new(Current(),true,true,true,true,true,true,true);
                    var factory=new WindowsNgrokFactory(approval.Acquisition.Release,approval.Origin,agent,yaml,layout.TunnelLease,
                        input,leasePaths,Evidence,()=>token,async (target,ct)=>{
                            bool passed=await probe.CheckAsync(target,Current,
                                ()=>ledger.RecordTunnelPilot(approval.ApprovalId,sid,"SUCCESS_VERIFIED",DateTimeOffset.UtcNow,Current,readOnly is not null),ct).ConfigureAwait(false);
                            Volatile.Write(ref endpointProven,passed&&Current()?1:0);
                            return passed;
                        },()=>{Volatile.Write(ref endpointProven,0);probe.InvalidateChildProof();readOnly?.TunnelChildLost();});
                    var supervisor=new TunnelSupervisor(factory,Evidence,initialGrace:TimeSpan.FromSeconds(15));
                    var result=await supervisor.RunAsync(stop).ConfigureAwait(false);
                    outcome=result switch
                    {
                        TunnelLifecycleState.Stopped=>"NO_OP",
                        TunnelLifecycleState.Blocked=>"BLOCKED",
                        TunnelLifecycleState.Exhausted=>"FAILED",
                        _=>"OUTCOME_UNKNOWN"
                    };
                }
                catch(Exception ex) when(ex is not OutOfMemoryException){outcome="OUTCOME_UNKNOWN";}
                finally
                {
                    // Shutdown/revocation does not prevent recording an outcome
                    // if the retained service-owned audit storage is still safe.
                    Volatile.Write(ref endpointProven,0);readOnly?.TunnelChildLost();
                    try{ledger.RecordTunnelPilot(approval.ApprovalId,sid,outcome,DateTimeOffset.UtcNow,Storage,readOnly is not null);}catch{}
                }
            }
            finally{CryptographicOperations.ZeroMemory(encrypted);if(plain is not null)CryptographicOperations.ZeroMemory(plain);}
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){/* closed endpoint remains unavailable; no raw exception logs */}
    }
    private sealed class ExactPaths(Func<string,bool,bool> verify):IProtectedPathVerifier
    {
        public bool IsApproved(string absolutePath,bool directory)
        {
            try{return verify(absolutePath,directory);}
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
    }
}
