using System.Runtime.Versioning;
using TeamsADBot.App.Setup;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Teams;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Hosting;

// Inactive service-side composition candidate. Construct once per process
// after independently verifying current runtime/tunnel ownership. The
// trusted local IPC handler must authenticate the administrator on every
// issue/ack call. No endpoint registration, service marker writes or AD calls.
[SupportedOSPlatform("windows")]
internal sealed class WindowsUnlockServiceActivation
{
    private readonly UnlockServiceActivation gate;
    internal WindowsUnlockServiceActivation(ServiceRegistrationPlan plan,OperationLedger ledger,
        Func<bool> serviceAndTunnelCurrent)
    {
        var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        var marker=new UnlockActivationMarker(plan.Layout.DataRoot,new ExactPaths(paths,plan));
        gate=new(ledger,marker,TimeProvider.System,p=>serviceAndTunnelCurrent()&&
            WindowsUnlockApprovalReader.IsCurrent(plan,p,serviceAndTunnelCurrent));
    }
    // Construct once per process, not per pipe connection. The policy reader
    // must return only the independently verified current protected policy.
    internal LocalUnlockManagerCommands CreateCommands(Func<UnlockPilotPolicy?> readApprovedPolicy)=>new(
        admin=>{var p=admin()?readApprovedPolicy():null;return p is null?null:gate.TryIssue(p,admin);},
        (challenge,receipt,admin)=>gate.Acknowledge(challenge,receipt,admin),gate.Revoke);
    internal UnlockServiceState State=>gate.State;
    internal UnlockServiceChallenge? TryIssue(UnlockPilotPolicy policy,Func<bool> localAdmin)=>gate.TryIssue(policy,localAdmin);
    internal bool Acknowledge(UnlockServiceChallenge challenge,string receipt,Func<bool> localAdmin)=>gate.Acknowledge(challenge,receipt,localAdmin);
    internal TeamsRuntimePolicy? Current()=>gate.Current();
    internal bool TransportAllowed()=>gate.TransportAllowed();
    internal bool ReadOnlyAllowed()=>gate.ReadOnlyAllowed();
    internal void ChildLost()=>gate.ChildLost();
    internal void Stop()=>gate.Revoke();
    private sealed class ExactPaths(WindowsConfigPathVerifier paths,ServiceRegistrationPlan plan):IProtectedPathVerifier
    {
        public bool IsApproved(string path,bool directory)=>directory?
            path==plan.Layout.DataRoot&&paths.IsApproved(path,true):
            path==plan.Layout.EmergencyMarker&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
    }
}
