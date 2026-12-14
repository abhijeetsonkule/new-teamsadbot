using System.IO;
using System.Runtime.Versioning;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Stop-only local maintenance path, independent of Teams and ngrok.
// No SCM start/stop, credentials, reset/re-enable or public IPC method.
[SupportedOSPlatform("windows")]
internal static class WindowsEmergencyDisable
{
    internal static LocalRoleApproval Review(ServiceRegistrationPlan plan)
    {
        if(!WindowsManagerRoleBootstrap.IsElevated())throw new UnauthorizedAccessException("EMERGENCY_ADMIN_REQUIRED");
        var approval=WindowsLocalRoleApproval.Read(plan)??throw new UnauthorizedAccessException("EMERGENCY_APPROVAL_REQUIRED");
        using var identity=WindowsIdentity.GetCurrent();
        if(identity.User is null||approval.Record.Snapshot.RoleFor(identity.User.Value)!=LocalManagerRole.Administrator)
            throw new UnauthorizedAccessException("EMERGENCY_ADMIN_REQUIRED");
        return approval;
    }
    internal static EmergencyDisableResult Execute(ServiceRegistrationPlan plan,LocalRoleApproval expected)
    {
        if(!expected.SameAs(Review(plan)))throw new UnauthorizedAccessException("EMERGENCY_APPROVAL_CHANGED");
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("EMERGENCY_ADMIN_REQUIRED");
        var layout=plan.Layout;
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        var auditPolicy=new AuditStorageFilePolicy(plan.AccountSid);
        bool Basic()=>mutex.IsHeld()&&WindowsManagerRoleBootstrap.IsElevated()&&
            expected.SameAs(WindowsLocalRoleApproval.Read(plan))&&
            layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
            dirs.VerifyDirectory(layout.ProgramRoot,InstallDirectoryAccess.ServiceRead)&&
            dirs.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead)&&
            auditPolicy.VerifyExisting(layout);
        // The current written approval is scoped to both installed roots and
        // includes an independently reviewed effective-parent reference.
        // Structural checks alone do not prove the referenced review.
        bool Parent(string path)=>path==layout.DataRoot&&Basic();
        return WindowsInstalledServiceProof.WithRegisteredInstallation(plan,Basic,registered=>{
            bool Storage()=>Basic()&&registered();
            bool Authorized()=>Storage()&&WindowsLocalRoleRecordStore.ReadCurrentInitialForMaintenance(plan,Storage,
                Parent,(r,_)=>expected.Matches(r,DateTimeOffset.UtcNow),sid)?.RoleFor(sid)==LocalManagerRole.Administrator;
            var latch=new EmergencyWriteLatch(layout.DataRoot,paths);
            if(!Authorized()||!paths.IsApproved(layout.EmergencyMarker,false)||
                !WindowsLocalRoleRecordStore.ExactFileAcl(layout.EmergencyMarker,plan.AccountSid))
                throw new UnauthorizedAccessException("EMERGENCY_MARKER_UNAPPROVED");
            // Recheck exact ACL before the exclusive open. Inside that open,
            // don't attempt a second data handle to the marker.
            return EmergencyDisableTransaction.Execute(latch,Authorized,()=>{
                var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
                return ledger.RecordEmergencyDisable(()=>Authorized()?sid:null,Storage,latch.ConfirmPersistedStop,DateTimeOffset.UtcNow);
            });
        });
    }
}
