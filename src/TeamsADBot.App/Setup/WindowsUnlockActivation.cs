using System.Runtime.Versioning;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Setup;

// Inactive native administrator adapter. No UI, IPC or service route calls
// it. The eventual local protocol must supply a fresh service-owned instance
// challenge and exact current runtime/tunnel proof, independent of STOP.
[SupportedOSPlatform("windows")]
internal static class WindowsUnlockActivation
{
    internal static UnlockActivationResult Execute(ServiceRegistrationPlan plan,LocalRoleApproval expected,
        UnlockPilotPolicy policy,Guid serviceInstance,uint servicePid,Func<bool> verifiedInstanceAndScope)
    {
        if(serviceInstance==Guid.Empty||servicePid==0||!verifiedInstanceAndScope()||
            !expected.SameAs(WindowsEmergencyDisable.Review(plan)))
            throw new UnauthorizedAccessException("UNLOCK_ACTIVATION_DENIED");
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("UNLOCK_ADMIN_REQUIRED");
        var layout=plan.Layout;var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        bool Ownership()
        {
            using var current=WindowsIdentity.GetCurrent();
            using var impersonated=WindowsIdentity.GetCurrent(true);
            return mutex.IsHeld()&&impersonated is null&&current.User?.Value==sid&&
                WindowsManagerRoleBootstrap.IsElevated()&&layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
                dirs.VerifyDirectory(layout.ProgramRoot,InstallDirectoryAccess.ServiceRead)&&
                dirs.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead);
        }
        // Pin the registered installation even for rollback after scope or
        // role revocation. The service account never receives marker write ACL.
        return WindowsInstalledServiceProof.WithRegisteredInstallation(plan,Ownership,registered=>{
            bool ProtectedOwnership()=>Ownership()&&registered();
            bool Storage()=>ProtectedOwnership()&&new AuditStorageFilePolicy(plan.AccountSid).VerifyExisting(layout);
            bool Role()=>Storage()&&expected.SameAs(WindowsLocalRoleApproval.Read(plan))&&
                WindowsLocalRoleRecordStore.ReadCurrentInitialForMaintenance(plan,Storage,
                    path=>path==layout.DataRoot&&Storage(),(r,_)=>expected.Matches(r,DateTimeOffset.UtcNow),sid)
                    ?.RoleFor(sid)==LocalManagerRole.Administrator;
            using var service=WindowsInstalledServiceProof.Open(plan,Storage);
            bool Current()=>Role()&&service.Verify(servicePid)&&verifiedInstanceAndScope()&&
                WindowsUnlockApprovalReader.IsCurrent(plan,policy,()=>Role()&&service.Verify(servicePid)&&verifiedInstanceAndScope());
            if(!Current())throw new UnauthorizedAccessException("UNLOCK_ACTIVATION_DENIED");
            var marker=new UnlockActivationMarker(layout.DataRoot,new ExactMarkerPaths(paths,plan));
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
            return UnlockActivationTransaction.Execute(ledger,policy.BindActivation(serviceInstance),marker,
                ()=>Role()?sid:null,Current,ProtectedOwnership,TimeProvider.System);
        });
    }
    private sealed class ExactMarkerPaths(WindowsConfigPathVerifier paths,ServiceRegistrationPlan plan):IProtectedPathVerifier
    {
        public bool IsApproved(string path,bool directory)=>directory?
            path==plan.Layout.DataRoot&&paths.IsApproved(path,true):
            path==plan.Layout.EmergencyMarker&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
    }
}
