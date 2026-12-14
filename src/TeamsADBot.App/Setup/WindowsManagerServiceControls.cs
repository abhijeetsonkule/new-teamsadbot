using System.IO;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

internal static class WindowsManagerServiceControls
{
    internal static string Execute(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,
        Func<bool> installationApproved,Func<string,bool> parent,string action)
    {
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("SCM_ADMIN_REQUIRED");
        var layout=plan.Layout;
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        var audit=new AuditStorageFilePolicy(plan.AccountSid);
        bool Basic()=>mutex.IsHeld()&&WindowsManagerRoleBootstrap.IsElevated()&&installationApproved()&&
            expected.SameAs(WindowsLocalRoleApproval.Read(plan))&&parent(layout.ProgramRoot)&&parent(layout.DataRoot)&&
            layout.Directories.All(d=>dirs.VerifyDirectory(d.Path,d.Access))&&audit.VerifyExisting(layout)&&
            paths.IsApproved(layout.EmergencyMarker,false)&&paths.IsApproved(layout.Config,false);
        if(!Basic())throw new UnauthorizedAccessException("SCM_CONTROL_BLOCKED");
        using var marker=new FileStream(layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(marker.Length!=1||marker.ReadByte()!=1)throw new UnauthorizedAccessException("SCM_STOP_MARKER_REQUIRED");
        return WindowsInstalledServiceProof.WithRegisteredInstallation(plan,Basic,registered=>{
            bool Storage()=>Basic()&&registered();
            bool Authorized()=>Storage()&&WindowsLocalRoleRecordStore.ReadCurrentInitialForMaintenance(plan,Storage,parent,
                (r,_)=>expected.Matches(r,DateTimeOffset.UtcNow),sid)?.RoleFor(sid)==LocalManagerRole.Administrator;
            string? Admin()=>Authorized()?sid:null;
            if(!Authorized())throw new UnauthorizedAccessException("SCM_CONTROL_DENIED");
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
            Guid key=Guid.NewGuid();
            ledger.RecordManagerChange(key,action,"PREPARED",null,null,Admin,Authorized,DateTimeOffset.UtcNow);
            try
            {
                WindowsServiceRegistration.ControlExisting(plan,mutex,Authorized,draft,action);
            }
            catch
            {
                try{ledger.RecordManagerChange(key,action,"OUTCOME_UNKNOWN",null,null,Admin,Authorized,DateTimeOffset.UtcNow);}catch{}
                throw;
            }
            return ledger.RecordManagerChange(key,action,"APPLIED",null,null,Admin,Authorized,DateTimeOffset.UtcNow);
        });
    }
}
