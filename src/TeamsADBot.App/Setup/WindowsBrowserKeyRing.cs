using System.IO;
using System.Runtime.Versioning;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Optional G09 maintenance candidate, not registered by disabled setup.
// No directory adoption, key generation, restart, approval creation or
// enablement. Caller must supply independently verified current reset scope.
[SupportedOSPlatform("windows")]
internal static class WindowsBrowserKeyRing
{
    internal static string Provision(ServiceRegistrationPlan plan,LocalRoleApproval expected,
        Guid provisioningReference,Func<bool> currentG09)
    {
        ArgumentNullException.ThrowIfNull(currentG09);
        if(provisioningReference==Guid.Empty||!currentG09()||!expected.SameAs(WindowsEmergencyDisable.Review(plan)))
            throw new UnauthorizedAccessException("BROWSER_KEY_RING_APPROVAL");
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("BROWSER_KEY_RING_ADMIN");
        var layout=plan.Layout;var acl=new InstallDirectoryAcl(plan.AccountSid);
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        var marker=new EmergencyWriteLatch(layout.DataRoot,paths);
        bool Storage()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);using var actor=WindowsIdentity.GetCurrent();
            return mutex.IsHeld()&&impersonated is null&&actor.IsAuthenticated&&actor.User?.Value==sid&&
                WindowsManagerRoleBootstrap.IsElevated()&&expected.SameAs(WindowsLocalRoleApproval.Read(plan))&&
                layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
                acl.VerifyDirectory(layout.ProgramRoot,InstallDirectoryAccess.ServiceRead)&&
                acl.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead)&&
                new AuditStorageFilePolicy(plan.AccountSid).VerifyExisting(layout)&&
                paths.IsApproved(layout.EmergencyMarker,false)&&WindowsLocalRoleRecordStore.ExactFileAcl(layout.EmergencyMarker,plan.AccountSid)&&
                marker.ConfirmPersistedStop();
        }
        return WindowsInstalledServiceProof.WithStoppedDisabled(plan,Storage,stopped=>{
            bool Ownership()=>Storage()&&stopped();
            bool Current()=>Ownership()&&currentG09()&&
                WindowsLocalRoleRecordStore.ReadCurrentInitialForMaintenance(plan,Ownership,
                    path=>path==layout.DataRoot&&Ownership(),(r,_)=>expected.Matches(r,DateTimeOffset.UtcNow),sid)
                    ?.RoleFor(sid)==LocalManagerRole.Administrator;
            if(!Current())throw new UnauthorizedAccessException("BROWSER_KEY_RING_APPROVAL");
            try{_=File.GetAttributes(layout.BrowserKeyRing);throw new InvalidOperationException("BROWSER_KEY_RING_EXISTS");}
            catch(FileNotFoundException){}catch(DirectoryNotFoundException){}
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Ownership);
            string? Admin()=>Current()?sid:null;
            ledger.RecordManagerChange(provisioningReference,"BROWSER_KEY_RING","PREPARED",null,null,Admin,Current,DateTimeOffset.UtcNow);
            try
            {
                if(!Current())throw new UnauthorizedAccessException("BROWSER_KEY_RING_APPROVAL");
                WindowsInstallDirectories.CreateProtectedNew(layout.BrowserKeyRing,acl,InstallDirectoryAccess.ServiceModify);
                if(!new BrowserKeyRingFilePolicy(plan.AccountSid).VerifyExisting(layout)||
                    new DirectoryInfo(layout.BrowserKeyRing).EnumerateFileSystemInfos().Any()||!Current())
                    throw new InvalidOperationException("BROWSER_KEY_RING_READBACK");
                return ledger.RecordManagerChange(provisioningReference,"BROWSER_KEY_RING","APPLIED",null,null,Admin,Current,DateTimeOffset.UtcNow);
            }
            catch
            {
                try{ledger.RecordManagerChange(provisioningReference,"BROWSER_KEY_RING","OUTCOME_UNKNOWN",null,null,Admin,Current,DateTimeOffset.UtcNow);}catch{}
                throw;
            }
        });
    }

    // Service-side structural and token proof. Actual user-scope DPAPI
    // roundtrip under SCM and current durable provisioning receipt must be
    // established before installing browser middleware.
    internal static bool ServiceCurrent(ServiceRegistrationPlan plan,Func<bool> currentApprovedScope)
    {
        try
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);using var identity=WindowsIdentity.GetCurrent();
            var principal=new WindowsPrincipal(identity);
            var serviceSid=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
            return impersonated is null&&identity.IsAuthenticated&&identity.User?.Value==plan.AccountSid&&
                !principal.IsInRole(WindowsBuiltInRole.Administrator)&&principal.IsInRole(serviceSid)&&currentApprovedScope()&&
                plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
                new BrowserKeyRingFilePolicy(plan.AccountSid).VerifyExisting(plan.Layout)&&currentApprovedScope();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
