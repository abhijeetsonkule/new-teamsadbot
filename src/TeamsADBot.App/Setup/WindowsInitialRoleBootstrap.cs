using System.IO;
using System.Runtime.Versioning;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Connected local bootstrap transaction, not a GUI command or live role
// authority. Requires independently reviewed current local approval; no
// automatic service stop, config rewrite, start or activation.
[SupportedOSPlatform("windows")]
internal static class WindowsInitialRoleBootstrap
{
    internal static PreparedLocalRoleBootstrap Execute(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> approvedDraft,
        LocalManagerRoleRecord record,Func<LocalManagerRoleRecord,bool> approved,Func<string,bool> effectiveParentApproved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(approved);ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        FreshInstallConfiguration.Validate(approvedDraft,plan.AccountSid);
        using var mutex=WindowsInstallerMutex.Acquire();
        var layout=plan.Layout;
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var auditPolicy=new AuditStorageFilePolicy(plan.AccountSid);
        LocalManagerPeer? Peer()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return impersonated is null&&identity.IsAuthenticated&&identity.User is not null?
                new LocalManagerPeer(identity.User.Value,new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)):null;
        }
        bool Approved()=>mutex.IsHeld()&&Peer()==new LocalManagerPeer(record.ActorSid,true)&&
            record.Snapshot.ServiceSid==plan.AccountSid&&record.Snapshot.Revision==1&&approved(record)&&
            layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
            effectiveParentApproved(layout.ProgramRoot)&&effectiveParentApproved(layout.DataRoot)&&
            layout.Directories.All(d=>dirs.VerifyDirectory(d.Path,d.Access))&&
            paths.IsApproved(layout.Config,false)&&paths.IsApproved(layout.EmergencyMarker,false)&&auditPolicy.VerifyExisting(layout);
        if(!Approved())throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_BLOCKED");
        using var config=new FileStream(layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var marker=new FileStream(layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
        FreshInstallConfiguration.Verify(config,approvedDraft,plan.AccountSid);
        if(marker.Length!=1||marker.ReadByte()!=1)throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_STOP_REQUIRED");
        return WindowsInstalledServiceProof.WithStoppedDisabled(plan,Approved,stopped=>{
            bool Current()=>Approved()&&stopped();
            bool VerifyPending(string digest)=>Current()&&WindowsLocalRoleRecordStore.VerifyPending(plan,record,digest)&&Current();
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Current);
            return InitialRoleBootstrapTransaction.Run(record,Current,()=>!ledger.HasAnyLocalRoleHistory(),
                ()=>WindowsLocalRoleRecordStore.StageInitial(plan,mutex,record,r=>record.SameAs(r)&&Current()),
                VerifyPending,digest=>ledger.PrepareLocalRoleBootstrap(record,digest,Peer,
                    (r,d)=>record.SameAs(r)&&d==digest&&VerifyPending(d),Current,DateTimeOffset.UtcNow),
                receipt=>WindowsLocalRoleRecordStore.PromoteInitial(plan,mutex,receipt,
                    (r,d)=>record.SameAs(r)&&d==receipt.PendingSha256&&Current(),stopped,effectiveParentApproved),
                receipt=>ledger.HasAppliedLocalRoleBootstrap(receipt)&&Current());
        });
    }
}
