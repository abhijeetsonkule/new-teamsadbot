using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Explicit offline local maintenance only. Requires reviewed backup/key/
// retention policy, current installation evidence and mapped administrator.
// Does not restore the live database or schedule backup jobs.
[SupportedOSPlatform("windows")]
internal static class WindowsAuditMaintenance
{
    internal static VerifiedAuditBackup BackupAndRehearse(ServiceRegistrationPlan plan,LocalRoleApproval expected,
        Func<bool> installationApproved,Func<string,bool> effectiveParentApproved)
    {
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("AUDIT_ADMIN_REQUIRED");
        var layout=plan.Layout;
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var audit=new AuditStorageFilePolicy(plan.AccountSid);
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        string folder=Path.Combine(layout.DataRoot,"backups");
        bool Basic()=>mutex.IsHeld()&&WindowsManagerRoleBootstrap.IsElevated()&&installationApproved()&&
            expected.SameAs(WindowsLocalRoleApproval.Read(plan))&&
            layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
            effectiveParentApproved(layout.ProgramRoot)&&effectiveParentApproved(layout.DataRoot)&&
            layout.Directories.All(d=>dirs.VerifyDirectory(d.Path,d.Access))&&audit.VerifyExisting(layout)&&
            paths.IsApproved(layout.EmergencyMarker,false);
        if(!Basic())throw new UnauthorizedAccessException("AUDIT_MAINTENANCE_BLOCKED");
        using var marker=new FileStream(layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(marker.Length!=1||marker.ReadByte()!=1)throw new UnauthorizedAccessException("AUDIT_STOP_REQUIRED");
        return WindowsInstalledServiceProof.WithStoppedDisabled(plan,Basic,stopped=>{
            bool Storage()=>Basic()&&stopped();
            bool Authorized()=>Storage()&&WindowsLocalRoleRecordStore.ReadCurrentInitialForMaintenance(plan,Storage,
                effectiveParentApproved,(r,_)=>expected.Matches(r,DateTimeOffset.UtcNow),sid)?.RoleFor(sid)==LocalManagerRole.Administrator;
            string? CurrentAdmin()=>Authorized()?sid:null;
            bool Parent(string path)=>path==folder&&effectiveParentApproved(layout.DataRoot)&&
                dirs.VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly);
            if(!Authorized()||!Parent(folder))throw new UnauthorizedAccessException("AUDIT_MAINTENANCE_BLOCKED");
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
            // UI confirmation is explicit administrator review of written backup policy;
            // current mapped admin/installation proof must remain valid throughout.
            var backup=ledger.PersistEncryptedAuditBackup(layout,plan.AccountSid,Authorized,Authorized,Parent,DateTimeOffset.UtcNow);
            string final=Path.Combine(folder,BackupFilePolicy.Name(backup.PreparedReceiptId,false));
            bool FileApproved()=>Parent(folder)&&(File.GetAttributes(final)&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0&&
                BackupFilePolicy.Matches(new RawSecurityDescriptor(new FileInfo(final)
                    .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0));
            if(!Authorized()||!FileApproved())throw new UnauthorizedAccessException("AUDIT_BACKUP_FILE_UNAPPROVED");
            using var file=new FileStream(final,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <1 or >BackupFilePolicy.MaximumCiphertext)throw new InvalidDataException("AUDIT_BACKUP_SIZE");
            byte[] bytes=new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                var rehearsal=ledger.RehearseBoundAuditBackup(bytes,backup,CurrentAdmin,
                    ()=>Authorized()&&FileApproved(),DateTimeOffset.UtcNow);
                return new VerifiedAuditBackup(backup,rehearsal);
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        });
    }
}
