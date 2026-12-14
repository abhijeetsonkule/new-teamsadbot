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
        return WithAuthorizedMaintenance(plan,expected,installationApproved,effectiveParentApproved,(ledger,Authorized,sid)=>{
            var layout=plan.Layout;
            var dirs=new InstallDirectoryAcl(plan.AccountSid);
            string folder=Path.Combine(layout.DataRoot,"backups");
            string? CurrentAdmin()=>Authorized()?sid:null;
            bool Parent(string path)=>path==folder&&effectiveParentApproved(layout.DataRoot)&&
                dirs.VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly);
            if(!Authorized()||!Parent(folder))throw new UnauthorizedAccessException("AUDIT_MAINTENANCE_BLOCKED");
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

    internal static LocalAuditReview SearchAndExport(ServiceRegistrationPlan plan,LocalRoleApproval expected,
        Func<bool> installationApproved,Func<string,bool> effectiveParentApproved,AuditSearchQuery query,AuditReviewFormat format)
    {
        return WithAuthorizedMaintenance(plan,expected,installationApproved,effectiveParentApproved,(ledger,Authorized,sid)=>{
            string? CurrentAdmin()=>Authorized()?sid:null;
            var search=ledger.SearchLocalAudit(query,CurrentAdmin,Authorized,DateTimeOffset.UtcNow);
            if(!Authorized())throw new UnauthorizedAccessException("AUDIT_MAINTENANCE_BLOCKED");
            var health=ledger.ReadAuditOutboxHealth(DateTimeOffset.UtcNow);
            if(!Authorized())throw new UnauthorizedAccessException("AUDIT_MAINTENANCE_BLOCKED");
            if(format==AuditReviewFormat.None||search.Truncated||search.Rows.Count==0)return new LocalAuditReview(search,null,null,null,health);
            string folder=Path.Combine(plan.Layout.DataRoot,"diagnostics");
            var dirs=new InstallDirectoryAcl(plan.AccountSid);
            bool Parent()=>Authorized()&&effectiveParentApproved(plan.Layout.DataRoot)&&
                dirs.VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly);
            if(!Parent())throw new UnauthorizedAccessException("AUDIT_EXPORT_PARENT");
            var prepared=ledger.PrepareAuditReviewExport(search,format,CurrentAdmin,Parent,DateTimeOffset.UtcNow);
            byte[] bytes=prepared.Payload;
            string name=prepared.Receipt.FileName,pending=Path.Combine(folder,name+".pending"),final=Path.Combine(folder,name);
            bool Protected(string path)=>Parent()&&(File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0&&
                BackupFilePolicy.Matches(new RawSecurityDescriptor(new FileInfo(path)
                    .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0));
            try
            {
                if(!Parent())throw new UnauthorizedAccessException("AUDIT_EXPORT_PARENT");
                using(var file=new FileInfo(pending).Create(FileMode.CreateNew,FileSystemRights.FullControl,
                    FileShare.None,4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))
                {
                    file.Write(bytes);file.Flush(true);
                }
                string digest=prepared.Receipt.Sha256;
                if(!Protected(pending))throw new UnauthorizedAccessException("AUDIT_EXPORT_FILE");
                using(var file=new FileStream(pending,FileMode.Open,FileAccess.Read,FileShare.Read))
                    BackupFilePolicy.VerifyCiphertext(file,bytes.Length,digest);
                if(!Parent())throw new UnauthorizedAccessException("AUDIT_EXPORT_PARENT");
                File.Move(pending,final,false);
                if(!Protected(final))throw new UnauthorizedAccessException("AUDIT_EXPORT_FILE");
                using var read=new FileStream(final,FileMode.Open,FileAccess.Read,FileShare.Read);
                BackupFilePolicy.VerifyCiphertext(read,bytes.Length,digest);
                bool Verified()
                {
                    if(!Protected(final))return false;
                    BackupFilePolicy.VerifyCiphertext(read,bytes.Length,digest);
                    return true;
                }
                string receipt=ledger.CompleteAuditReviewExport(prepared.Receipt,CurrentAdmin,Parent,Verified,DateTimeOffset.UtcNow);
                if(!Protected(final))throw new UnauthorizedAccessException("AUDIT_EXPORT_FILE");
                return new LocalAuditReview(search,name,digest,receipt,health);
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        });
    }

    internal static T WithAuthorizedMaintenance<T>(ServiceRegistrationPlan plan,LocalRoleApproval expected,
        Func<bool> installationApproved,Func<string,bool> effectiveParentApproved,Func<OperationLedger,Func<bool>,string,T> action)
    {
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("AUDIT_ADMIN_REQUIRED");
        var layout=plan.Layout;
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var audit=new AuditStorageFilePolicy(plan.AccountSid);
        var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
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
            if(!Authorized())throw new UnauthorizedAccessException("AUDIT_MAINTENANCE_BLOCKED");
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
            return action(ledger,Authorized,sid);
        });
    }
}
