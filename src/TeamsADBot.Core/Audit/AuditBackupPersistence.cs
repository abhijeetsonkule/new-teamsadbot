using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Audit;

public sealed record PersistedAuditBackup(string FileName,string Sha256,AuditBackupSummary Summary,string PreparedReceiptId,string PersistedReceiptId);

public sealed partial class OperationLedger
{
    // Fixed canonical storage only. The caller must hold exclusive maintenance
    // and independently approve effective path protections and key/retention
    // policy. Not registered in the manager or service.
    [SupportedOSPlatform("windows")]
    public PersistedAuditBackup PersistEncryptedAuditBackup(InstallLayoutPlan layout,string serviceSid,
        Func<bool> exclusiveMaintenance,Func<bool> backupPolicyApproved,Func<string,bool> effectiveParentApproved,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        ArgumentNullException.ThrowIfNull(backupPolicyApproved);
        ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        string? CurrentAdmin()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return impersonated is null&&identity.IsAuthenticated&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)?identity.User?.Value:null;
        }
        bool Maintenance()=>exclusiveMaintenance()&&backupPolicyApproved();
        string sid=BackupAdmin(CurrentAdmin,Maintenance());
        var expected=InstallLayoutPlan.Create(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if(!layout.Directories.SequenceEqual(expected.Directories)||
            !string.Equals(Path.GetFullPath(path),layout.AuditDatabase,StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("BACKUP_LAYOUT_INVALID");
        string folder=Path.Combine(layout.DataRoot,"backups");
        var acl=new InstallDirectoryAcl(serviceSid);
        void CheckParent()
        {
            RecheckBackup(CurrentAdmin,Maintenance,sid);
            if(!effectiveParentApproved(folder)||!acl.VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly))
                throw new UnauthorizedAccessException("BACKUP_PARENT_UNAPPROVED");
        }
        static void CheckFile(string file)
        {
            if((File.GetAttributes(file)&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0||
                !BackupFilePolicy.Matches(new RawSecurityDescriptor(new FileInfo(file)
                    .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0)))
                throw new UnauthorizedAccessException("BACKUP_FILE_ACL");
        }
        CheckParent();
        var backup=PrepareEncryptedAuditBackup(CurrentAdmin,Maintenance,now);
        string pending=Path.Combine(folder,BackupFilePolicy.Name(backup.ReceiptId,true));
        string name=BackupFilePolicy.Name(backup.ReceiptId,false);
        string final=Path.Combine(folder,name);
        CheckParent();
        string hash;
        // Only ciphertext is persisted. Do not overwrite or auto-delete any
        // existing path, including after an uncertain partial failure.
        using(var file=new FileInfo(pending).Create(FileMode.CreateNew,FileSystemRights.FullControl,
            FileShare.None,4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))
            hash=BackupFilePolicy.WriteNewCiphertext(file,backup.EncryptedImage);
        CheckFile(pending);CheckParent();
        File.Move(pending,final,false);
        CheckFile(final);
        using(var file=new FileStream(final,FileMode.Open,FileAccess.Read,FileShare.Read))
        {
            BackupFilePolicy.VerifyCiphertext(file,backup.EncryptedImage.Length,hash);
            CheckParent();
            string receipt=Guid.NewGuid().ToString("N");
            using var db=Open();using var tx=db.BeginTransaction();
            // Link only the typed preparation receipt and ciphertext digest.
            string details=JsonSerializer.Serialize(new{preparedReceiptId=backup.ReceiptId,sha256=hash,bytes=backup.EncryptedImage.Length});
            using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
SELECT $id,event_guid,$now,$local,'BACKUP',$sid,'PERSISTED',$details,$version
FROM audit_events WHERE event_guid=$prepared AND event_type='BACKUP' AND outcome='PREPARED' AND actor_windows_sid=$sid;
""",("$id",receipt),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",sid),("$details",details),("$version",Version),("$prepared",backup.ReceiptId)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("BACKUP_FILE_RECEIPT");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",receipt),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("BACKUP_FILE_RECEIPT");
            tx.Commit();
            CheckParent();
            return new(name,hash,backup.Summary,backup.ReceiptId,receipt);
        }
    }
}
