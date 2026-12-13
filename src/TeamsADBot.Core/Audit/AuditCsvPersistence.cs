using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Audit;

public sealed record PersistedAuditCsv(string FileName,string Sha256,int Rows,string PreparedReceiptId,string PersistedReceiptId);

public static class AuditCsvFilePolicy
{
    public const int MaximumBytes=2*1024*1024;
    public static string Name(string receiptId,bool pending)
    {
        if(!Guid.TryParseExact(receiptId,"N",out var id)||id==Guid.Empty)
            throw new ArgumentException("AUDIT_CSV_FILE_RECEIPT");
        return "audit-export-"+id.ToString("N")+".csv"+(pending?".pending":"");
    }
    public static byte[] Encode(AuditCsvResult prepared)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        if(prepared.Rows is <0 or >1000||string.IsNullOrEmpty(prepared.Csv))
            throw new InvalidDataException("AUDIT_CSV_FILE_SIZE");
        var encoding=new UTF8Encoding(false,true);
        if(encoding.GetByteCount(prepared.Csv)>MaximumBytes)
            throw new InvalidDataException("AUDIT_CSV_FILE_SIZE");
        return encoding.GetBytes(prepared.Csv);
    }
    public static string WriteNewReport(FileStream file,ReadOnlySpan<byte> bytes)
    {
        if(bytes.Length<1||bytes.Length>MaximumBytes)
            throw new InvalidDataException("AUDIT_CSV_FILE_SIZE");
        return BackupFilePolicy.WriteNewPayload(file,bytes);
    }
}

public sealed partial class OperationLedger
{
    // Trusted elevated local boundary only. No arbitrary destination or HTTP
    // route. Redacted report stored in existing administrator-only diagnostics.
    // Actual IPC, manager caller, effective ACL and approved export policy pending.
    [SupportedOSPlatform("windows")]
    public PersistedAuditCsv PersistAuditCsv(AuditCsvFilter filter,InstallLayoutPlan layout,string serviceSid,
        Func<bool> exclusiveMaintenance,Func<bool> exportPolicyApproved,Func<string,bool> effectiveParentApproved,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        ArgumentNullException.ThrowIfNull(exportPolicyApproved);
        ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        string? CurrentAdmin()
        {
            using var identity=WindowsIdentity.GetCurrent();
            return exclusiveMaintenance()&&exportPolicyApproved()&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)
                ?identity.User?.Value:null;
        }
        string? current=CurrentAdmin();
        if(current is null||!LocalSid(current))throw new UnauthorizedAccessException("AUDIT_EXPORT_ADMIN_REQUIRED");
        string sid=current;
        var expected=InstallLayoutPlan.Create(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if(!layout.Directories.SequenceEqual(expected.Directories)||
            !string.Equals(Path.GetFullPath(path),layout.AuditDatabase,StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("AUDIT_CSV_LAYOUT_INVALID");
        string folder=Path.Combine(layout.DataRoot,"diagnostics");
        var acl=new InstallDirectoryAcl(serviceSid);
        void CheckParent()
        {
            if(!string.Equals(CurrentAdmin(),sid,StringComparison.Ordinal)||
                !effectiveParentApproved(folder)||!acl.VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly))
                throw new UnauthorizedAccessException("AUDIT_CSV_PARENT_UNAPPROVED");
        }
        static void CheckFile(string file)
        {
            if((File.GetAttributes(file)&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0||
                !BackupFilePolicy.Matches(new RawSecurityDescriptor(new FileInfo(file)
                    .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0)))
                throw new UnauthorizedAccessException("AUDIT_CSV_FILE_ACL");
        }

        CheckParent();
        var prepared=PrepareAuditCsv(filter,()=>string.Equals(CurrentAdmin(),sid,StringComparison.Ordinal)?sid:null,now);
        byte[] bytes=AuditCsvFilePolicy.Encode(prepared);
        string name=AuditCsvFilePolicy.Name(prepared.ReceiptId,false);
        string pending=Path.Combine(folder,AuditCsvFilePolicy.Name(prepared.ReceiptId,true));
        string final=Path.Combine(folder,name);
        CheckParent();
        string hash;
        // ACL applied at creation. No overwrite or cleanup of uncertain files.
        using(var file=new FileInfo(pending).Create(FileMode.CreateNew,FileSystemRights.FullControl,
            FileShare.None,4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))
            hash=AuditCsvFilePolicy.WriteNewReport(file,bytes);
        CheckFile(pending);CheckParent();
        File.Move(pending,final,false);
        CheckFile(final);
        using(var file=new FileStream(final,FileMode.Open,FileAccess.Read,FileShare.Read))
        {
            BackupFilePolicy.VerifyCiphertext(file,bytes.Length,hash);
            CheckParent();
            string receipt=Guid.NewGuid().ToString("N");
            using var db=Open();using var tx=db.BeginTransaction();
            string details=JsonSerializer.Serialize(new{preparedReceiptId=prepared.ReceiptId,sha256=hash,rows=prepared.Rows,bytes=bytes.Length});
            using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
SELECT $id,event_guid,$now,$local,'AUDIT_EXPORT',$sid,'PERSISTED',$details,$version
FROM audit_events WHERE event_guid=$prepared AND event_type='AUDIT_EXPORT' AND outcome='PREPARED' AND actor_windows_sid=$sid;
""",("$id",receipt),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",sid),("$details",details),("$version",Version),("$prepared",prepared.ReceiptId)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_CSV_FILE_RECEIPT");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",receipt),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_CSV_FILE_RECEIPT");
            tx.Commit();CheckParent();
            return new(name,hash,prepared.Rows,prepared.ReceiptId,receipt);
        }
    }
}
