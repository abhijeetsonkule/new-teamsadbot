using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using SQLitePCL;

namespace TeamsADBot.Core.Audit;

public sealed record AuditBackupSummary(long Operations,long Events,long PendingOutbox);
public sealed record PreparedAuditBackup(byte[] EncryptedImage,AuditBackupSummary Summary,string ReceiptId);
public sealed record AuditRestoreRehearsal(AuditBackupSummary Summary,string ReceiptId);

public sealed partial class OperationLedger
{
    // Candidate: machine-bound DPAPI with a distinct purpose. An approved
    // protected storage path and key-handling policy are still mandatory.
    private const int MaxBackupBytes=16*1024*1024;
    private static readonly byte[] BackupPurpose=Encoding.UTF8.GetBytes("TeamsADBot|audit-backup|sqlite-schema=1|format=1");

    private static SqliteConnection BackupMemory()
    {
        var db=new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource=":memory:",Pooling=false,ForeignKeys=true,DefaultTimeout=5
        }.ToString());
        try
        {
            db.Open();
            using var cmd=db.CreateCommand();
            cmd.CommandText="PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF;";
            cmd.ExecuteNonQuery();return db;
        }
        catch{db.Dispose();throw;}
    }
    private static long BackupScalar(SqliteConnection db,string sql)
    {
        using var cmd=db.CreateCommand();cmd.CommandText=sql;
        return Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture);
    }
    private static void CheckBackupSize(SqliteConnection db)
    {
        long pages=BackupScalar(db,"PRAGMA page_count;"),size=BackupScalar(db,"PRAGMA page_size;");
        if(pages<1||size<512||size>65536||pages>MaxBackupBytes/size)
            throw new InvalidDataException("AUDIT_BACKUP_SIZE");
    }
    private static AuditBackupSummary ValidateBackup(SqliteConnection db)
    {
        CheckBackupSize(db);
        if(BackupScalar(db,"PRAGMA user_version;")!=1)
            throw new InvalidDataException("AUDIT_BACKUP_SCHEMA");
        using(var cmd=db.CreateCommand())
        {
            cmd.CommandText="PRAGMA integrity_check;";
            using var r=cmd.ExecuteReader();
            if(!r.Read()||r.GetString(0)!="ok"||r.Read())
                throw new InvalidDataException("AUDIT_BACKUP_INTEGRITY");
        }
        using(var cmd=db.CreateCommand())
        {
            cmd.CommandText="PRAGMA foreign_key_check;";
            using var r=cmd.ExecuteReader();
            if(r.Read())throw new InvalidDataException("AUDIT_BACKUP_FOREIGN_KEYS");
        }
        if(BackupScalar(db,"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%';")!=4||
            BackupScalar(db,"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('operations','activity_receipts','audit_events','audit_export_outbox');")!=4||
            BackupScalar(db,"SELECT count(*) FROM sqlite_schema WHERE type IN ('view','trigger');")!=0)
            throw new InvalidDataException("AUDIT_BACKUP_SCHEMA");
        return new(BackupScalar(db,"SELECT count(*) FROM operations;"),BackupScalar(db,"SELECT count(*) FROM audit_events;"),
            BackupScalar(db,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL;"));
    }
    private static string BackupAdmin(Func<string?> current,bool exclusive)
    {
        ArgumentNullException.ThrowIfNull(current);
        string? sid=current();
        if(!exclusive||sid is null||!LocalSid(sid))throw new UnauthorizedAccessException("AUDIT_BACKUP_ADMIN_OR_MAINTENANCE");
        return sid;
    }
    private static void RecheckBackup(Func<string?> current,Func<bool> exclusive,string sid)
    {
        if(!exclusive()||!string.Equals(current(),sid,StringComparison.Ordinal))
            throw new UnauthorizedAccessException("AUDIT_BACKUP_AUTH_REVOKED");
    }
    private string MaintenanceReceipt(string sid,string eventType,string outcome,DateTimeOffset now)
    {
        string receipt=Guid.NewGuid().ToString("N");
        using var db=Open();using var tx=db.BeginTransaction();
        using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$id,$now,$local,$type,$sid,$outcome,'{}',$version);
""",("$id",receipt),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
            ("$type",eventType),("$sid",sid),("$outcome",outcome),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_BACKUP_RECEIPT");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",
            ("$id",receipt),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_BACKUP_RECEIPT");
        tx.Commit();return receipt;
    }
    private static byte[] SerializeBackup(SqliteConnection db)
    {
        var handle=db.Handle??throw new InvalidOperationException("AUDIT_BACKUP_HANDLE");
        IntPtr ptr=raw.sqlite3_serialize(handle,"main",out long size,0);
        if(ptr==IntPtr.Zero)throw new InvalidOperationException("AUDIT_BACKUP_SERIALIZE");
        byte[]? image=null;
        try
        {
            if(size<100||size>MaxBackupBytes)throw new InvalidDataException("AUDIT_BACKUP_SIZE");
            image=new byte[(int)size];Marshal.Copy(ptr,image,0,image.Length);
            // BackupDatabase copied a coherent snapshot, including committed WAL
            // pages. sqlite3_deserialize requires rollback-mode header bytes.
            // https://www.sqlite.org/c3ref/deserialize.html
            // Normalize ONLY the private copied image, never the source DB.
            if(!image.AsSpan().StartsWith("SQLite format 3\0"u8))
                throw new InvalidDataException("AUDIT_BACKUP_IMAGE");
            if(image[18]==2&&image[19]==2){image[18]=1;image[19]=1;}
            else if(image[18]!=1||image[19]!=1)
                throw new InvalidDataException("AUDIT_BACKUP_WAL_IMAGE");
            var result=image;image=null;return result;
        }
        finally
        {
            if(image is not null)CryptographicOperations.ZeroMemory(image);
            // SQLite owns the allocation; clear bounded copies before freeing.
            if(size>0&&size<=MaxBackupBytes)
            {
                var zeros=new byte[4096];
                for(int offset=0;offset<size;offset+=zeros.Length)
                    Marshal.Copy(zeros,0,IntPtr.Add(ptr,offset),(int)Math.Min(zeros.Length,size-offset));
            }
            raw.sqlite3_free(ptr);
        }
    }
    private static AuditBackupSummary RehearseImage(byte[] image)
    {
        if(image.Length<100||image.Length>MaxBackupBytes||image[18]!=1||image[19]!=1)
            throw new InvalidDataException("AUDIT_BACKUP_IMAGE");
        var pin=GCHandle.Alloc(image,GCHandleType.Pinned);
        try
        {
            using var db=BackupMemory();
            var handle=db.Handle??throw new InvalidOperationException("AUDIT_BACKUP_HANDLE");
            // READONLY, no FREEONCLOSE: the pinned buffer is owned by this method's caller.
            if(raw.sqlite3_deserialize(handle,"main",pin.AddrOfPinnedObject(),image.Length,image.Length,4)!=0)
                throw new InvalidDataException("AUDIT_BACKUP_DESERIALIZE");
            return ValidateBackup(db);
        }
        finally{pin.Free();}
    }

    // Returns ciphertext only; no destination path, plaintext file, scheduled
    // execution or service registration. Exclusive maintenance must be proven
    // by the trusted local caller (not a request-supplied boolean).
    [SupportedOSPlatform("windows")]
    public PreparedAuditBackup PrepareEncryptedAuditBackup(Func<string?> currentApprovedAdminSid,Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        string sid=BackupAdmin(currentApprovedAdminSid,exclusiveMaintenance());
        byte[]? plain=null;
        try
        {
            using(var source=Open())
            using(var snapshot=BackupMemory())
            {
                CheckBackupSize(source);
                source.BackupDatabase(snapshot);
                var expected=ValidateBackup(snapshot);
                plain=SerializeBackup(snapshot);
                if(RehearseImage(plain)!=expected)throw new InvalidDataException("AUDIT_BACKUP_RESTORE_MISMATCH");
                byte[] encrypted=ProtectedData.Protect(plain,BackupPurpose,DataProtectionScope.LocalMachine);
                if(encrypted.Length>MaxBackupBytes+65536)throw new InvalidDataException("AUDIT_BACKUP_SIZE");
                RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
                string receipt=MaintenanceReceipt(sid,"BACKUP","PREPARED",now);
                RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
                return new(encrypted,expected,receipt);
            }
        }
        finally{if(plain is not null)CryptographicOperations.ZeroMemory(plain);}
    }

    // Decrypt and validate in an isolated read-only memory database; never
    // overwrite the live database, restore AD state or mark a real restore done.
    [SupportedOSPlatform("windows")]
    public AuditRestoreRehearsal RehearseEncryptedAuditBackup(byte[] ciphertext,Func<string?> currentApprovedAdminSid,
        Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        string sid=BackupAdmin(currentApprovedAdminSid,exclusiveMaintenance());
        if(ciphertext.Length<1||ciphertext.Length>MaxBackupBytes+65536)
            throw new InvalidDataException("AUDIT_BACKUP_SIZE");
        byte[] plain=ProtectedData.Unprotect(ciphertext,BackupPurpose,DataProtectionScope.LocalMachine);
        try
        {
            var summary=RehearseImage(plain);
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
            string receipt=MaintenanceReceipt(sid,"RESTORE","REHEARSED",now);
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
            return new(summary,receipt);
        }
        finally{CryptographicOperations.ZeroMemory(plain);}
    }
}
