using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public sealed record VerifiedAuditBackup(PersistedAuditBackup Backup,AuditRestoreRehearsal Rehearsal);

public sealed partial class OperationLedger
{
    // Rehearse only the exact persisted ciphertext with both durable backup
    // receipts. No arbitrary database restore, no overwrite of live history.
    [SupportedOSPlatform("windows")]
    public AuditRestoreRehearsal RehearseBoundAuditBackup(byte[] ciphertext,PersistedAuditBackup backup,
        Func<string?> currentApprovedAdminSid,Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);ArgumentNullException.ThrowIfNull(backup);
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        string sid=BackupAdmin(currentApprovedAdminSid,exclusiveMaintenance());
        if(ciphertext.Length is <1 or >BackupFilePolicy.MaximumCiphertext||
            backup.FileName!=BackupFilePolicy.Name(backup.PreparedReceiptId,false)||
            !Guid.TryParseExact(backup.PersistedReceiptId,"N",out var id)||id==Guid.Empty||
            backup.Sha256!=Convert.ToHexString(SHA256.HashData(ciphertext)))
            throw new InvalidDataException("AUDIT_BACKUP_BINDING");
        string details=JsonSerializer.Serialize(new{preparedReceiptId=backup.PreparedReceiptId,sha256=backup.Sha256,bytes=ciphertext.Length});
        using(var db=Open())
        using(var cmd=db.CreateCommand())
        {
            cmd.CommandText="""
SELECT count(*) FROM audit_events p JOIN audit_export_outbox po ON po.event_guid=p.event_guid
JOIN audit_events a ON a.correlation_id=p.event_guid JOIN audit_export_outbox ao ON ao.event_guid=a.event_guid
WHERE p.event_guid=$prepared AND p.event_type='BACKUP' AND p.outcome='PREPARED'
AND a.event_guid=$persisted AND a.event_type='BACKUP' AND a.outcome='PERSISTED'
AND p.actor_windows_sid=$sid AND a.actor_windows_sid=$sid AND a.details_json=$details
AND a.event_id>p.event_id;
""";
            cmd.Parameters.AddWithValue("$prepared",backup.PreparedReceiptId);
            cmd.Parameters.AddWithValue("$persisted",backup.PersistedReceiptId);
            cmd.Parameters.AddWithValue("$sid",sid);
            cmd.Parameters.AddWithValue("$details",details);
            if(Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture)!=1)
                throw new InvalidDataException("AUDIT_BACKUP_RECEIPT_MISSING");
        }
        RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
        byte[] plain=ProtectedData.Unprotect(ciphertext,BackupPurpose,DataProtectionScope.LocalMachine);
        try
        {
            var summary=RehearseImage(plain);
            if(summary!=backup.Summary)throw new InvalidDataException("AUDIT_BACKUP_RESTORE_MISMATCH");
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
            string receipt=Guid.NewGuid().ToString("N");
            using var db=Open();using var tx=db.BeginTransaction();
            using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$correlation,$now,$local,'RESTORE',$sid,'REHEARSED',$details,$version);
""",("$id",receipt),("$correlation",backup.PreparedReceiptId),("$now",Utc(now)),
                ("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",sid),("$details",JsonSerializer.Serialize(new{persistedReceiptId=backup.PersistedReceiptId,sha256=backup.Sha256})),("$version",Version)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_REHEARSAL_RECEIPT");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",receipt),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_REHEARSAL_RECEIPT");
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);tx.Commit();
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
            return new(summary,receipt);
        }
        finally{CryptographicOperations.ZeroMemory(plain);}
    }
}
