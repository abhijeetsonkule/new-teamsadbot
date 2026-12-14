using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public enum AuditReviewFormat { None, Jsonl, Csv }
public sealed record PreparedAuditReviewExport(string ReceiptId,string SearchReceiptId,AuditReviewFormat Format,
    int Rows,int Bytes,string Sha256)
{
    public string FileName=>"audit-review-"+ReceiptId+(Format==AuditReviewFormat.Csv?".csv":".jsonl");
}

public sealed partial class OperationLedger
{
    private static string ReviewExportDetails(PreparedAuditReviewExport export)
    {
        if(SearchId(export.ReceiptId)!=export.ReceiptId||SearchId(export.SearchReceiptId)!=export.SearchReceiptId||
            export.ReceiptId==export.SearchReceiptId||export.Format is not (AuditReviewFormat.Jsonl or AuditReviewFormat.Csv)||
            export.Rows is <1 or >500||export.Bytes is <1 or >1048576||export.Sha256.Length!=64||
            !export.Sha256.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F'))
            throw new InvalidDataException("AUDIT_EXPORT_BINDING_INVALID");
        return JsonSerializer.Serialize(new{searchReceiptId=export.SearchReceiptId,format=export.Format.ToString(),
            rows=export.Rows,bytes=export.Bytes,sha256=export.Sha256,fileName=export.FileName});
    }
    // Preparation is bound to a prior audited search by the same current
    // administrator. Bytes come from the typed serializer, not arbitrary input.
    public (PreparedAuditReviewExport Receipt,byte[] Payload) PrepareAuditReviewExport(AuditSearchResult search,
        AuditReviewFormat format,Func<string?> currentApprovedAdminSid,Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        string sid=BackupAdmin(currentApprovedAdminSid,exclusiveMaintenance());
        byte[] bytes=format switch
        {
            AuditReviewFormat.Jsonl=>PrepareLocalAuditJsonl(search),
            AuditReviewFormat.Csv=>PrepareLocalAuditCsv(search),
            _=>throw new ArgumentException("AUDIT_EXPORT_FORMAT")
        };
        try
        {
            var receipt=new PreparedAuditReviewExport(Guid.NewGuid().ToString("N"),search.ReceiptId,format,search.Rows.Count,
                bytes.Length,Convert.ToHexString(SHA256.HashData(bytes)));
            string details=ReviewExportDetails(receipt);
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
            using var db=Open();using var tx=db.BeginTransaction();
            using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,e.event_guid,$now,$local,'AUDIT_EXPORT',$sid,'PREPARED',$details,$version
FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid
WHERE e.event_guid=$search AND e.event_type='AUDIT_SEARCH' AND e.outcome='READ' AND e.actor_windows_sid=$sid;
""",("$id",receipt.ReceiptId),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",sid),("$details",details),("$version",Version),("$search",receipt.SearchReceiptId)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_SEARCH_RECEIPT_MISSING");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",
                ("$id",receipt.ReceiptId),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_INTENT_FAILED");
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);tx.Commit();
            RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,sid);
            return (receipt,bytes);
        }
        catch{CryptographicOperations.ZeroMemory(bytes);throw;}
    }

    // The native caller pins and verifies the final file; this ledger method
    // checks the exact prepared metadata and prevents duplicate completion.
    public string CompleteAuditReviewExport(PreparedAuditReviewExport receipt,Func<string?> currentApprovedAdminSid,
        Func<bool> exclusiveMaintenance,Func<bool> verifiedFile,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(receipt);ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        ArgumentNullException.ThrowIfNull(verifiedFile);
        string details=ReviewExportDetails(receipt);
        bool Current()=>exclusiveMaintenance()&&verifiedFile();
        string sid=BackupAdmin(currentApprovedAdminSid,Current());
        RecheckBackup(currentApprovedAdminSid,Current,sid);
        string id=Guid.NewGuid().ToString("N");
        using var db=Open();using var tx=db.BeginTransaction();
        using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,p.event_guid,$now,$local,'AUDIT_EXPORT',$sid,'PERSISTED',$details,$version
FROM audit_events p JOIN audit_export_outbox po ON po.event_guid=p.event_guid
JOIN audit_events s ON s.event_guid=p.correlation_id JOIN audit_export_outbox so ON so.event_guid=s.event_guid
WHERE p.event_guid=$prepared AND p.event_type='AUDIT_EXPORT' AND p.outcome='PREPARED' AND p.actor_windows_sid=$sid
AND p.details_json=$details AND s.event_guid=$search AND s.event_type='AUDIT_SEARCH' AND s.outcome='READ' AND s.actor_windows_sid=$sid
AND NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.correlation_id=p.event_guid AND a.event_type='AUDIT_EXPORT' AND a.outcome='PERSISTED');
""",("$id",id),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
            ("$sid",sid),("$details",details),("$version",Version),("$prepared",receipt.ReceiptId),("$search",receipt.SearchReceiptId)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_INTENT_MISSING_OR_COMPLETED");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",
            ("$id",id),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_RECEIPT_FAILED");
        RecheckBackup(currentApprovedAdminSid,Current,sid);tx.Commit();
        RecheckBackup(currentApprovedAdminSid,Current,sid);
        return id;
    }
}
