using System.Globalization;
using System.Text;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public sealed record AuditExportResult(int Exported,bool Blocked,string? ErrorCode);

public sealed partial class OperationLedger
{
    private sealed record ExportEvent(string EventGuid,string OperationId,string CorrelationId,
        string TimestampUtc,string TimestampLocal,string EventType,string Outcome,string AppVersion);

    // Local single-service exporter; caller must provision protected ACLs.
    // Crash between durable append and commit may duplicate GUID; consumers dedup.
    public AuditExportResult ExportPending(string approvedDirectory,DateTimeOffset now,int maximum=100)
    {
        if(!Path.IsPathFullyQualified(approvedDirectory)||!System.IO.Directory.Exists(approvedDirectory)||maximum is <1 or >100)
            throw new ArgumentException("Approved audit directory and bounded batch required.");
        int exported=0;
        for(int i=0;i<maximum;i++)
        {
            using var db=Open();using var tx=db.BeginTransaction();
            ExportEvent? item=null;
            using(var cmd=Command(db,tx,"""
SELECT e.event_guid,coalesce(e.operation_id,''),e.correlation_id,e.timestamp_utc,e.timestamp_local,
 e.event_type,e.outcome,e.app_version
FROM audit_export_outbox o JOIN audit_events e ON e.event_guid=o.event_guid
WHERE o.exported_utc IS NULL ORDER BY e.event_id LIMIT 1;
"""))
            using(var reader=cmd.ExecuteReader())
                if(reader.Read())item=new(reader.GetString(0),reader.GetString(1),reader.GetString(2),reader.GetString(3),
                    reader.GetString(4),reader.GetString(5),reader.GetString(6),reader.GetString(7));
            if(item is null){tx.Commit();return new(exported,false,null);}
            string? failure=null;
            if(!DateTimeOffset.TryParse(item.TimestampUtc,CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var time))
                failure="AUDIT_TIMESTAMP_INVALID";
            else
            {
                string file=Path.Combine(approvedDirectory,"audit-"+time.UtcDateTime.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)+".jsonl");
                try
                {
                    using var stream=new FileStream(file,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.Read);
                    if(stream.Length>0)
                    {
                        stream.Seek(-1,SeekOrigin.End);
                        if(stream.ReadByte()!=10)failure="AUDIT_TRUNCATED_TAIL";
                    }
                    if(failure is null)
                    {
                        stream.Seek(0,SeekOrigin.End);
                        stream.Write(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(item)+"\n"));
                        stream.Flush(flushToDisk:true);
                    }
                }
                catch(IOException){failure="AUDIT_EXPORT_IO";}
                catch(UnauthorizedAccessException){failure="AUDIT_EXPORT_ACCESS";}
            }
            using var update=Command(db,tx,"""
UPDATE audit_export_outbox SET attempt_count=attempt_count+1,last_error_code=$error,
 exported_utc=$exported WHERE event_guid=$id AND exported_utc IS NULL;
""",("$error",(object?)failure??DBNull.Value),("$exported",failure is null?(object)Utc(now):DBNull.Value),("$id",item.EventGuid));
            if(update.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_CONFLICT");
            tx.Commit();
            if(failure is not null)return new(exported,true,failure);
            exported++;
        }
        return new(exported,false,null);
    }
}
