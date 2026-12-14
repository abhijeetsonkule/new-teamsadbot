using System.Globalization;
using System.Text;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public sealed record AuditExportResult(int Exported,bool Blocked,string? ErrorCode);

public sealed partial class OperationLedger
{
    private sealed record ExportEvent(string EventGuid,string? OperationId,string? CorrelationId,
        string TimestampUtc,string TimestampLocal,string EventType,string Outcome,string AppVersion);

    // Fixture entry point. Installed service uses the protected variant.
    public AuditExportResult ExportPending(string approvedDirectory,DateTimeOffset now,int maximum=100)=>
        ExportPendingProtected(approvedDirectory,now,()=>true,(_,_)=>true,maximum);

    // Single service exporter, durable outbox. A flush followed by lost
    // acknowledgement can duplicate the stable GUID, never replay AD.
    // Callback's second argument requires an existing protected regular file.
    public AuditExportResult ExportPendingProtected(string approvedDirectory,DateTimeOffset now,
        Func<bool> currentStorage,Func<string,bool,bool> approvedFile,int maximum=25,long dailyByteLimit=64L*1024*1024)
    {
        ArgumentNullException.ThrowIfNull(currentStorage);ArgumentNullException.ThrowIfNull(approvedFile);
        if(!Path.IsPathFullyQualified(approvedDirectory)||!System.IO.Directory.Exists(approvedDirectory)||
            maximum is <1 or >100||dailyByteLimit is <1024 or >1024L*1024*1024)
            throw new ArgumentException("Approved audit directory and bounded batch required.");
        int exported=0;
        for(int i=0;i<maximum;i++)
        {
            if(!currentStorage())return new(exported,true,"AUDIT_EXPORT_STORAGE");
            using var db=Open();using var tx=db.BeginTransaction();
            string? originalId=null,operation=null,correlation=null,utc=null,type=null,outcome=null,version=null;
            using(var cmd=Command(db,tx,"""
SELECT e.event_guid,e.operation_id,e.correlation_id,e.timestamp_utc,e.event_type,e.outcome,e.app_version
FROM audit_export_outbox o JOIN audit_events e ON e.event_guid=o.event_guid
WHERE o.exported_utc IS NULL ORDER BY e.event_id LIMIT 1;
"""))
            using(var reader=cmd.ExecuteReader())
                if(reader.Read())
                {
                    string? Get(int n)=>reader.IsDBNull(n)?null:reader.GetString(n);
                    originalId=Get(0);operation=Get(1);correlation=Get(2);utc=Get(3);
                    type=Get(4);outcome=Get(5);version=Get(6);
                }
            if(originalId is null){tx.Commit();return new(exported,false,null);}
            string? failure=null;
            string? id=SearchId(originalId);
            if(id is null)failure="AUDIT_EVENT_ID_INVALID";
            else if(!DateTimeOffset.TryParseExact(utc,"O",CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var time)||
                time.Offset!=TimeSpan.Zero)failure="AUDIT_TIMESTAMP_INVALID";
            else
            {
                var item=new ExportEvent(id,SearchId(operation),SearchId(correlation),Utc(time),
                    time.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture),
                    type is not null&&SearchEvents.Contains(type)?type:"OTHER",
                    outcome is not null&&SearchOutcomes.Contains(outcome)?outcome:"OTHER",
                    version==Version?Version:"OTHER");
                byte[] bytes=Encoding.UTF8.GetBytes(JsonSerializer.Serialize(item)+"\n");
                string file=Path.Combine(approvedDirectory,"audit-"+time.UtcDateTime.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)+".jsonl");
                try
                {
                    if(!currentStorage()||!approvedFile(file,false))failure="AUDIT_EXPORT_STORAGE";
                    else
                    {
                        using var stream=new FileStream(file,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.Read);
                        if(!approvedFile(file,true)||!currentStorage())failure="AUDIT_EXPORT_STORAGE";
                        else if(stream.Length>dailyByteLimit-bytes.Length)failure="AUDIT_EXPORT_DISK_LIMIT";
                        else if(stream.Length>0)
                        {
                            stream.Seek(-1,SeekOrigin.End);
                            if(stream.ReadByte()!=10)failure="AUDIT_TRUNCATED_TAIL";
                        }
                        if(failure is null)
                        {
                            stream.Seek(0,SeekOrigin.End);stream.Write(bytes);stream.Flush(flushToDisk:true);
                            if(!approvedFile(file,true)||!currentStorage())failure="AUDIT_EXPORT_STORAGE";
                        }
                    }
                }
                catch(IOException){failure="AUDIT_EXPORT_IO";}
                catch(UnauthorizedAccessException){failure="AUDIT_EXPORT_ACCESS";}
            }
            if(!currentStorage())return new(exported,true,"AUDIT_EXPORT_STORAGE");
            using var update=Command(db,tx,"""
UPDATE audit_export_outbox SET attempt_count=CASE WHEN attempt_count<2147483647 THEN attempt_count+1 ELSE attempt_count END,
 last_error_code=$error,exported_utc=$exported WHERE event_guid=$id AND exported_utc IS NULL;
""",("$error",(object?)failure??DBNull.Value),("$exported",failure is null?(object)Utc(now):DBNull.Value),("$id",originalId));
            if(update.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_CONFLICT");
            if(!currentStorage())return new(exported,true,"AUDIT_EXPORT_STORAGE");
            tx.Commit();
            if(failure is not null)return new(exported,true,failure);
            exported++;
        }
        return new(exported,false,null);
    }
}
