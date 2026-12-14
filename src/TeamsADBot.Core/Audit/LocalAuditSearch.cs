using System.Globalization;
using System.Text;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public sealed record AuditSearchQuery(DateTimeOffset FromUtc,DateTimeOffset ToUtc,string? RequestId=null,
    string? ActorId=null,string? TargetId=null,string? Outcome=null,int Limit=500);
public sealed record AuditSearchRow(string EventId,string? RequestId,string? CorrelationId,string Utc,string Ist,
    string EventType,string Outcome,string? ActorOid,string? ActorSid,string? TargetId);
public sealed record AuditSearchResult(IReadOnlyList<AuditSearchRow> Rows,bool Truncated,string ReceiptId);
public sealed record LocalAuditReview(AuditSearchResult Search,string? ExportFile,string? Sha256,string? ExportReceiptId,AuditOutboxHealth? Outbox=null);

public sealed partial class OperationLedger
{
    private static readonly HashSet<string> SearchEvents=new(StringComparer.Ordinal)
    {
        "AUTH_DENIED","COMMAND_ACCEPTED","TARGET_RESOLVED","GUARD_BLOCKED","CONFIRMATION_CREATED",
        "CONFIRMATION_EXPIRED","CONFIRMATION_CANCELLED","DUPLICATE_IGNORED","WRITE_INTENT","WRITE_RESULT",
        "POST_VERIFY","NO_ACTION_ALREADY_UNLOCKED","RECONCILIATION","RESPONSE_DELIVERY","HANDOVER_READY",
        "HANDOVER_RESPONSE_SENT","HANDOVER_EXPIRED","HANDOVER_UNKNOWN","CONFIG_CHANGE","ROLE_CHANGE",
        "SERVICE_START","SERVICE_STOP","TUNNEL_HEALTH","BACKUP","RESTORE","AUDIT_EXPORT","AUDIT_SEARCH",
        "MANAGER_CHANGE","AGENT_ACQUISITION","EMERGENCY_DISABLE","LOCAL_ROLE_BOOTSTRAP","LOCAL_ROLE_CHANGE","DISABLED_STARTUP","INSTALLATION"
    };
    private static readonly HashSet<string> SearchOutcomes=new(StringComparer.Ordinal)
    {
        "REQUESTED","AWAITING_CONFIRMATION","CONFIRMED","EXECUTING","SUCCESS_VERIFIED","SUCCESS_UNVERIFIED",
        "PARTIAL_SUCCESS","OUTCOME_UNKNOWN","FAILED","BLOCKED","NO_OP","EXPIRED","CANCELLED","PREPARED",
        "APPLIED","PERSISTED","REHEARSED","MARKER_PERSISTED","READ","READY","SUCCESS","DENIED","ACCEPTED",
        "UNKNOWN","VERIFIED","PENDING","SENT","DELIVERED","CREATED","DUPLICATE","NOT_FOUND","INVALID"
    };
    private static string? SearchId(string? value)=>
        value is not null&&value.Length is 32 or 36&&Guid.TryParse(value,out var id)&&id!=Guid.Empty?id.ToString("N"):null;
    private static string? SearchSid(string? value)
    {
        if(value is null||value.Length>184||!value.StartsWith("S-1-5-21-",StringComparison.Ordinal))return null;
        var parts=value.Split('-');
        return parts.Length==8&&parts.Skip(4).All(p=>uint.TryParse(p,NumberStyles.None,CultureInfo.InvariantCulture,out var n)&&
            p==n.ToString(CultureInfo.InvariantCulture))?value:null;
    }
    private static string? FilterId(string? value)
    {
        if(string.IsNullOrEmpty(value))return null;
        return SearchId(value)??throw new ArgumentException("AUDIT_FILTER_ID_INVALID");
    }
    public AuditSearchResult SearchLocalAudit(AuditSearchQuery query,Func<string?> currentApprovedAdminSid,
        Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(query);ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        if(query.FromUtc.Offset!=TimeSpan.Zero||query.ToUtc.Offset!=TimeSpan.Zero||
            query.ToUtc<=query.FromUtc||query.ToUtc-query.FromUtc>TimeSpan.FromDays(31)||query.Limit is <1 or >500)
            throw new ArgumentException("AUDIT_FILTER_RANGE_INVALID");
        string? request=FilterId(query.RequestId),target=FilterId(query.TargetId),actorOid=null,actorSid=null;
        if(!string.IsNullOrEmpty(query.ActorId))
        {
            actorOid=SearchId(query.ActorId);actorSid=SearchSid(query.ActorId);
            if(actorOid is null&&actorSid is null)throw new ArgumentException("AUDIT_FILTER_ACTOR_INVALID");
        }
        string? outcome=string.IsNullOrEmpty(query.Outcome)?null:query.Outcome;
        if(outcome is not null&&!SearchOutcomes.Contains(outcome))throw new ArgumentException("AUDIT_FILTER_OUTCOME_INVALID");
        string admin=BackupAdmin(currentApprovedAdminSid,exclusiveMaintenance());
        var rows=new List<AuditSearchRow>();
        using(var db=Open())
        using(var cmd=db.CreateCommand())
        {
            cmd.CommandText="""
SELECT event_guid,operation_id,correlation_id,timestamp_utc,event_type,outcome,actor_oid,actor_windows_sid,target_guid
FROM audit_events WHERE timestamp_utc >= $from AND timestamp_utc < $to
AND ($request IS NULL OR lower(replace(operation_id,'-',''))=$request OR lower(replace(correlation_id,'-',''))=$request OR lower(replace(event_guid,'-',''))=$request)
AND ($actorOid IS NULL OR lower(replace(actor_oid,'-',''))=$actorOid)
AND ($actorSid IS NULL OR actor_windows_sid=$actorSid)
AND ($target IS NULL OR lower(replace(target_guid,'-',''))=$target)
AND ($outcome IS NULL OR outcome=$outcome)
ORDER BY timestamp_utc DESC,event_id DESC LIMIT $limit;
""";
            cmd.Parameters.AddWithValue("$from",Utc(query.FromUtc));cmd.Parameters.AddWithValue("$to",Utc(query.ToUtc));
            cmd.Parameters.AddWithValue("$request",(object?)request??DBNull.Value);
            cmd.Parameters.AddWithValue("$actorOid",(object?)actorOid??DBNull.Value);
            cmd.Parameters.AddWithValue("$actorSid",(object?)actorSid??DBNull.Value);
            cmd.Parameters.AddWithValue("$target",(object?)target??DBNull.Value);
            cmd.Parameters.AddWithValue("$outcome",(object?)outcome??DBNull.Value);
            cmd.Parameters.AddWithValue("$limit",query.Limit+1);
            using var reader=cmd.ExecuteReader();
            while(reader.Read())
            {
                string? Get(int i)=>reader.IsDBNull(i)?null:reader.GetString(i);
                string id=SearchId(Get(0))??throw new InvalidDataException("AUDIT_EVENT_ID_INVALID");
                if(!DateTimeOffset.TryParseExact(Get(3),"O",CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var time)||
                    time.Offset!=TimeSpan.Zero)throw new InvalidDataException("AUDIT_EVENT_TIME_INVALID");
                string? type=Get(4),result=Get(5);
                rows.Add(new(id,SearchId(Get(1)),SearchId(Get(2)),Utc(time),
                    time.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture),
                    type is not null&&SearchEvents.Contains(type)?type:"OTHER",
                    result is not null&&SearchOutcomes.Contains(result)?result:"OTHER",
                    SearchId(Get(6)),SearchSid(Get(7)),SearchId(Get(8))));
            }
        }
        bool truncated=rows.Count>query.Limit;
        if(truncated)rows.RemoveAt(rows.Count-1);
        RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,admin);
        string receipt=MaintenanceReceipt(admin,"AUDIT_SEARCH","READ",now);
        RecheckBackup(currentApprovedAdminSid,exclusiveMaintenance,admin);
        return new(rows.AsReadOnly(),truncated,receipt);
    }
    // Only called with result of the typed query. No raw details, credentials,
    // free text, target names, DNs, or arbitrary input object serialization.
    private static void ValidateReviewRow(AuditSearchRow row)
    {
        if(SearchId(row.EventId)!=row.EventId||
            !DateTimeOffset.TryParseExact(row.Utc,"O",CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var t)||
            t.Offset!=TimeSpan.Zero||row.Ist!=t.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)||
            (row.EventType!="OTHER"&&!SearchEvents.Contains(row.EventType))||
            (row.Outcome!="OTHER"&&!SearchOutcomes.Contains(row.Outcome))||
            new[]{row.RequestId,row.CorrelationId,row.ActorOid,row.TargetId}.Any(x=>x is not null&&SearchId(x)!=x)||
            (row.ActorSid is not null&&SearchSid(row.ActorSid)!=row.ActorSid))
            throw new InvalidDataException("AUDIT_EXPORT_ROW_INVALID");
    }

    private static void ValidateReview(AuditSearchResult search)
    {
        ArgumentNullException.ThrowIfNull(search);
        if(search.Truncated||search.Rows.Count is <1 or >500)throw new InvalidOperationException("AUDIT_EXPORT_INCOMPLETE");
        foreach(var row in search.Rows)ValidateReviewRow(row);
    }

    public byte[] PrepareLocalAuditJsonl(AuditSearchResult search)
    {
        ValidateReview(search);
        var output=new StringBuilder();
        foreach(var row in search.Rows)output.Append(JsonSerializer.Serialize(row)).Append('\n');
        return Encoding.UTF8.GetBytes(output.ToString());
    }

    // Defense in depth: no raw text reaches CSV; every value must be typed
    // and validated, and formula-like cells are rejected rather than altered.
    private static string CsvReviewCell(string? value)
    {
        if(value is null)return "\"\"";
        if(value.Any(char.IsControl)||value.Length>0&&
            (char.IsWhiteSpace(value[0])||value[0] is '=' or '+' or '-' or '@'))
            throw new InvalidDataException("AUDIT_EXPORT_UNSAFE_CELL");
        return "\""+value.Replace("\"","\"\"")+"\"";
    }

    public byte[] PrepareLocalAuditCsv(AuditSearchResult search)
    {
        ValidateReview(search);
        var output=new StringBuilder("EventId,RequestId,CorrelationId,Utc,Ist,EventType,Outcome,ActorOid,ActorSid,TargetId\r\n");
        foreach(var row in search.Rows)
            output.Append(string.Join(",",new[]{row.EventId,row.RequestId,row.CorrelationId,row.Utc,row.Ist,
                row.EventType,row.Outcome,row.ActorOid,row.ActorSid,row.TargetId}.Select(CsvReviewCell))).Append("\r\n");
        return Encoding.UTF8.GetBytes(output.ToString());
    }
}
