using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;

namespace TeamsADBot.Core.Audit;

// Only a trusted local administrator boundary may supply the current SID.
// No HTTP route, file-saving UI or IPC is registered by this component.
public sealed record AuditCsvFilter(DateTimeOffset FromUtc,DateTimeOffset UntilUtc,
    Guid? ActorOid=null,Guid? TargetGuid=null,string? OperationId=null,string? Outcome=null,int MaximumRows=1000);
public sealed record AuditCsvResult(string Csv,int Rows,string ReceiptId);

public sealed partial class OperationLedger
{
    private static bool AuditToken(string value)=>value.Length is >0 and <=64 &&
        value.All(c=>char.IsAsciiLetterUpper(c)||char.IsAsciiDigit(c)||c=='_');
    private static bool LocalSid(string sid)=>sid.Length is >0 and <=184 &&
        sid.StartsWith("S-1-5-21-",StringComparison.Ordinal)&&
        sid.Split('-').Skip(4).Count()==4&&sid.Split('-').Skip(4).All(x=>uint.TryParse(x,NumberStyles.None,CultureInfo.InvariantCulture,out _));

    // Always quote cells and neutralize formulas, even after leading whitespace.
    // No raw request text or arbitrary audit details are selected by this API.
    internal static string CsvCell(string value)
    {
        var cleaned=new string(value.Select(c=>char.IsControl(c)?' ':c).ToArray());
        var trimmed=cleaned.TrimStart();
        if(trimmed.Length>0&&"=+-@".Contains(trimmed[0]))cleaned="'"+cleaned;
        return "\""+cleaned.Replace("\"","\"\"")+"\"";
    }

    public AuditCsvResult PrepareAuditCsv(AuditCsvFilter filter,Func<string?> currentApprovedLocalAdministratorSid,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentNullException.ThrowIfNull(currentApprovedLocalAdministratorSid);
        string? sid=currentApprovedLocalAdministratorSid();
        if(sid is null||!LocalSid(sid))throw new UnauthorizedAccessException("AUDIT_EXPORT_ADMIN_REQUIRED");
        if(filter.UntilUtc<=filter.FromUtc||filter.UntilUtc-filter.FromUtc>TimeSpan.FromDays(90)||
            filter.MaximumRows is <1 or >1000||filter.ActorOid==Guid.Empty||filter.TargetGuid==Guid.Empty||
            (filter.OperationId is not null&&(filter.OperationId.Length!=32||!filter.OperationId.All(Uri.IsHexDigit)))||
            (filter.Outcome is not null&&!AuditToken(filter.Outcome)))
            throw new ArgumentException("AUDIT_EXPORT_FILTER_INVALID");

        using var db=Open();using var tx=db.BeginTransaction();
        var csv=new StringBuilder("event_guid,operation_id,timestamp_utc,timestamp_ist,event_type,actor_oid,target_guid,outcome,app_version\r\n");
        int count=0;
        using(var cmd=Command(db,tx,"""
SELECT event_guid,coalesce(operation_id,''),timestamp_utc,event_type,
 coalesce(actor_oid,''),coalesce(target_guid,''),outcome,app_version
FROM audit_events
WHERE timestamp_utc >= $from AND timestamp_utc < $until
 AND ($actor IS NULL OR actor_oid=$actor) AND ($target IS NULL OR target_guid=$target)
 AND ($operation IS NULL OR operation_id=$operation) AND ($outcome IS NULL OR outcome=$outcome)
ORDER BY timestamp_utc,event_id LIMIT $limit;
""",("$from",Utc(filter.FromUtc)),("$until",Utc(filter.UntilUtc)),
            ("$actor",(object?)filter.ActorOid?.ToString("D")??DBNull.Value),
            ("$target",(object?)filter.TargetGuid?.ToString("D")??DBNull.Value),
            ("$operation",(object?)filter.OperationId?.ToUpperInvariant()??DBNull.Value),
            ("$outcome",(object?)filter.Outcome??DBNull.Value),("$limit",filter.MaximumRows+1)))
        using(var reader=cmd.ExecuteReader())
        {
            while(reader.Read())
            {
                if(++count>filter.MaximumRows)throw new InvalidOperationException("AUDIT_EXPORT_NARROW_FILTER");
                var v=Enumerable.Range(0,8).Select(reader.GetString).ToArray();
                if(!Guid.TryParseExact(v[0],"N",out _)||
                    (v[1].Length!=0&&(v[1].Length!=32||!v[1].All(Uri.IsHexDigit)))||
                    !DateTimeOffset.TryParseExact(v[2],"yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out var time)||
                    !AuditToken(v[3])||
                    (v[4].Length!=0&&!Guid.TryParseExact(v[4],"D",out _))||
                    (v[5].Length!=0&&!Guid.TryParseExact(v[5],"D",out _))||
                    !AuditToken(v[6])||!System.Version.TryParse(v[7],out _))
                    throw new InvalidDataException("AUDIT_EXPORT_ROW_INVALID");
                csv.AppendJoin(",",new[]{v[0],v[1],Utc(time),time.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture),
                    v[3],v[4],v[5],v[6],v[7]}.Select(CsvCell)).Append("\r\n");
            }
        }
        if(!string.Equals(currentApprovedLocalAdministratorSid(),sid,StringComparison.Ordinal))
            throw new UnauthorizedAccessException("AUDIT_EXPORT_ADMIN_REVOKED");
        // Receipt proves preparation, not actual protected file delivery.
        string receipt=Guid.NewGuid().ToString("N");
        using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$id,$now,$local,'AUDIT_EXPORT',$sid,'PREPARED','{}',$version);
""",("$id",receipt),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
            ("$sid",sid),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_RECEIPT_FAILED");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",receipt),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPORT_RECEIPT_FAILED");
        tx.Commit();
        if(!string.Equals(currentApprovedLocalAdministratorSid(),sid,StringComparison.Ordinal))
            throw new UnauthorizedAccessException("AUDIT_EXPORT_ADMIN_REVOKED");
        return new(csv.ToString(),count,receipt);
    }
}
