using System.Globalization;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // One durable intent per approval ID, across process restarts. A repeated
    // or uncertain intent is not retried. No credentials, endpoint, domain or
    // raw child output in either receipt or its outbox projection.
    public string RecordTunnelPilot(Guid approvalId,string serviceSid,string outcome,DateTimeOffset now,Func<bool> current,bool readOnly=false)
    {
        if(retainedStorageApproved is null||approvalId==Guid.Empty||SearchSid(serviceSid)!=serviceSid||
            outcome is not ("PREPARED" or "SUCCESS_VERIFIED" or "BLOCKED" or "FAILED" or "NO_OP" or "OUTCOME_UNKNOWN")||!current())
            throw new UnauthorizedAccessException("TUNNEL_PILOT_AUDIT_DENIED");
        RequireOperationalRetainedStorage();
        string key=approvalId.ToString("N"),id=outcome=="PREPARED"?key:Guid.NewGuid().ToString("N");
        string details=readOnly?"{\"mode\":\"READ_ONLY_TEAMS_ENDPOINT\"}":"{\"mode\":\"CLOSED_ENDPOINT_TEST\"}";
        using(var db=Open())
        using(var tx=db.BeginTransaction(deferred:false))
        {
            string sql=outcome=="PREPARED"?"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'TUNNEL_HEALTH',$sid,$outcome,$details,$version
WHERE NOT EXISTS(SELECT 1 FROM audit_events WHERE correlation_id=$key AND event_type='TUNNEL_HEALTH');
""":"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'TUNNEL_HEALTH',$sid,$outcome,$details,$version
FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid
WHERE e.event_guid=$key AND e.correlation_id=$key AND e.event_type='TUNNEL_HEALTH' AND e.outcome='PREPARED'
AND e.actor_windows_sid=$sid AND e.details_json=$details
AND NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.correlation_id=$key AND a.event_type='TUNNEL_HEALTH'
AND a.outcome IN ('BLOCKED','FAILED','NO_OP','OUTCOME_UNKNOWN'));
""";
            using(var evt=Command(db,tx,sql,("$id",id),("$key",key),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",serviceSid),("$outcome",outcome),("$details",details),("$version",Version)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("TUNNEL_PILOT_AUDIT_SEQUENCE");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",id),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("TUNNEL_PILOT_AUDIT_OUTBOX");
            if(!current())throw new UnauthorizedAccessException("TUNNEL_PILOT_AUDIT_REVOKED");
            RequireOperationalRetainedStorage();tx.Commit();
        }
        RequireOperationalRetainedStorage();
        if(!current())throw new UnauthorizedAccessException("TUNNEL_PILOT_AUDIT_REVOKED");
        return id;
    }

    // Require the exact read-only tunnel's durable PREPARED receipt and a
    // latest successful probe with both outbox rows. A terminal receipt,
    // closed-only test, storage failure or missing evidence never qualifies.
    // Native live child/process/approval checks are independently mandatory.
    public bool IsCurrentReadOnlyTunnelProof(Guid approvalId,string serviceSid)
    {
        if(retainedStorageApproved is null||approvalId==Guid.Empty||SearchSid(serviceSid)!=serviceSid)return false;
        try
        {
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            bool matched=Count(db,tx,"""
SELECT count(*) FROM audit_events p
JOIN audit_events a ON a.correlation_id=p.correlation_id
JOIN audit_export_outbox po ON po.event_guid=p.event_guid
JOIN audit_export_outbox ao ON ao.event_guid=a.event_guid
WHERE p.event_guid=$key AND p.correlation_id=$key AND p.event_type='TUNNEL_HEALTH'
 AND p.outcome='PREPARED' AND p.actor_windows_sid=$sid AND p.details_json='{"mode":"READ_ONLY_TEAMS_ENDPOINT"}'
 AND a.event_type=p.event_type AND a.outcome='SUCCESS_VERIFIED' AND a.actor_windows_sid=$sid AND a.details_json=p.details_json
 AND a.event_id>p.event_id
 AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_type='TUNNEL_HEALTH' AND n.correlation_id=$key AND n.event_id>a.event_id)
 AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_type='TUNNEL_HEALTH' AND n.correlation_id=$key
     AND n.outcome IN ('BLOCKED','FAILED','NO_OP','OUTCOME_UNKNOWN'))
 AND NOT EXISTS(SELECT 1 FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL)
 AND (SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL)<10000;
""",("$key",approvalId.ToString("N")),("$sid",serviceSid))==1;
            RequireOperationalRetainedStorage();return matched;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }

}
