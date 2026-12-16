using System.Globalization;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    public string RecordManagerChange(Guid correlation,string action,string outcome,string? oldDigest,string? newDigest,
        Func<string?> admin,Func<bool> current,DateTimeOffset now)
    {
        if(correlation==Guid.Empty||action is not ("START" or "STOP" or "RESTART" or "ENGINEER_DRAFT" or "REPAIR" or "UNINSTALL" or "IPC_ACL" or "READ_ONLY_CONFIG" or "BROWSER_KEY_RING")||
            outcome is not ("PREPARED" or "APPLIED" or "OUTCOME_UNKNOWN"))
            throw new ArgumentException("MANAGER_CHANGE_INVALID");
        bool Hash(string? h)=>h is not null&&h.Length==64&&h.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
        if((action is "ENGINEER_DRAFT" or "IPC_ACL" or "READ_ONLY_CONFIG")?(!Hash(oldDigest)||!Hash(newDigest)):(oldDigest is not null||newDigest is not null))
            throw new ArgumentException("MANAGER_CHANGE_DIGEST");
        string sid=BackupAdmin(admin,current());
        string key=correlation.ToString("N"),id=Guid.NewGuid().ToString("N");
        string details=JsonSerializer.Serialize(new{action,oldDigest,newDigest,reason="EXPLICIT_APPROVED_LOCAL_MAINTENANCE"});
        using var db=Open();using var tx=db.BeginTransaction();
        string sql=outcome=="PREPARED"?"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
WHERE NOT EXISTS(SELECT 1 FROM audit_events WHERE correlation_id=$key AND event_type='MANAGER_CHANGE');
""":"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid
WHERE e.correlation_id=$key AND e.event_type='MANAGER_CHANGE' AND e.outcome='PREPARED'
AND e.actor_windows_sid=$sid AND e.details_json=$details
AND NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.correlation_id=$key AND a.event_type='MANAGER_CHANGE' AND a.outcome<>'PREPARED');
""";
        using(var evt=Command(db,tx,sql,("$id",id),("$key",key),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),("$sid",sid),("$outcome",outcome),("$details",details),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("MANAGER_CHANGE_SEQUENCE");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",id),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("MANAGER_CHANGE_OUTBOX");
        RecheckBackup(admin,current,sid);tx.Commit();RecheckBackup(admin,current,sid);
        return id;
    }
}
