using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Audit;

// Local-only administrative installation evidence. Do not serialize the
// approval record, its scope/draft digest, credentials or exception text.
public sealed record InstallAuditBinding(Guid ApprovalId,string AdministratorSid);
public enum InstallAuditOutcome { RegisteredDisabled, TrialVerifiedStopped, RunningWriteDisabled, ReconciliationRequired }
public sealed partial class OperationLedger
{
    private static string InstallAuditKey(InstallAuditBinding binding)
    {
        ArgumentNullException.ThrowIfNull(binding);
        var parts=binding.AdministratorSid.Split('-');
        if(binding.ApprovalId==Guid.Empty||parts.Length!=8||parts[0]!="S"||parts[1]!="1"||parts[2]!="5"||parts[3]!="21"||
            parts.Skip(4).Any(p=>!uint.TryParse(p,NumberStyles.None,CultureInfo.InvariantCulture,out uint n)||p!=n.ToString(CultureInfo.InvariantCulture)))
            throw new ArgumentException("INSTALL_AUDIT_BINDING_INVALID");
        return binding.ApprovalId.ToString("N");
    }
    public void PrepareInstallAudit(InstallAuditBinding binding,DateTimeOffset now)
        =>WriteInstallAudit(binding,null,now);
    public void FinishInstallAudit(InstallAuditBinding binding,InstallAuditOutcome outcome,DateTimeOffset now)
    {
        if(!Enum.IsDefined(outcome))throw new ArgumentException("INSTALL_AUDIT_OUTCOME_INVALID");
        WriteInstallAudit(binding,outcome,now);
    }
    private void WriteInstallAudit(InstallAuditBinding binding,InstallAuditOutcome? outcome,DateTimeOffset now)
    {
        string key=InstallAuditKey(binding);
        RequireOperationalRetainedStorage();
        using(var db=Open())
        using(var tx=db.BeginTransaction(deferred:false))
        {
            long count=Count(db,tx,"SELECT count(*) FROM audit_events WHERE correlation_id=$key AND event_type IN ('INSTALL_INTENT','INSTALL_OUTCOME');",("$key",key));
            if(outcome is null?count!=0:count!=1||Count(db,tx,"""
SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid
WHERE e.correlation_id=$key AND e.event_type='INSTALL_INTENT' AND e.outcome='PREPARED'
AND e.actor_windows_sid=$sid AND e.timestamp_utc<=$now AND e.timestamp_utc=o.created_utc;
""",("$key",key),("$sid",binding.AdministratorSid),("$now",Utc(now)))!=1)
                throw new InvalidOperationException("INSTALL_AUDIT_SEQUENCE");
            string eventId=Guid.NewGuid().ToString("N");
            string type=outcome is null?"INSTALL_INTENT":"INSTALL_OUTCOME";
            string disposition=outcome?.ToString()??"PREPARED";
            using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
VALUES($event,$key,$now,$local,$type,$sid,$outcome,$details,$version);
""",("$event",eventId),("$key",key),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$type",type),("$sid",binding.AdministratorSid),("$outcome",disposition),("$details",JsonSerializer.Serialize(new{mode="WriteDisabled"})),("$version",Version)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("INSTALL_AUDIT_EVENT_FAILED");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($event,$now);",("$event",eventId),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("INSTALL_AUDIT_OUTBOX_FAILED");
            RequireOperationalRetainedStorage();
            tx.Commit();
        }
        RequireOperationalRetainedStorage();
    }
}
