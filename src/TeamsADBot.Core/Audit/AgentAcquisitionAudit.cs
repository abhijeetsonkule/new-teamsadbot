using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    public string RecordAgentAcquisition(AgentAcquisitionApproval approval,Func<string?> administrator,Func<bool> current,
        bool applied,DateTimeOffset now,string mode="DOWNLOAD",string? pathSha256=null)
    {
        ArgumentNullException.ThrowIfNull(approval);
        string sid=BackupAdmin(administrator,current());
        if(!approval.Release.IsValid||approval.ApprovalId==Guid.Empty||
            mode is not ("DOWNLOAD" or "EXISTING")||
            (mode=="DOWNLOAD"?pathSha256 is not null:pathSha256 is null||pathSha256.Length!=64||
                !pathSha256.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F')))
            throw new InvalidDataException("AGENT_AUDIT_BINDING");
        string id=applied?Guid.NewGuid().ToString("N"):approval.ApprovalId.ToString("N"),correlation=approval.ApprovalId.ToString("N");
        string details=JsonSerializer.Serialize(new{installation=approval.InstallationId.ToString("D"),version=approval.Release.Version,
            sha256=approval.Release.ExeSha256.ToUpperInvariant(),mode,pathSha256});
        using var db=Open();using var tx=db.BeginTransaction();
        string sql=applied?"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$correlation,$now,$local,'AGENT_ACQUISITION',$sid,'APPLIED',$details,$version
FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid
WHERE e.event_guid=$correlation AND e.event_type='AGENT_ACQUISITION' AND e.outcome='PREPARED'
AND e.actor_windows_sid=$sid AND e.details_json=$details
AND NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.correlation_id=$correlation AND a.event_type='AGENT_ACQUISITION' AND a.outcome='APPLIED');
""":"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$correlation,$now,$local,'AGENT_ACQUISITION',$sid,'PREPARED',$details,$version);
""";
        using(var evt=Command(db,tx,sql,("$id",id),("$correlation",correlation),("$now",Utc(now)),
            ("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),("$sid",sid),("$details",details),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("AGENT_AUDIT_INTENT");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",id),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("AGENT_AUDIT_OUTBOX");
        RecheckBackup(administrator,current,sid);tx.Commit();RecheckBackup(administrator,current,sid);
        return id;
    }
}
