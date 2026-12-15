namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    public bool HasReadOnlyRevisionHistory()
    {
        using var db=Open();using var tx=db.BeginTransaction(deferred:true);
        return Count(db,tx,"SELECT count(*) FROM audit_events WHERE event_type='MANAGER_CHANGE' AND json_extract(details_json,'$.action')='READ_ONLY_CONFIG';")!=0;
    }
    // A new/pending/uncertain intent invalidates every previous runtime
    // revision. The exact latest APPLIED pair and both outbox rows must exist.
    public bool IsCurrentReadOnlyRevision(string packageSha256)
    {
        if(packageSha256.Length!=64||!packageSha256.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F'))return false;
        using var db=Open();using var tx=db.BeginTransaction(deferred:true);
        return Count(db,tx,"""
SELECT count(*) FROM audit_events a
JOIN audit_events p ON p.correlation_id=a.correlation_id
JOIN audit_export_outbox ao ON ao.event_guid=a.event_guid
JOIN audit_export_outbox po ON po.event_guid=p.event_guid
WHERE a.event_type='MANAGER_CHANGE' AND a.outcome='APPLIED'
AND json_extract(a.details_json,'$.action')='READ_ONLY_CONFIG'
AND json_extract(a.details_json,'$.newDigest')=$hash
AND p.event_type=a.event_type AND p.outcome='PREPARED' AND p.details_json=a.details_json
AND p.actor_windows_sid=a.actor_windows_sid AND p.event_id<a.event_id
AND (SELECT count(*) FROM audit_events x WHERE x.event_type='MANAGER_CHANGE' AND x.correlation_id=a.correlation_id)=2
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>a.event_id
 AND n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action')='READ_ONLY_CONFIG');
""",("$hash",packageSha256))==1;
    }
}
