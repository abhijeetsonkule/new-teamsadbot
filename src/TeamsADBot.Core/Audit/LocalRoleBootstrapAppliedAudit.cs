using System.Globalization;
using System.Runtime.Versioning;
using TeamsADBot.Core.Management;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // A completed filesystem promotion and a SQLite commit are not atomic.
    // This is a historical receipt only. The caller must keep the final file
    // inaccessible as role authority until a separate current-policy reader
    // proves the complete approved state. No automatic recovery or retry.
    [SupportedOSPlatform("windows")]
    public void RecordAppliedLocalRoleBootstrap(PreparedLocalRoleBootstrap receipt,
        Func<LocalManagerPeer?> currentPeer,Func<LocalManagerRoleRecord,string,bool> approved,
        Func<bool> exclusiveMaintenance,Func<bool> finalRecordVerified,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        ArgumentNullException.ThrowIfNull(currentPeer);
        ArgumentNullException.ThrowIfNull(approved);
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        ArgumentNullException.ThrowIfNull(finalRecordVerified);
        var record=receipt.Record;
        string details=BootstrapDetails(record,receipt.PendingSha256);
        string id=record.ApprovalReference.ToString("N");
        if(receipt.ReceiptId!=id)throw new ArgumentException("LOCAL_ROLE_BOOTSTRAP_BINDING_INVALID");
        void Check()
        {
            if(!exclusiveMaintenance()||currentPeer()!=new LocalManagerPeer(record.ActorSid,true)||
                !approved(record,receipt.PendingSha256)||!finalRecordVerified())
                throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_APPLY_BLOCKED");
        }
        Check();
        using var db=Open();using var tx=db.BeginTransaction();
        using(var prior=Command(db,tx,"""
SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid
WHERE e.event_guid=$id AND e.correlation_id=$id AND e.actor_windows_sid=$actor
 AND e.event_type='LOCAL_ROLE_BOOTSTRAP' AND e.outcome='PREPARED'
 AND e.details_json=$details AND e.timestamp_utc<=$now;
""",("$id",id),("$actor",record.ActorSid),("$details",details),("$now",Utc(now))))
            if(Convert.ToInt64(prior.ExecuteScalar(),CultureInfo.InvariantCulture)!=1)
                throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_INTENT_MISSING");
        // Exactly one initial bootstrap can be applied in an existing ledger.
        // Check the event itself even if its outbox is damaged or missing.
        using(var existing=Command(db,tx,"SELECT count(*) FROM audit_events WHERE event_type='LOCAL_ROLE_BOOTSTRAP' AND outcome='APPLIED';"))
            if(Convert.ToInt64(existing.ExecuteScalar(),CultureInfo.InvariantCulture)!=0)
                throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_ALREADY_APPLIED");
        string appliedId=Guid.NewGuid().ToString("N");
        using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
VALUES($event,$id,$now,$local,'LOCAL_ROLE_BOOTSTRAP',$actor,'APPLIED',$details,$version);
""",("$event",appliedId),("$id",id),("$now",Utc(now)),
            ("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
            ("$actor",record.ActorSid),("$details",details),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_APPLY_RECEIPT_FAILED");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($event,$now);",
            ("$event",appliedId),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_APPLY_RECEIPT_FAILED");
        Check();tx.Commit();Check();
    }

    // Historical evidence only; deliberately not a role authorization API.
    [SupportedOSPlatform("windows")]
    public bool HasAppliedLocalRoleBootstrap(PreparedLocalRoleBootstrap receipt)=>CheckAppliedLocalRoleBootstrap(receipt,false);

    [SupportedOSPlatform("windows")]
    private bool CheckAppliedLocalRoleBootstrap(PreparedLocalRoleBootstrap receipt,bool requireUncontested)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        string details=BootstrapDetails(receipt.Record,receipt.PendingSha256);
        if(receipt.ReceiptId!=receipt.Record.ApprovalReference.ToString("N"))return false;
        using var db=Open();
        using var cmd=db.CreateCommand();
        cmd.CommandText="""
SELECT count(*) FROM audit_events p
 JOIN audit_export_outbox po ON p.event_guid=po.event_guid
 JOIN audit_events a ON a.correlation_id=p.event_guid
 JOIN audit_export_outbox ao ON a.event_guid=ao.event_guid
WHERE p.event_guid=$id AND p.correlation_id=$id AND p.actor_windows_sid=$actor
 AND p.event_type='LOCAL_ROLE_BOOTSTRAP' AND p.outcome='PREPARED' AND p.details_json=$details
 AND a.actor_windows_sid=$actor AND a.event_type='LOCAL_ROLE_BOOTSTRAP' AND a.outcome='APPLIED'
 AND a.details_json=$details AND a.event_id>p.event_id AND a.timestamp_utc>=p.timestamp_utc
 AND (SELECT count(*) FROM audit_events WHERE event_type='LOCAL_ROLE_BOOTSTRAP' AND outcome='APPLIED')=1
 AND ($uncontested=0 OR ((SELECT count(*) FROM audit_events WHERE event_type='LOCAL_ROLE_BOOTSTRAP')=2
  AND NOT EXISTS(SELECT 1 FROM audit_events WHERE event_type='LOCAL_ROLE_CHANGE')));
""";
        cmd.Parameters.AddWithValue("$id",receipt.ReceiptId);
        cmd.Parameters.AddWithValue("$actor",receipt.Record.ActorSid);
        cmd.Parameters.AddWithValue("$details",details);
        cmd.Parameters.AddWithValue("$uncontested",requireUncontested?1:0);
        return Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture)==1;
    }
}
