using System.Globalization;
using System.Runtime.Versioning;
using System.Text.Json;
using TeamsADBot.Core.Management;

namespace TeamsADBot.Core.Audit;

[SupportedOSPlatform("windows")]
public sealed record PreparedLocalRoleBootstrap(LocalManagerRoleRecord Record,string PendingSha256,string ReceiptId);

public sealed partial class OperationLedger
{
    // Records the exact protected pending record before any future promotion.
    // The supplied checks must be implemented by the native installer under
    // exclusive ownership. This receipt is historical intent, NEVER activation.
    [SupportedOSPlatform("windows")]
    public PreparedLocalRoleBootstrap PrepareLocalRoleBootstrap(LocalManagerRoleRecord record,string pendingSha256,
        Func<LocalManagerPeer?> currentPeer,Func<LocalManagerRoleRecord,string,bool> approvedPending,
        Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(currentPeer);
        ArgumentNullException.ThrowIfNull(approvedPending);
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        string details=BootstrapDetails(record,pendingSha256);
        string id=record.ApprovalReference.ToString("N");
        void Recheck()
        {
            if(!exclusiveMaintenance()||currentPeer()!=new LocalManagerPeer(record.ActorSid,true)||
                !approvedPending(record,pendingSha256))
                throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_REVOKED");
        }
        Recheck();
        using var db=Open();using var tx=db.BeginTransaction();
        using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$id,$now,$local,'LOCAL_ROLE_BOOTSTRAP',$actor,'PREPARED',$details,$version);
""",("$id",id),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
            ("$actor",record.ActorSid),("$details",details),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECEIPT_FAILED");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",
            ("$id",id),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECEIPT_FAILED");
        Recheck();tx.Commit();Recheck();
        return new(record,pendingSha256,id);
    }

    // An exact receipt/outbox match is necessary but insufficient for promotion.
    // It does not prove current file ACLs, current administrator, or approval.
    [SupportedOSPlatform("windows")]
    public bool HasPreparedLocalRoleBootstrap(PreparedLocalRoleBootstrap receipt)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        string details=BootstrapDetails(receipt.Record,receipt.PendingSha256);
        if(receipt.ReceiptId!=receipt.Record.ApprovalReference.ToString("N"))return false;
        using var db=Open();
        using var cmd=db.CreateCommand();
        cmd.CommandText="""
SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid
WHERE e.event_guid=$id AND e.correlation_id=$id AND e.actor_windows_sid=$actor
 AND e.event_type='LOCAL_ROLE_BOOTSTRAP' AND e.outcome='PREPARED' AND e.details_json=$details;
""";
        cmd.Parameters.AddWithValue("$id",receipt.ReceiptId);
        cmd.Parameters.AddWithValue("$actor",receipt.Record.ActorSid);
        cmd.Parameters.AddWithValue("$details",details);
        return Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture)==1;
    }

    [SupportedOSPlatform("windows")]
    private static string BootstrapDetails(LocalManagerRoleRecord record,string pendingSha256)
    {
        ArgumentNullException.ThrowIfNull(record);
        if(record.Snapshot.Revision!=1||!record.Snapshot.Grants.Values.Contains(LocalManagerRole.Administrator)||
            pendingSha256 is null||pendingSha256.Length!=64||
            !pendingSha256.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F'))
            throw new ArgumentException("LOCAL_ROLE_BOOTSTRAP_BINDING_INVALID");
        return JsonSerializer.Serialize(new{revision=record.Snapshot.Revision,serviceSid=record.Snapshot.ServiceSid,
            pendingSha256,grants=record.Snapshot.Grants.OrderBy(g=>g.Key,StringComparer.Ordinal)
                .Select(g=>new{sid=g.Key,role=g.Value.ToString()})});
    }
}
