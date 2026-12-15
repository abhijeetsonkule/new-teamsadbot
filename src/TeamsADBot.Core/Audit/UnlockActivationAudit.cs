using System.Globalization;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

// ServiceInstance is a fresh, server-owned random process identity. It must
// not be read from a request or recovered from an old receipt on restart.
public sealed record UnlockActivationBinding(Guid ApprovalId,long Revision,string ApprovalSha256,string RuntimePackageSha256,
    string TunnelApprovalSha256,Guid ServiceInstance,DateTimeOffset IssuedUtc,DateTimeOffset ExpiresUtc);

public sealed partial class OperationLedger
{
    private const string UnlockAction="UNLOCK_ACTIVATION";
    private static bool ValidUnlockBinding(UnlockActivationBinding b)=>b.ApprovalId!=Guid.Empty&&b.ServiceInstance!=Guid.Empty&&
        b.Revision>=3&&ActivationHash(b.ApprovalSha256)&&ActivationHash(b.RuntimePackageSha256)&&ActivationHash(b.TunnelApprovalSha256)&&
        b.IssuedUtc.Offset==TimeSpan.Zero&&b.ExpiresUtc.Offset==TimeSpan.Zero&&b.ExpiresUtc>b.IssuedUtc&&
        b.ExpiresUtc-b.IssuedUtc<=TimeSpan.FromHours(1);
    private static bool ActivationHash(string h)=>h is {Length:64}&&h.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static string UnlockDetails(UnlockActivationBinding b)=>JsonSerializer.Serialize(new{action=UnlockAction,
        revision=b.Revision,approvalDigest=b.ApprovalSha256,runtimeDigest=b.RuntimePackageSha256,tunnelDigest=b.TunnelApprovalSha256,
        serviceInstance=b.ServiceInstance.ToString("N"),issuedUtc=Utc(b.IssuedUtc),expiresUtc=Utc(b.ExpiresUtc)});

    // Protected native callers must independently establish mapped local admin,
    // current approval, exact process/tunnel, exclusive activation ownership and
    // the appropriate marker state. PREPARED requires persisted STOP; APPLIED
    // requires a verified release; BLOCKED requires persisted STOP. This method
    // never changes the marker or authorizes a write on its own.
    public string RecordUnlockActivation(UnlockActivationBinding b,string outcome,Func<string?> administrator,
        Func<bool> current,Func<bool> markerMatches,DateTimeOffset now)
    {
        if(!ValidUnlockBinding(b)||outcome is not ("PREPARED" or "APPLIED" or "BLOCKED" or "OUTCOME_UNKNOWN")||
            ((outcome is "PREPARED" or "APPLIED")&&(now<b.IssuedUtc||now>=b.ExpiresUtc)))
            throw new ArgumentException("UNLOCK_ACTIVATION_INVALID");
        bool Approved()=>current()&&markerMatches();
        string sid=BackupAdmin(administrator,Approved());
        RequireOperationalRetainedStorage();
        string key=b.ApprovalId.ToString("N"),id=Guid.NewGuid().ToString("N"),details=UnlockDetails(b);
        using(var db=Open())
        using(var tx=db.BeginTransaction(deferred:false))
        {
            // Never replay an approval, even with a changed process identity,
            // nor roll back a revision. A pending higher revision blocks old
            // activation immediately, even if the marker transition fails.
            const string prepare="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
WHERE NOT EXISTS(SELECT 1 FROM audit_events WHERE event_type='MANAGER_CHANGE' AND correlation_id=$key)
AND NOT EXISTS(SELECT 1 FROM audit_events WHERE event_type='MANAGER_CHANGE' AND json_extract(details_json,'$.action')='UNLOCK_ACTIVATION'
 AND (json_extract(details_json,'$.revision') >= $revision OR json_extract(details_json,'$.approvalDigest')=$digest));
""";
            const string apply="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
FROM audit_events p JOIN audit_export_outbox o ON o.event_guid=p.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED' AND p.details_json=$details AND p.actor_windows_sid=$sid
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>p.event_id AND
 (n.event_type='EMERGENCY_DISABLE' OR (n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action') IN ('UNLOCK_ACTIVATION','READ_ONLY_CONFIG'))));
""";
            const string terminate="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
FROM audit_events p JOIN audit_export_outbox o ON o.event_guid=p.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED' AND p.details_json=$details
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.correlation_id=$key AND n.event_type='MANAGER_CHANGE' AND n.outcome IN ('BLOCKED','OUTCOME_UNKNOWN'));
""";
            if((outcome is "PREPARED" or "APPLIED")&&
                (Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL;")>0||
                 Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL;")>=10000))
                throw new InvalidOperationException("UNLOCK_ACTIVATION_AUDIT_UNHEALTHY");
            using(var cmd=Command(db,tx,outcome=="PREPARED"?prepare:outcome=="APPLIED"?apply:terminate,
                ("$id",id),("$key",key),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",sid),("$outcome",outcome),("$details",details),("$version",Version),("$revision",b.Revision),("$digest",b.ApprovalSha256)))
                if(cmd.ExecuteNonQuery()!=1)throw new InvalidOperationException("UNLOCK_ACTIVATION_SEQUENCE");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",id),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("UNLOCK_ACTIVATION_OUTBOX");
            RecheckBackup(administrator,Approved,sid);RequireOperationalRetainedStorage();tx.Commit();
        }
        RequireOperationalRetainedStorage();RecheckBackup(administrator,Approved,sid);return id;
    }

    // Exact PREPARED/APPLIED receipt pair, no later stop, revision change,
    // uncertain activation or newer activation. No storage exception can be
    // interpreted as authorization. The native host must also independently
    // verify current approval and the unlatched STOP before every dispatch.
    public bool IsCurrentUnlockActivation(UnlockActivationBinding b,DateTimeOffset now,string? appliedReceiptId=null)
    {
        if(!ValidUnlockBinding(b)||now<b.IssuedUtc||now>=b.ExpiresUtc||retainedStorageApproved is null||
            (appliedReceiptId is not null&&(!Guid.TryParseExact(appliedReceiptId,"N",out var receipt)||receipt==Guid.Empty)))return false;
        try
        {
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            bool matched=Count(db,tx,"""
SELECT count(*) FROM audit_events p
JOIN audit_events a ON p.correlation_id=a.correlation_id
JOIN audit_export_outbox po ON po.event_guid=p.event_guid
JOIN audit_export_outbox ao ON ao.event_guid=a.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED' AND p.details_json=$details
AND a.event_type=p.event_type AND a.outcome='APPLIED' AND a.details_json=p.details_json AND a.actor_windows_sid=p.actor_windows_sid AND a.event_id>p.event_id
AND ($receipt='' OR a.event_guid=$receipt)
AND (SELECT count(*) FROM audit_events x WHERE x.correlation_id=$key AND x.event_type='MANAGER_CHANGE')=2
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>p.event_id AND n.event_id<>a.event_id AND
 (n.event_type='EMERGENCY_DISABLE' OR (n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action') IN ('UNLOCK_ACTIVATION','READ_ONLY_CONFIG'))))
AND NOT EXISTS(SELECT 1 FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL)
AND (SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL)<10000;
""",("$key",b.ApprovalId.ToString("N")),("$details",UnlockDetails(b)),("$receipt",appliedReceiptId??""))==1;
            RequireOperationalRetainedStorage();return matched;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }

    // A challenge records the current emergency receipt sequence. A STOP
    // observed before PREPARED must also invalidate the pending handshake.
    public long? UnlockEmergencyFence()
    {
        if(retainedStorageApproved is null)return null;
        try
        {
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            long sequence=Count(db,tx,"SELECT coalesce(max(event_id),0) FROM audit_events WHERE event_type='EMERGENCY_DISABLE';");
            RequireOperationalRetainedStorage();return sequence;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
    }

    // Transport continuity only during the bounded handshake. Never a
    // dispatch or public authorization receipt. Exact PREPARED (or valid
    // PREPARED/APPLIED pair) and intact outbox; no terminal/newer intent.
    public bool HasCurrentUnlockPreparation(UnlockActivationBinding b,DateTimeOffset now)
    {
        if(!ValidUnlockBinding(b)||now<b.IssuedUtc||now>=b.ExpiresUtc||retainedStorageApproved is null)return false;
        try
        {
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            bool matched=Count(db,tx,"""
SELECT count(*) FROM audit_events p JOIN audit_export_outbox po ON po.event_guid=p.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED' AND p.details_json=$details
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>p.event_id AND
 (n.event_type='EMERGENCY_DISABLE' OR (n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action') IN ('UNLOCK_ACTIVATION','READ_ONLY_CONFIG')))
 AND NOT (n.event_type='MANAGER_CHANGE' AND n.correlation_id=p.correlation_id AND n.outcome='APPLIED'
 AND n.details_json=p.details_json AND n.actor_windows_sid=p.actor_windows_sid
 AND EXISTS(SELECT 1 FROM audit_export_outbox ao WHERE ao.event_guid=n.event_guid)))
AND NOT EXISTS(SELECT 1 FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL)
AND (SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL)<10000;
""",("$key",b.ApprovalId.ToString("N")),("$details",UnlockDetails(b)))==1;
            RequireOperationalRetainedStorage();return matched;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }

}
