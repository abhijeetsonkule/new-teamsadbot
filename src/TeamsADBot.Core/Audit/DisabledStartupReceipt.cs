using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

// Process identity is supplied by trusted local Windows observation, not a
// request parameter. A receipt is not attestation, live status or activation.
public sealed record DisabledServiceStartupStamp(uint ProcessId,DateTimeOffset ProcessStartedUtc,string ServiceAccountSid);

public sealed partial class OperationLedger
{
    private static readonly TimeSpan StartupReceiptWindow=TimeSpan.FromMinutes(2);
    private static (string Key,string Details) StartupBinding(DisabledServiceStartupStamp stamp)
    {
        ArgumentNullException.ThrowIfNull(stamp);
        string[] sid=stamp.ServiceAccountSid.Split('-');
        if(stamp.ProcessId==0||stamp.ProcessStartedUtc.Offset!=TimeSpan.Zero||
            sid.Length!=8||sid[0]!="S"||sid[1]!="1"||sid[2]!="5"||sid[3]!="21"||
            sid.Skip(4).Any(p=>!uint.TryParse(p,NumberStyles.None,CultureInfo.InvariantCulture,out uint n)||
                p!=n.ToString(CultureInfo.InvariantCulture)))
            throw new ArgumentException("STARTUP_STAMP_INVALID");
        string details=JsonSerializer.Serialize(new{processId=stamp.ProcessId,processStartedUtc=Utc(stamp.ProcessStartedUtc),mode="Disabled"});
        string key=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("TeamsADBot|disabled-startup|"+stamp.ServiceAccountSid+"|"+details)))[..32].ToLowerInvariant();
        return (key,details);
    }

    public string RecordDisabledStartupReady(DisabledServiceStartupStamp stamp,DateTimeOffset now)
    {
        if(retainedStorageApproved is null)throw new UnauthorizedAccessException("STARTUP_RETAINED_REQUIRED");
        var (key,details)=StartupBinding(stamp);
        if(now<stamp.ProcessStartedUtc||now-stamp.ProcessStartedUtc>StartupReceiptWindow)
            throw new InvalidOperationException("STARTUP_STAMP_STALE");
        RequireOperationalRetainedStorage();
        using(var db=Open())
        using(var tx=db.BeginTransaction(deferred:false))
        {
            if(Count(db,tx,"SELECT count(*) FROM audit_events WHERE correlation_id=$key AND event_type='DISABLED_SERVICE_STARTUP';",("$key",key))!=0)
                throw new InvalidOperationException("STARTUP_RECEIPT_DUPLICATE");
            using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
VALUES($key,$key,$now,$local,'DISABLED_SERVICE_STARTUP',$sid,'READY_DISABLED',$details,$version);
""",("$key",key),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",stamp.ServiceAccountSid),("$details",details),("$version",Version)))
                if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("STARTUP_RECEIPT_WRITE_FAILED");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($key,$now);",
                ("$key",key),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("STARTUP_RECEIPT_WRITE_FAILED");
            RequireOperationalRetainedStorage();
            tx.Commit();
        }
        RequireOperationalRetainedStorage();
        return key;
    }

    // Only for a trusted local retained-mode reader that independently pins
    // the SCM process and approved artifact/identity. Never infer current
    // service readiness from a stale receipt, even if the PID is reused.
    public bool HasDisabledStartupReceipt(DisabledServiceStartupStamp stamp,DateTimeOffset now)
    {
        if(retainedStorageApproved is null)throw new UnauthorizedAccessException("STARTUP_RETAINED_REQUIRED");
        var (key,details)=StartupBinding(stamp);
        if(now<stamp.ProcessStartedUtc||now-stamp.ProcessStartedUtc>StartupReceiptWindow)return false;
        RequireOperationalRetainedStorage();
        bool matched;
        using(var db=Open())
        using(var tx=db.BeginTransaction(deferred:true))
        {
            matched=Count(db,tx,"""
SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid
WHERE e.event_guid=$key AND e.correlation_id=$key AND e.operation_id IS NULL
AND e.event_type='DISABLED_SERVICE_STARTUP' AND e.actor_windows_sid=$sid
AND e.outcome='READY_DISABLED' AND e.details_json=$details AND e.app_version=$version
AND e.timestamp_utc>=$start AND e.timestamp_utc<=$now AND o.created_utc=e.timestamp_utc;
""",("$key",key),("$sid",stamp.ServiceAccountSid),("$details",details),("$version",Version),
                ("$start",Utc(stamp.ProcessStartedUtc)),("$now",Utc(now)))==1;
            tx.Commit();
        }
        RequireOperationalRetainedStorage();
        return matched;
    }

    // Independent process/approval recheck surrounding the retained receipt
    // lookup. A true result is a point-in-time startup acceptance candidate,
    // not permission to activate operations or proof of continued liveness.
    public bool VerifyDisabledStartupReceipt(DisabledServiceStartupStamp stamp,
        Func<bool> currentProcessVerified,Func<DateTimeOffset> utcNow)
    {
        ArgumentNullException.ThrowIfNull(currentProcessVerified);
        ArgumentNullException.ThrowIfNull(utcNow);
        if(retainedStorageApproved is null)return false;
        try
        {
            if(!currentProcessVerified())return false;
            DateTimeOffset observed=utcNow();
            if(!HasDisabledStartupReceipt(stamp,observed)||!currentProcessVerified())return false;
            DateTimeOffset final=utcNow();
            if(final<observed||final<stamp.ProcessStartedUtc||final-stamp.ProcessStartedUtc>StartupReceiptWindow)return false;
            RequireOperationalRetainedStorage();
            return currentProcessVerified();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
