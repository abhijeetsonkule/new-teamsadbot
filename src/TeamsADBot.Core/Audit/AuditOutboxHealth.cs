using System.Globalization;

namespace TeamsADBot.Core.Audit;

public sealed record AuditOutboxHealth(long Pending,long FailedPending,DateTimeOffset? OldestPendingUtc,
    DateTimeOffset? LastExportUtc,TimeSpan Lag);

public sealed partial class OperationLedger
{
    // No raw error text or event details. A missing ledger throws; callers
    // must show unavailable, never a fabricated zero backlog.
    public AuditOutboxHealth ReadAuditOutboxHealth(DateTimeOffset now)
    {
        using var db=Open();using var cmd=db.CreateCommand();
        cmd.CommandText="""
SELECT count(CASE WHEN exported_utc IS NULL THEN 1 END),
count(CASE WHEN exported_utc IS NULL AND last_error_code IS NOT NULL THEN 1 END),
min(CASE WHEN exported_utc IS NULL THEN created_utc END),max(exported_utc)
FROM audit_export_outbox;
""";
        using var reader=cmd.ExecuteReader();
        if(!reader.Read())throw new InvalidDataException("AUDIT_OUTBOX_HEALTH");
        DateTimeOffset? Time(int i)
        {
            if(reader.IsDBNull(i))return null;
            if(!DateTimeOffset.TryParseExact(reader.GetString(i),"O",CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var time)||
                time.Offset!=TimeSpan.Zero)throw new InvalidDataException("AUDIT_OUTBOX_TIME");
            return time;
        }
        var oldest=Time(2);var last=Time(3);
        var lag=oldest is null||oldest>now?TimeSpan.Zero:now-oldest.Value;
        return new(reader.GetInt64(0),reader.GetInt64(1),oldest,last,lag);
    }
}

// In-process retry timing; durable attempts and errors remain in SQLite.
// Restart resets only the bounded delay, never clears the outbox.
public sealed class AuditExportBackoff
{
    private int failures;
    public TimeSpan Next(bool blocked)
    {
        failures=blocked?Math.Min(failures+1,7):0;
        return TimeSpan.FromSeconds(blocked?Math.Min(300,5*(1<<(failures-1))):5);
    }
}
