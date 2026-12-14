namespace TeamsADBot.Core.Configuration;

public sealed record EmergencyDisableResult(bool PersistedStop,string? AuditReceiptId);

// Once STOP is durably written, audit or authorization failure must never
// clear it. Do not equate a fail-closed read with a verified persisted marker.
public static class EmergencyDisableTransaction
{
    public static EmergencyDisableResult Execute(EmergencyWriteLatch latch,Func<bool> authorized,Func<string> recordAudit)
    {
        ArgumentNullException.ThrowIfNull(latch);ArgumentNullException.ThrowIfNull(authorized);ArgumentNullException.ThrowIfNull(recordAudit);
        latch.RequestStop(authorized);
        if(!latch.ConfirmPersistedStop())throw new IOException("EMERGENCY_STOP_UNCONFIRMED");
        string? receipt=null;
        try
        {
            if(authorized())
            {
                string candidate=recordAudit();
                if(Guid.TryParseExact(candidate,"N",out var id)&&id!=Guid.Empty)receipt=candidate;
            }
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){/* STOP stays persisted; audit is unconfirmed. */}
        return new(latch.ConfirmPersistedStop(),receipt);
    }
}
