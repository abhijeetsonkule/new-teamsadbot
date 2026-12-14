namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // No automatic adoption, including a PREPARED intent left by a crash.
    public bool HasAnyLocalRoleHistory()
    {
        using var db=Open();using var cmd=db.CreateCommand();
        cmd.CommandText="SELECT EXISTS(SELECT 1 FROM audit_events WHERE event_type IN ('LOCAL_ROLE_BOOTSTRAP','LOCAL_ROLE_CHANGE'));";
        return Convert.ToInt64(cmd.ExecuteScalar(),System.Globalization.CultureInfo.InvariantCulture)!=0;
    }
}
