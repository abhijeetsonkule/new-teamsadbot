namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // Historical marker observation, not service acknowledgement or proof that
    // in-flight AD requests completed. Stop has already been written.
    public string RecordEmergencyDisable(Func<string?> approvedAdministrator,Func<bool> currentProtectedState,
        Func<bool> persistedStop,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(currentProtectedState);ArgumentNullException.ThrowIfNull(persistedStop);
        bool Current()=>currentProtectedState()&&persistedStop();
        string sid=BackupAdmin(approvedAdministrator,Current());
        RecheckBackup(approvedAdministrator,Current,sid);
        string receipt=MaintenanceReceipt(sid,"EMERGENCY_DISABLE","MARKER_PERSISTED",now);
        RecheckBackup(approvedAdministrator,Current,sid);
        return receipt;
    }
}
