namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // Local retained-mode startup probe. Acquire a write-intent transaction
    // and read expected schema columns, then roll back without inserting,
    // updating, deleting or recovering audit records. No activation approval.
    public void VerifyRetainedStartupAccess()
    {
        if(retainedStorageApproved is null)
            throw new UnauthorizedAccessException("AUDIT_STARTUP_RETAINED_REQUIRED");
        using(var db=Open())
        {
            using var tx=db.BeginTransaction(deferred:false);
            foreach(string sql in new[]{
                "SELECT operation_id,state FROM operations LIMIT 1;",
                "SELECT activity_key,disposition FROM activity_receipts LIMIT 1;",
                "SELECT event_guid,event_type FROM audit_events LIMIT 1;",
                "SELECT event_guid,exported_utc FROM audit_export_outbox LIMIT 1;"})
            {
                using var cmd=Command(db,tx,sql);
                using var reader=cmd.ExecuteReader();
                _=reader.Read();
            }
            RequireOperationalRetainedStorage();
            tx.Rollback();
        }
        RequireOperationalRetainedStorage();
    }
}
