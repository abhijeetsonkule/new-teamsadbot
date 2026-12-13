using Microsoft.Data.Sqlite;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    private const int RetainedAutoCheckpointPages=1000;
    private const int RetainedJournalSizeLimit=16*1024*1024;

    // Candidate operational mode. Trusted local composition must independently
    // establish canonical paths, effective Windows ACLs, identity, ownership
    // and lifecycle approval, and supply their current recheck. Not a host
    // activation or a substitute for actual service-token acceptance.
    private OperationLedger(string databasePath,Func<bool> currentStorageApproved):this(databasePath)
    {
        retainedStorageApproved=currentStorageApproved??throw new ArgumentNullException(nameof(currentStorageApproved));
    }

    public static OperationLedger ForRetainedStorage(string databasePath,Func<bool> currentStorageApproved)
    {
        var ledger=new OperationLedger(databasePath,currentStorageApproved);
        ledger.RequireOperationalRetainedStorage();
        return ledger;
    }

    private void RequireProvisioningMode()
    {
        if(retainedStorageApproved is not null)
            throw new InvalidOperationException("AUDIT_RETAINED_INITIALIZATION_DENIED");
    }

    private void RequireOperationalRetainedStorage()
    {
        if(retainedStorageApproved is null||!retainedStorageApproved())
            throw new UnauthorizedAccessException("AUDIT_RETAINED_STORAGE_UNAPPROVED");
        for(DirectoryInfo? dir=new(Path.GetDirectoryName(path)!);dir is not null;dir=dir.Parent)
            if(!dir.Exists||(dir.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("AUDIT_RETAINED_PATH_INVALID");
        foreach(string suffix in new[]{"","-wal","-shm"})
        {
            var file=new FileInfo(path+suffix);
            if(!file.Exists||(file.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||
                (suffix!="-wal"&&file.Length==0))
                throw new InvalidOperationException("AUDIT_RETAINED_FILE_INVALID");
        }
        if(File.Exists(path+"-journal")||System.IO.Directory.Exists(path+"-journal"))
            throw new InvalidOperationException("AUDIT_RETAINED_JOURNAL_PRESENT");
    }

    private static void ConfigureOperationalRetainedConnection(SqliteConnection db)
    {
        using var cmd=db.CreateCommand();
        object? Scalar(string sql){cmd.CommandText=sql;return cmd.ExecuteScalar();}
        long Number(string sql)=>Convert.ToInt64(Scalar(sql),System.Globalization.CultureInfo.InvariantCulture);
        if(!string.Equals(Scalar("PRAGMA journal_mode;") as string,"wal",StringComparison.OrdinalIgnoreCase)||
            Number("PRAGMA user_version;")!=1||Number("PRAGMA synchronous;")!=2||Number("PRAGMA foreign_keys;")!=1)
            throw new InvalidOperationException("AUDIT_RETAINED_SCHEMA_OR_DURABILITY");
        // Soft WAL management, not a hard disk quota. Never discard a
        // committed outcome to enforce a size threshold.
        cmd.CommandText="PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF;";
        cmd.ExecuteNonQuery();
        if(Number("PRAGMA temp_store;")!=2||Number("PRAGMA trusted_schema;")!=0||
            Number("PRAGMA wal_autocheckpoint=1000;")!=RetainedAutoCheckpointPages||
            Number("PRAGMA journal_size_limit=16777216;")!=RetainedJournalSizeLimit)
            throw new InvalidOperationException("AUDIT_RETAINED_CONNECTION_POLICY");
    }

    // Explicit checkpoint for a trusted local maintenance window. Caller
    // owns exclusive maintenance and must block all other ledger writers.
    // Busy/failed checkpoint throws; do not delete sidecars or retry blindly.
    public void CheckpointRetainedStorage(Func<bool> exclusiveMaintenance)
    {
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        if(retainedStorageApproved is null||!exclusiveMaintenance())
            throw new UnauthorizedAccessException("AUDIT_CHECKPOINT_UNAPPROVED");
        RequireOperationalRetainedStorage();
        using(var db=Open())
        {
            if(!exclusiveMaintenance())throw new UnauthorizedAccessException("AUDIT_CHECKPOINT_UNAPPROVED");
            RequireOperationalRetainedStorage();
            CheckpointFresh(db);
        }
        RequireOperationalRetainedStorage();
        if(!exclusiveMaintenance())throw new UnauthorizedAccessException("AUDIT_CHECKPOINT_UNAPPROVED");
    }
}
