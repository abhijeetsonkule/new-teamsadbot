using Microsoft.Data.Sqlite;
using SQLitePCL;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // Applies only to explicitly selected provisioning or retained-mode
    // connections. Ordinary fixture connections keep their default behavior.
    private static void ConfigureRetainedWal(SqliteConnection db)
    {
        var handle=db.Handle??throw new InvalidOperationException("AUDIT_SQLITE_HANDLE");
        const int noCheckpointOnClose=1006;
        if(raw.sqlite3_db_config(handle,noCheckpointOnClose,1,out int actual)!=0||actual!=1||
            raw.sqlite3_db_config(handle,noCheckpointOnClose,-1,out int queried)!=0||queried!=1)
            throw new InvalidOperationException("AUDIT_WAL_RETENTION_UNAVAILABLE");
    }

    // Trusted exclusive installer only. Never adopt an existing sidecar,
    // initialize a missing database, or create a business audit event.
    public void PrepareFreshRetainedSidecars()
    {
        RequireProvisioningMode();
        VerifyFreshEmpty();
        using(var db=Open(retainOnClose:true))
        {
            VerifyFreshSchema(db);
            // SQLite itself materializes the WAL/SHM. Reassert the existing
            // schema version in a transaction; no business data is inserted.
            using(var tx=db.BeginTransaction())
            {
                using var cmd=db.CreateCommand();cmd.Transaction=tx;
                cmd.CommandText="PRAGMA user_version=1;";cmd.ExecuteNonQuery();tx.Commit();
            }
            CheckpointFresh(db);
            VerifyFreshSchema(db);
        }
        VerifyRetainedFreshEmpty();
    }

    private static void CheckpointFresh(SqliteConnection db)
    {
        using var cmd=db.CreateCommand();
        cmd.CommandText="PRAGMA wal_checkpoint(TRUNCATE);";
        using var row=cmd.ExecuteReader();
        if(!row.Read()||row.GetInt64(0)!=0||row.GetInt64(1)!=0||row.GetInt64(2)!=0||row.Read())
            throw new InvalidOperationException("AUDIT_WAL_CHECKPOINT_FAILED");
    }

    private void RequireRetainedFreshFiles()
    {
        foreach(string suffix in new[]{"","-wal","-shm"})
        {
            var file=new FileInfo(path+suffix);
            if(!file.Exists||(file.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||
                (suffix=="-wal"?file.Length!=0:file.Length==0))
                throw new InvalidOperationException("AUDIT_RETAINED_FRESH_FILE_INVALID");
        }
        if(File.Exists(path+"-journal")||System.IO.Directory.Exists(path+"-journal"))
            throw new InvalidOperationException("AUDIT_FRESH_SIDECAR_PRESENT");
    }

    public void VerifyRetainedFreshEmpty()
    {
        RequireProvisioningMode();
        RequireRetainedFreshFiles();
        using(var db=Open(retainOnClose:true))
        {
            VerifyFreshSchema(db);
            CheckpointFresh(db);
        }
        RequireRetainedFreshFiles();
    }
}
