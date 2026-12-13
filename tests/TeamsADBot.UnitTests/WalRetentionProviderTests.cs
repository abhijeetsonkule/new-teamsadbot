using Microsoft.Data.Sqlite;
using SQLitePCL;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

// Capability experiment using the locked provider, not an operational mode.
// No installed paths, ACL changes, extra DLL load, production connection changes
// or persistent-WAL claim. A failed experiment is evidence, not a gate bypass.
public sealed class WalRetentionProviderTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-wal-fixture-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    public WalRetentionProviderTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        new OperationLedger(Db).Initialize();
    }

    private SqliteConnection Open(bool retain)
    {
        var db=new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource=Db,Mode=SqliteOpenMode.ReadWrite,Pooling=false,ForeignKeys=true,DefaultTimeout=5
        }.ToString());
        try
        {
            db.Open();
            var handle=db.Handle??throw new InvalidOperationException("FIXTURE_SQLITE_HANDLE");
            // SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, not SQLITE_FCNTL_PERSIST_WAL.
            // Use the provider's public API with the same already-open handle.
            const int option=1006;
            Assert.Equal(0,raw.sqlite3_db_config(handle,option,retain?1:0,out int actual));
            Assert.Equal(retain?1:0,actual);
            Assert.Equal(0,raw.sqlite3_db_config(handle,option,-1,out int queried));
            Assert.Equal(actual,queried);
            Execute(db,"PRAGMA synchronous=FULL;");
            Assert.Equal(2L,Scalar(db,"PRAGMA synchronous;"));
            Assert.Equal(1L,Scalar(db,"PRAGMA foreign_keys;"));
            using var command=db.CreateCommand();command.CommandText="PRAGMA journal_mode;";
            Assert.Equal("wal",command.ExecuteScalar());
            return db;
        }
        catch{db.Dispose();throw;}
    }

    private static void Execute(SqliteConnection db,string sql)
    {
        using var cmd=db.CreateCommand();cmd.CommandText=sql;cmd.ExecuteNonQuery();
    }
    private static long Scalar(SqliteConnection db,string sql)
    {
        using var cmd=db.CreateCommand();cmd.CommandText=sql;
        return Convert.ToInt64(cmd.ExecuteScalar(),System.Globalization.CultureInfo.InvariantCulture);
    }
    private static void Append(SqliteConnection db,SqliteTransaction tx,string id)
    {
        using var cmd=db.CreateCommand();cmd.Transaction=tx;
        cmd.CommandText="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,outcome,details_json,app_version)
VALUES($id,$id,'2026-01-01T00:00:00Z','2026-01-01T05:30:00+05:30','SYSTEM','PREPARED','{}','0.1.0');
INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,'2026-01-01T00:00:00Z');
""";
        cmd.Parameters.AddWithValue("$id",id);
        cmd.ExecuteNonQuery();
    }
    private static void Checkpoint(SqliteConnection db)
    {
        using var cmd=db.CreateCommand();cmd.CommandText="PRAGMA wal_checkpoint(TRUNCATE);";
        using var row=cmd.ExecuteReader();
        Assert.True(row.Read());
        Assert.Equal(0L,row.GetInt64(0));
        Assert.Equal(0L,row.GetInt64(1));
        Assert.Equal(0L,row.GetInt64(2));
        Assert.False(row.Read());
    }
    private void AssertSidecars()
    {
        Assert.True(File.Exists(Db+"-wal"),"WAL must survive fixture close");
        Assert.True(File.Exists(Db+"-shm"),"SHM must survive fixture close");
        Assert.False(File.Exists(Db+"-journal"));
    }

    [Fact]
    public void DefaultCloseRemovesSidecarsAfterCommittedWrite()
    {
        using(var db=Open(false))
        {
            using var tx=db.BeginTransaction();Append(db,tx,"fixture-default");tx.Commit();
            AssertSidecars();
        }
        Assert.False(File.Exists(Db+"-wal"));Assert.False(File.Exists(Db+"-shm"));
    }

    [Fact]
    public void RetentionOptionPreservesCommittedPairAcrossCloseAndReopen()
    {
        using(var db=Open(true))
        {
            using var tx=db.BeginTransaction();Append(db,tx,"fixture-retained");tx.Commit();
        }
        AssertSidecars();
        using(var db=Open(true))
        {
            Assert.Equal(1L,Scalar(db,"SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid;"));
            Checkpoint(db);
        }
        AssertSidecars();
    }

    [Fact]
    public void ExplicitCheckpointAndRepeatedWriteCloseReopenPreserveSidecars()
    {
        for(int i=1;i<=3;i++)
        {
            using(var db=Open(true))
            {
                using(var tx=db.BeginTransaction()){Append(db,tx,"fixture-"+i);tx.Commit();}
                Checkpoint(db);
                Assert.Equal((long)i,Scalar(db,"SELECT count(*) FROM audit_events;"));
            }
            AssertSidecars();
            Assert.Equal(0L,new FileInfo(Db+"-wal").Length);
        }
        using var verify=Open(true);
        Assert.Equal(3L,Scalar(verify,"SELECT count(*) FROM audit_export_outbox;"));
        using var cmd=verify.CreateCommand();cmd.CommandText="PRAGMA integrity_check;";
        Assert.Equal("ok",cmd.ExecuteScalar());
    }

    [Fact]
    public void RollbackLeavesNoPartialEventOrOutboxAfterReopen()
    {
        using(var db=Open(true))
        {
            using(var tx=db.BeginTransaction()){Append(db,tx,"fixture-committed");tx.Commit();}
            using(var tx=db.BeginTransaction()){Append(db,tx,"fixture-rollback");tx.Rollback();}
            Checkpoint(db);
        }
        AssertSidecars();
        using var reopened=Open(true);
        Assert.Equal(1L,Scalar(reopened,"SELECT count(*) FROM audit_events;"));
        Assert.Equal(1L,Scalar(reopened,"SELECT count(*) FROM audit_export_outbox;"));
        Assert.Equal(0L,Scalar(reopened,"SELECT count(*) FROM audit_events WHERE event_guid='fixture-rollback';"));
    }

    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
