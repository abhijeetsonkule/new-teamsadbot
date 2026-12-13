using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class FreshRetainedAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-retained-fresh-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    public FreshRetainedAuditTests()=>System.IO.Directory.CreateDirectory(folder);
    private OperationLedger Fresh()
    {
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var ledger=new OperationLedger(Db);ledger.InitializeFreshEmpty();return ledger;
    }
    [Fact]
    public void FreshProvisioningCreatesAndReopensCheckpointedSidecars()
    {
        var ledger=Fresh();
        ledger.PrepareFreshRetainedSidecars();
        Assert.True(File.Exists(Db+"-wal"));Assert.True(File.Exists(Db+"-shm"));
        Assert.Equal(0L,new FileInfo(Db+"-wal").Length);
        Assert.True(new FileInfo(Db+"-shm").Length>0);
        ledger.VerifyRetainedFreshEmpty();ledger.VerifyRetainedFreshEmpty();
        Assert.False(File.Exists(Db+"-journal"));
    }
    [Fact]
    public void MissingDatabaseNotCreated()
    {
        Assert.Throws<InvalidOperationException>(()=>new OperationLedger(Db).PrepareFreshRetainedSidecars());
        Assert.False(File.Exists(Db));
    }
    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    [InlineData("-journal")]
    public void ExistingSidecarNeverAdopted(string suffix)
    {
        var ledger=Fresh();byte[] marker=[1,2,3];File.WriteAllBytes(Db+suffix,marker);
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareFreshRetainedSidecars());
        Assert.Equal(marker,File.ReadAllBytes(Db+suffix));
    }
    [Fact]
    public void NonemptyAuditNotPreparedAsFresh()
    {
        var ledger=Fresh();
        using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString()))
        {
            db.Open();using var cmd=db.CreateCommand();
            cmd.CommandText="INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,outcome,details_json,app_version) VALUES('fixture','fixture','fixture','fixture','SYSTEM','PREPARED','{}','0.1.0');";
            cmd.ExecuteNonQuery();
        }
        Assert.Throws<InvalidDataException>(()=>ledger.PrepareFreshRetainedSidecars());
    }
    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public void MissingRetainedSidecarFailsWithoutRecreation(string suffix)
    {
        var ledger=Fresh();ledger.PrepareFreshRetainedSidecars();File.Delete(Db+suffix);
        Assert.Throws<InvalidOperationException>(()=>ledger.VerifyRetainedFreshEmpty());
        Assert.False(File.Exists(Db+suffix));
    }
    [Fact]
    public void SecondPreparationRejectedAndExistingPairPreserved()
    {
        var ledger=Fresh();ledger.PrepareFreshRetainedSidecars();
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareFreshRetainedSidecars());
        ledger.VerifyRetainedFreshEmpty();
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
