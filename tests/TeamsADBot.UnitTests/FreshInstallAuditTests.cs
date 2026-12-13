using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using Microsoft.Data.Sqlite;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class FreshInstallAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-fresh-audit-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    public FreshInstallAuditTests()=>Directory.CreateDirectory(folder);
    private void Reserve(){using var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None);}
    [Fact]
    public void ReservedEmptyFileInitializesAndReopensWithWalSchema()
    {
        Reserve();
        var ledger=new OperationLedger(Db);
        ledger.InitializeFreshEmpty();
        ledger.VerifyFreshEmpty();
        Assert.True(new FileInfo(Db).Length>0);
        Assert.False(File.Exists(Db+"-wal"));Assert.False(File.Exists(Db+"-shm"));
    }
    [Fact]
    public void MissingFileNeverCreated()
    {
        Assert.Throws<InvalidOperationException>(()=>new OperationLedger(Db).InitializeFreshEmpty());
        Assert.False(File.Exists(Db));
    }
    [Fact]
    public void NonemptyFileNotOverwritten()
    {
        byte[] original=[1,2,3];
        File.WriteAllBytes(Db,original);
        Assert.Throws<InvalidOperationException>(()=>new OperationLedger(Db).InitializeFreshEmpty());
        Assert.Equal(original,File.ReadAllBytes(Db));
    }
    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    [InlineData("-journal")]
    public void ExistingSidecarNotAdoptedOrDeleted(string suffix)
    {
        Reserve();File.WriteAllBytes(Db+suffix,[1,2,3]);
        Assert.Throws<InvalidOperationException>(()=>new OperationLedger(Db).InitializeFreshEmpty());
        Assert.Equal(new byte[]{1,2,3},File.ReadAllBytes(Db+suffix));
        Assert.Equal(0L,new FileInfo(Db).Length);
    }
    [Fact]
    public void InitializedDatabaseCannotBeReinitializedAsFresh()
    {
        Reserve();var ledger=new OperationLedger(Db);
        ledger.InitializeFreshEmpty();
        Assert.Throws<InvalidOperationException>(()=>ledger.InitializeFreshEmpty());
        ledger.VerifyFreshEmpty();
    }
    [Fact]
    public void ExistingAuditEventRejectsFreshVerification()
    {
        Reserve();var ledger=new OperationLedger(Db);ledger.InitializeFreshEmpty();
        using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString()))
        {
            db.Open();using var cmd=db.CreateCommand();
            cmd.CommandText="INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,outcome,details_json,app_version) VALUES('fixture','fixture','fixture','fixture','SYSTEM','PREPARED','{}','0.1.0')";
            cmd.ExecuteNonQuery();
        }
        Assert.Throws<InvalidDataException>(()=>ledger.VerifyFreshEmpty());
    }
    [Fact]
    public void AuditFailurePreventsFinalVerification()
    {
        int verified=0;
        var result=FreshInstallStaging.Run(()=>true,()=>{},()=>{},()=>{},()=>{},()=>verified++,()=>{},()=>throw new IOException());
        Assert.False(result.Staged);Assert.True(result.ReconciliationRequired);
        Assert.Equal(FreshStagingStep.AuditDatabase,result.Step);Assert.Equal(0,verified);
    }
    [Fact]
    public void AuditFollowsConfigAndPrecedesFinalVerification()
    {
        var calls=new List<int>();
        var result=FreshInstallStaging.Run(()=>true,()=>calls.Add(1),()=>calls.Add(2),()=>calls.Add(3),()=>calls.Add(4),
            ()=>calls.Add(7),()=>calls.Add(5),()=>calls.Add(6));
        Assert.Equal(new[]{1,2,3,4,5,6,7},calls);
        Assert.True(result.Staged);Assert.False(result.InstallationComplete);
    }
    public void Dispose()=>Directory.Delete(folder,true);
}
