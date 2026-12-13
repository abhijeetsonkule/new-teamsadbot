using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class OperationalRetainedAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-operational-retained-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private readonly Guid tenant=Guid.NewGuid(),actor=Guid.NewGuid();
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    public OperationalRetainedAuditTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var ledger=new OperationLedger(Db);
        ledger.InitializeFreshEmpty();ledger.PrepareFreshRetainedSidecars();
    }
    private string? Begin(OperationLedger ledger,string activity)=>
        ledger.BeginTeamsRead(tenant,actor,"fixture-conversation",activity,1,true,Now);
    private void AssertSidecars()
    {
        Assert.True(File.Exists(Db+"-wal"));
        Assert.True(File.Exists(Db+"-shm"));
        Assert.False(File.Exists(Db+"-journal"));
    }

    [Fact]
    public void ActualLedgerReceiptsAndOutcomesSurviveRetainedReopen()
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        string id=Assert.IsType<string>(Begin(ledger,"activity-1"));
        AssertSidecars();
        ledger.FinishTeamsRead(id,true,Now);
        AssertSidecars();
        var reopened=OperationLedger.ForRetainedStorage(Db,()=>true);
        Assert.Null(Begin(reopened,"activity-1"));
        reopened.CheckpointRetainedStorage(()=>true);
        AssertSidecars();
        Assert.Equal(0L,new FileInfo(Db+"-wal").Length);
        Assert.Null(Begin(reopened,"activity-1"));
        Assert.NotNull(Begin(reopened,"activity-2"));
        AssertSidecars();
    }
    [Fact]
    public void ApprovalRequiredAtFactoryAndEachOpen()
    {
        Assert.Throws<UnauthorizedAccessException>(()=>OperationLedger.ForRetainedStorage(Db,()=>false));
        bool approved=true;
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>approved);
        approved=false;
        Assert.Throws<UnauthorizedAccessException>(()=>Begin(ledger,"denied"));
        approved=true;
        Assert.NotNull(Begin(ledger,"denied"));
        AssertSidecars();
    }
    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public void MissingSidecarNeverRecreated(string suffix)
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        File.Delete(Db+suffix);
        Assert.Throws<InvalidOperationException>(()=>Begin(ledger,"denied"));
        Assert.False(File.Exists(Db+suffix));
    }
    [Fact]
    public void UnexpectedRollbackJournalRejectedWithoutDeletion()
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        byte[] marker=[1,2,3];
        File.WriteAllBytes(Db+"-journal",marker);
        Assert.Throws<InvalidOperationException>(()=>Begin(ledger,"denied"));
        Assert.Equal(marker,File.ReadAllBytes(Db+"-journal"));
    }
    [Fact]
    public void RetainedModeCannotInitializeOrProvision()
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        Assert.Throws<InvalidOperationException>(ledger.Initialize);
        Assert.Throws<InvalidOperationException>(ledger.InitializeFreshEmpty);
        Assert.Throws<InvalidOperationException>(ledger.PrepareFreshRetainedSidecars);
        Assert.Throws<InvalidOperationException>(ledger.VerifyFreshEmpty);
        Assert.Throws<InvalidOperationException>(ledger.VerifyRetainedFreshEmpty);
        AssertSidecars();
    }
    [Fact]
    public void CheckpointRequiresExclusiveMaintenanceAndRetainedMode()
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        Assert.NotNull(Begin(ledger,"activity"));
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.CheckpointRetainedStorage(()=>false));
        Assert.Throws<UnauthorizedAccessException>(()=>new OperationLedger(Db).CheckpointRetainedStorage(()=>true));
        AssertSidecars();
        ledger.CheckpointRetainedStorage(()=>true);
        Assert.Equal(0L,new FileInfo(Db+"-wal").Length);
        AssertSidecars();
    }
    [Fact]
    public void RevokedApprovalAfterOpenWithholdsOperationAndPreservesSidecars()
    {
        int checks=0;
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>++checks<=2);
        Assert.Throws<UnauthorizedAccessException>(()=>Begin(ledger,"revoked"));
        AssertSidecars();
        Assert.NotNull(Begin(OperationLedger.ForRetainedStorage(Db,()=>true),"revoked"));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
