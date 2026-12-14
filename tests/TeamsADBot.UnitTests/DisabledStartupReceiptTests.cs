using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class DisabledStartupReceiptTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-ready-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private static readonly DateTimeOffset Start=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly DisabledServiceStartupStamp Stamp=new(1234,Start,"S-1-5-21-1-2-3-1001");
    public DisabledStartupReceiptTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var ledger=new OperationLedger(Db);
        ledger.InitializeFreshEmpty();ledger.PrepareFreshRetainedSidecars();
    }
    private OperationLedger Open()=>OperationLedger.ForRetainedStorage(Db,()=>true);
    [Fact]
    public void ReadyReceiptAndOutboxSurviveReopen()
    {
        Assert.False(Open().HasDisabledStartupReceipt(Stamp,Start));
        string id=Open().RecordDisabledStartupReady(Stamp,Start.AddSeconds(1));
        Assert.True(Guid.TryParseExact(id,"N",out _));
        Assert.True(Open().HasDisabledStartupReceipt(Stamp,Start.AddSeconds(2)));
        Assert.True(File.Exists(Db+"-wal"));Assert.True(File.Exists(Db+"-shm"));
    }
    [Fact]
    public void DifferentPidStartOrSidCannotReuseReceipt()
    {
        Open().RecordDisabledStartupReady(Stamp,Start.AddSeconds(1));
        Assert.False(Open().HasDisabledStartupReceipt(Stamp with{ProcessId=1235},Start.AddSeconds(2)));
        Assert.False(Open().HasDisabledStartupReceipt(Stamp with{ProcessStartedUtc=Start.AddSeconds(1)},Start.AddSeconds(2)));
        Assert.False(Open().HasDisabledStartupReceipt(Stamp with{ServiceAccountSid="S-1-5-21-1-2-3-1002"},Start.AddSeconds(2)));
    }
    [Fact]
    public void StaleAndFutureReceiptsAreNotAccepted()
    {
        Open().RecordDisabledStartupReady(Stamp,Start.AddSeconds(5));
        Assert.False(Open().HasDisabledStartupReceipt(Stamp,Start.AddSeconds(4)));
        Assert.False(Open().HasDisabledStartupReceipt(Stamp,Start.AddSeconds(121)));
        Assert.Throws<InvalidOperationException>(()=>Open().RecordDisabledStartupReady(Stamp with{ProcessId=1235},Start.AddSeconds(121)));
    }
    [Fact]
    public void DuplicateProcessReceiptRejected()
    {
        Open().RecordDisabledStartupReady(Stamp,Start.AddSeconds(1));
        Assert.Throws<InvalidOperationException>(()=>Open().RecordDisabledStartupReady(Stamp,Start.AddSeconds(2)));
        Assert.True(Open().HasDisabledStartupReceipt(Stamp,Start.AddSeconds(2)));
    }
    [Fact]
    public void NonRetainedLedgerCannotReadOrRecord()
    {
        var ordinary=new OperationLedger(Db);
        Assert.Throws<UnauthorizedAccessException>(()=>ordinary.RecordDisabledStartupReady(Stamp,Start));
        Assert.Throws<UnauthorizedAccessException>(()=>ordinary.HasDisabledStartupReceipt(Stamp,Start));
    }
    [Fact]
    public void RevokedCurrentApprovalFailsClosed()
    {
        bool approved=true;var ledger=OperationLedger.ForRetainedStorage(Db,()=>approved);
        approved=false;
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordDisabledStartupReady(Stamp,Start));
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.HasDisabledStartupReceipt(Stamp,Start));
        Assert.False(Open().HasDisabledStartupReceipt(Stamp,Start));
    }
    [Fact]
    public void InvalidStampRejected()
    {
        Assert.Throws<ArgumentException>(()=>Open().RecordDisabledStartupReady(Stamp with{ProcessId=0},Start));
        Assert.Throws<ArgumentException>(()=>Open().RecordDisabledStartupReady(Stamp with{ServiceAccountSid="S-1-5-18"},Start));
        Assert.Throws<ArgumentException>(()=>Open().RecordDisabledStartupReady(Stamp with{ProcessStartedUtc=Start.ToOffset(TimeSpan.FromHours(1))},Start));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
