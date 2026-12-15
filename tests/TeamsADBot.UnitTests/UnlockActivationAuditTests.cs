using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class UnlockActivationAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-unlock-activation-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string AdminSid="S-1-5-21-1-2-3-1001";
    private bool storage=true,authorized=true,marker=true;
    private OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>storage);
    public UnlockActivationAuditTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
    }
    private static UnlockActivationBinding Bind(long revision=3)=>new(Guid.NewGuid(),revision,new string('A',64),
        new string('B',64),new string('C',64),Guid.NewGuid(),Now,Now.AddMinutes(30));
    private string Record(OperationLedger l,UnlockActivationBinding b,string outcome,DateTimeOffset? now=null)=>
        l.RecordUnlockActivation(b,outcome,()=>authorized?AdminSid:null,()=>authorized,()=>marker,now??Now);
    [Fact]
    public void PreparedAloneCannotEnableAndExactAppliedPairSurvivesReopen()
    {
        var l=Ledger();var b=Bind();
        Assert.False(l.IsCurrentUnlockActivation(b,Now));
        Record(l,b,"PREPARED");Assert.False(l.IsCurrentUnlockActivation(b,Now));
        Record(l,b,"APPLIED");Assert.True(Ledger().IsCurrentUnlockActivation(b,Now));
        Assert.False(l.IsCurrentUnlockActivation(b,Now.AddMinutes(30)));
        Assert.False(l.IsCurrentUnlockActivation(b with{ServiceInstance=Guid.NewGuid()},Now));
        Assert.False(l.IsCurrentUnlockActivation(b with{TunnelApprovalSha256=new string('D',64)},Now));
    }
    [Fact]
    public void ReplayAndRollbackDeniedAcrossServiceInstances()
    {
        var l=Ledger();var b=Bind();Record(l,b,"PREPARED");Record(l,b,"APPLIED");
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"APPLIED"));
        Assert.Throws<InvalidOperationException>(()=>Record(l,b with{ServiceInstance=Guid.NewGuid(),Revision=4},"PREPARED"));
        Assert.Throws<InvalidOperationException>(()=>Record(l,Bind() with{ApprovalSha256=new string('D',64)},"PREPARED"));
        Assert.Throws<InvalidOperationException>(()=>Record(l,Bind(4),"PREPARED"));
    }
    [Fact]
    public void HigherPendingApprovalInvalidatesPreviousAndCannotApplyOld()
    {
        var l=Ledger();var old=Bind();Record(l,old,"PREPARED");Record(l,old,"APPLIED");
        var next=Bind(4) with{ApprovalSha256=new string('D',64)};
        Record(l,next,"PREPARED");
        Assert.False(l.IsCurrentUnlockActivation(old,Now));Assert.False(l.IsCurrentUnlockActivation(next,Now));
        Record(l,next,"APPLIED");Assert.True(l.IsCurrentUnlockActivation(next,Now));
    }
    [Theory]
    [InlineData("BLOCKED")]
    [InlineData("OUTCOME_UNKNOWN")]
    public void TerminalReceiptCannotBeReactivated(string outcome)
    {
        var l=Ledger();var b=Bind();Record(l,b,"PREPARED");Record(l,b,"APPLIED");Record(l,b,outcome,Now.AddHours(1));
        Assert.False(l.IsCurrentUnlockActivation(b,Now));
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"APPLIED"));
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,outcome));
    }
    [Fact]
    public void EmergencyStopBetweenPrepareAndApplyInvalidatesApproval()
    {
        var l=Ledger();var b=Bind();Record(l,b,"PREPARED");
        l.RecordEmergencyDisable(()=>AdminSid,()=>true,()=>true,Now);
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"APPLIED"));
        Assert.False(l.IsCurrentUnlockActivation(b,Now));
    }
    [Fact]
    public void LaterStopAndStorageLossDenyCurrent()
    {
        var l=Ledger();var b=Bind();Record(l,b,"PREPARED");Record(l,b,"APPLIED");
        storage=false;Assert.False(l.IsCurrentUnlockActivation(b,Now));storage=true;
        l.RecordEmergencyDisable(()=>AdminSid,()=>true,()=>true,Now);
        Assert.False(l.IsCurrentUnlockActivation(b,Now));
    }
    [Fact]
    public void MissingAuthorityOrMarkerEvidenceCannotCreateReceipt()
    {
        var l=Ledger();var b=Bind();authorized=false;
        Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"PREPARED"));authorized=true;marker=false;
        Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"PREPARED"));marker=true;
        Record(l,b,"PREPARED");marker=false;
        Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"APPLIED"));
        Assert.False(l.IsCurrentUnlockActivation(b,Now));
    }
    [Fact]
    public void ChangedRevisionReceiptInvalidatesUnlock()
    {
        var l=Ledger();var b=Bind();Record(l,b,"PREPARED");Record(l,b,"APPLIED");
        l.RecordManagerChange(Guid.NewGuid(),"READ_ONLY_CONFIG","PREPARED",new string('B',64),new string('E',64),
            ()=>AdminSid,()=>true,Now);
        Assert.False(l.IsCurrentUnlockActivation(b,Now));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
