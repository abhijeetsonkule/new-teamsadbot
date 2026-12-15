using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class ReadOnlyTunnelRuntimeEvidenceTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-readonly-tunnel-proof-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private const string Sid="S-1-5-21-1-2-3-1001";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private bool storage=true;
    private OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>storage);
    private readonly Guid approval=Guid.NewGuid();
    public ReadOnlyTunnelRuntimeEvidenceTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
    }
    private void Record(OperationLedger l,string outcome,bool readOnly=true)=>
        l.RecordTunnelPilot(approval,Sid,outcome,Now,()=>true,readOnly);
    [Fact]
    public void CurrentProofRequiresDurableSuccessAndExactApprovalAndService()
    {
        var l=Ledger();Assert.False(l.IsCurrentReadOnlyTunnelProof(approval,Sid));
        Record(l,"PREPARED");Assert.False(l.IsCurrentReadOnlyTunnelProof(approval,Sid));
        Record(l,"SUCCESS_VERIFIED");Assert.True(Ledger().IsCurrentReadOnlyTunnelProof(approval,Sid));
        Assert.False(l.IsCurrentReadOnlyTunnelProof(Guid.NewGuid(),Sid));
        Assert.False(l.IsCurrentReadOnlyTunnelProof(approval,"S-1-5-21-1-2-3-1002"));
        Record(l,"SUCCESS_VERIFIED");Assert.True(l.IsCurrentReadOnlyTunnelProof(approval,Sid));
    }
    [Fact]
    public void ClosedEndpointProofCannotSubstituteForReadOnly()
    {
        var l=Ledger();Record(l,"PREPARED",false);Record(l,"SUCCESS_VERIFIED",false);
        Assert.False(l.IsCurrentReadOnlyTunnelProof(approval,Sid));
    }
    [Theory]
    [InlineData("BLOCKED")]
    [InlineData("FAILED")]
    [InlineData("NO_OP")]
    [InlineData("OUTCOME_UNKNOWN")]
    public void TerminalReceiptInvalidatesEarlierSuccess(string terminal)
    {
        var l=Ledger();Record(l,"PREPARED");Record(l,"SUCCESS_VERIFIED");Record(l,terminal);
        Assert.False(l.IsCurrentReadOnlyTunnelProof(approval,Sid));
    }
    [Fact]
    public void UnavailableRetainedStorageFailsClosed()
    {
        var l=Ledger();Record(l,"PREPARED");Record(l,"SUCCESS_VERIFIED");
        storage=false;Assert.False(l.IsCurrentReadOnlyTunnelProof(approval,Sid));
        Assert.False(new OperationLedger(Db).IsCurrentReadOnlyTunnelProof(approval,Sid));
    }
    private sealed class Paths:IProtectedPathVerifier
    {public bool IsApproved(string path,bool directory)=>true;}
    [Fact]
    public void FreshStoppedObservationDoesNotHoldHandleAgainstEmergencyWriter()
    {
        var path=Path.Combine(folder,"emergency-write-stop");File.WriteAllBytes(path,[1]);
        var latch=new EmergencyWriteLatch(folder,new Paths());
        Assert.True(latch.ConfirmPersistedStop());
        using(var writer=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
        {writer.WriteByte(0);writer.Flush(true);Assert.False(latch.ConfirmPersistedStop());}
        Assert.False(latch.ConfirmPersistedStop());
        latch.RequestStop(()=>true);Assert.True(latch.ConfirmPersistedStop());
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
