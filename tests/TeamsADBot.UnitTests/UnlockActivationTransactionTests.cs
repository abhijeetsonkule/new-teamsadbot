using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class UnlockActivationTransactionTests:IDisposable
{
    private sealed class Paths:IProtectedPathVerifier
    {
        public bool Approved=true;
        public bool IsApproved(string path,bool directory)=>Approved;
    }
    private sealed class Clock:TimeProvider
    {public override DateTimeOffset GetUtcNow()=>Now;}
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-unlock-tx-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private string MarkerPath=>Path.Combine(folder,"emergency-write-stop");
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private readonly Paths paths=new();
    private readonly UnlockActivationBinding binding=new(Guid.NewGuid(),3,new string('A',64),new string('B',64),
        new string('C',64),Guid.NewGuid(),Now,Now.AddMinutes(30));
    private bool current=true,ownership=true,storage=true;
    private const string Sid="S-1-5-21-1-2-3-1001";
    public UnlockActivationTransactionTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
        File.WriteAllBytes(MarkerPath,[1]);
    }
    private OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>storage);
    private UnlockActivationMarker Marker()=>new(folder,paths);
    private UnlockActivationResult Run(Func<bool>? approval=null,Func<string?>? admin=null)=>
        UnlockActivationTransaction.Execute(Ledger(),binding,Marker(),admin??(()=>Sid),approval??(()=>current),()=>ownership,new Clock());
    [Fact]
    public void SuccessfulTransactionRequiresExactCurrentDurablePair()
    {
        var result=Run();
        Assert.True(result.ReadyForServiceAcknowledgement);Assert.False(result.PersistedStop);
        Assert.NotNull(result.AppliedReceiptId);Assert.Null(result.TerminalReceiptId);
        Assert.True(Marker().ConfirmReleased());Assert.True(Ledger().IsCurrentUnlockActivation(binding,Now));
        Assert.False(Ledger().IsCurrentUnlockActivation(binding with{ServiceInstance=Guid.NewGuid()},Now));
    }
    [Fact]
    public void ReplayCannotReleaseStoppedMarkerAgain()
    {
        Assert.True(Run().ReadyForServiceAcknowledgement);
        File.WriteAllBytes(MarkerPath,[1]);
        var result=Run();Assert.False(result.ReadyForServiceAcknowledgement);Assert.True(result.PersistedStop);
        Assert.True(Marker().ConfirmStopped());
    }
    [Fact]
    public void ExistingReleasedMarkerNeverAdoptedOrChanged()
    {
        File.WriteAllBytes(MarkerPath,[0]);var result=Run();
        Assert.False(result.ReadyForServiceAcknowledgement);Assert.False(result.PersistedStop);
        Assert.True(Marker().ConfirmReleased());Assert.False(Ledger().IsCurrentUnlockActivation(binding,Now));
    }
    [Fact]
    public void MissingApprovalCannotRelease()
    {
        current=false;var result=Run();Assert.False(result.ReadyForServiceAcknowledgement);Assert.True(result.PersistedStop);
        Assert.False(Ledger().IsCurrentUnlockActivation(binding,Now));
    }
    [Fact]
    public void MissingMarkerNeverCreated()
    {
        File.Delete(MarkerPath);var result=Run();
        Assert.False(result.ReadyForServiceAcknowledgement);Assert.False(result.PersistedStop);Assert.False(File.Exists(MarkerPath));
    }
    [Fact]
    public void RevocationDuringAppliedReceiptRestoresStop()
    {
        // Admin callback runs outside the exclusive marker handle.
        string? Admin(){if(Marker().ConfirmReleased())current=false;return current?Sid:null;}
        var result=Run(admin:Admin);
        Assert.False(result.ReadyForServiceAcknowledgement);Assert.True(result.PersistedStop);
        Assert.True(Marker().ConfirmStopped());Assert.False(Ledger().IsCurrentUnlockActivation(binding,Now));
    }
    [Fact]
    public void AuditStorageFailureAfterReleaseRestoresStop()
    {
        string? Admin(){if(Marker().ConfirmReleased())storage=false;return Sid;}
        var result=Run(admin:Admin);Assert.False(result.ReadyForServiceAcknowledgement);Assert.True(result.PersistedStop);
        storage=true;Assert.False(Ledger().IsCurrentUnlockActivation(binding,Now));
    }
    [Fact]
    public void UnconfirmedRollbackIsReportedWithoutSuccess()
    {
        string? Admin(){if(Marker().ConfirmReleased()){current=false;ownership=false;}return current?Sid:null;}
        var result=Run(admin:Admin);
        Assert.False(result.ReadyForServiceAcknowledgement);Assert.False(result.PersistedStop);
        Assert.Null(result.AppliedReceiptId);Assert.False(Ledger().IsCurrentUnlockActivation(binding,Now));
    }
    [Fact]
    public void UnapprovedPathNeverModified()
    {
        paths.Approved=false;var result=Run();
        Assert.False(result.ReadyForServiceAcknowledgement);Assert.False(result.PersistedStop);
        Assert.Equal(new byte[]{1},File.ReadAllBytes(MarkerPath));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
