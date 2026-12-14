using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class InstallApprovalAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-install-audit-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static InstallAuditBinding Binding()=>new(Guid.NewGuid(),"S-1-5-21-1-2-3-1000");
    public InstallApprovalAuditTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var ledger=new OperationLedger(Db);ledger.InitializeFreshEmpty();ledger.PrepareFreshRetainedSidecars();
    }
    private OperationLedger Open()=>OperationLedger.ForRetainedStorage(Db,()=>true);
    [Theory]
    [InlineData(InstallAuditOutcome.RegisteredDisabled)]
    [InlineData(InstallAuditOutcome.TrialVerifiedStopped)]
    [InlineData(InstallAuditOutcome.RunningWriteDisabled)]
    [InlineData(InstallAuditOutcome.ReconciliationRequired)]
    public void IntentAndOutcomeSurviveReopenAndCannotRepeat(InstallAuditOutcome outcome)
    {
        var binding=Binding();Open().PrepareInstallAudit(binding,Now);
        Assert.Throws<InvalidOperationException>(()=>Open().PrepareInstallAudit(binding,Now));
        Open().FinishInstallAudit(binding,outcome,Now.AddSeconds(1));
        Assert.Throws<InvalidOperationException>(()=>Open().FinishInstallAudit(binding,outcome,Now.AddSeconds(2)));
        Assert.True(File.Exists(Db+"-wal"));Assert.True(File.Exists(Db+"-shm"));
    }
    [Fact]
    public void OutcomeRequiresMatchingIntentAndActor()
    {
        var binding=Binding();
        Assert.Throws<InvalidOperationException>(()=>Open().FinishInstallAudit(binding,InstallAuditOutcome.RunningWriteDisabled,Now));
        Open().PrepareInstallAudit(binding,Now);
        Assert.Throws<InvalidOperationException>(()=>Open().FinishInstallAudit(binding with{AdministratorSid="S-1-5-21-1-2-3-1001"},InstallAuditOutcome.RunningWriteDisabled,Now));
        Assert.Throws<InvalidOperationException>(()=>Open().FinishInstallAudit(binding,InstallAuditOutcome.RunningWriteDisabled,Now.AddSeconds(-1)));
    }
    [Fact]
    public void NonRetainedAndRevokedStorageDenyIntent()
    {
        var binding=Binding();
        Assert.Throws<UnauthorizedAccessException>(()=>new OperationLedger(Db).PrepareInstallAudit(binding,Now));
        bool allowed=true;var ledger=OperationLedger.ForRetainedStorage(Db,()=>allowed);allowed=false;
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareInstallAudit(binding,Now));
        Open().PrepareInstallAudit(binding,Now);
    }
    [Fact]
    public void InvalidBindingAndOutcomeRejected()
    {
        Assert.Throws<ArgumentException>(()=>Open().PrepareInstallAudit(new(Guid.Empty,"S-1-5-18"),Now));
        Assert.Throws<ArgumentException>(()=>Open().FinishInstallAudit(Binding(),(InstallAuditOutcome)99,Now));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
