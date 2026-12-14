using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class DisabledStartupPolicyTests
{
    [Fact]
    public void ExactEnvironmentRequired()
    {
        var layout=InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData");
        Assert.True(DisabledStartupPolicy.ExtractionMatches(layout,layout.ServiceCache,layout.ServiceTemp,layout.ServiceTemp));
        Assert.False(DisabledStartupPolicy.ExtractionMatches(layout,null,layout.ServiceTemp,layout.ServiceTemp));
        Assert.False(DisabledStartupPolicy.ExtractionMatches(layout,layout.ServiceCache,layout.DataRoot,layout.ServiceTemp));
        Assert.False(DisabledStartupPolicy.ExtractionMatches(layout,layout.ServiceCache,layout.ServiceTemp,layout.ServiceCache));
    }
    [Fact]
    public void CaseInsensitiveButNotSubstitutionOrAlternatePaths()
    {
        var layout=InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData");
        Assert.True(DisabledStartupPolicy.ExtractionMatches(layout,layout.ServiceCache.ToUpperInvariant(),layout.ServiceTemp,layout.ServiceTemp));
        Assert.False(DisabledStartupPolicy.ExtractionMatches(layout,layout.ServiceCache+"\\",layout.ServiceTemp,layout.ServiceTemp));
        Assert.False(DisabledStartupPolicy.ExtractionMatches(layout,"%TEMP%",layout.ServiceTemp,layout.ServiceTemp));
    }
}
public sealed class RetainedStartupAccessTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-startup-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    public RetainedStartupAccessTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var ledger=new OperationLedger(Db);
        ledger.InitializeFreshEmpty();ledger.PrepareFreshRetainedSidecars();
    }
    [Fact]
    public void FreshAndPopulatedLedgerRemainUsableAfterProbe()
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        ledger.VerifyRetainedStartupAccess();
        var tenant=Guid.NewGuid();var actor=Guid.NewGuid();
        var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
        string id=Assert.IsType<string>(ledger.BeginTeamsRead(tenant,actor,"fixture","activity",1,true,now));
        ledger.VerifyRetainedStartupAccess();
        ledger.FinishTeamsRead(id,true,now);
        ledger.VerifyRetainedStartupAccess();
        Assert.Null(ledger.BeginTeamsRead(tenant,actor,"fixture","activity",1,true,now));
        Assert.True(File.Exists(Db+"-wal"));Assert.True(File.Exists(Db+"-shm"));
    }
    [Fact]
    public void DefaultLedgerModeCannotProbeRetainedStorage()
    {
        Assert.Throws<UnauthorizedAccessException>(()=>new OperationLedger(Db).VerifyRetainedStartupAccess());
        Assert.True(File.Exists(Db+"-wal"));Assert.True(File.Exists(Db+"-shm"));
    }
    [Fact]
    public void RevokedApprovalFailsClosed()
    {
        bool approved=true;
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>approved);
        approved=false;
        Assert.Throws<UnauthorizedAccessException>(ledger.VerifyRetainedStartupAccess);
    }
    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public void MissingSidecarDeniesProbeWithoutRecreation(string suffix)
    {
        var ledger=OperationLedger.ForRetainedStorage(Db,()=>true);
        File.Delete(Db+suffix);
        Assert.Throws<InvalidOperationException>(ledger.VerifyRetainedStartupAccess);
        Assert.False(File.Exists(Db+suffix));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
