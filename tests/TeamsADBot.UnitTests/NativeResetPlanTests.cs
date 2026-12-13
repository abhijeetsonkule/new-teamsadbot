using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class NativeResetPlanTests : IDisposable
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly Guid Target=Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static DirectoryAccount User=>new(Target,"S-1-5-21-1-2-3-1001","fixture-user",
        "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
        Now.AddHours(-1).ToFileTime(),Now.AddDays(-1).ToFileTime(),long.MaxValue,1,true,true,true,false,0);
    private static OperationBinding Bind()=>new(Guid.NewGuid(),Guid.NewGuid(),"fixture",Target,User.Sid,User.DcFqdn,1,MutationKind.ResetPassword);
    private static ResetDispatchEvidence Evidence(OperationBinding b,string id="fixture")=>
        new(id,b.TenantId,b.ActorId,b.ConfigRevision,true,true,true,true,true,true);
    private static EffectivePasswordPolicy Policy=>EffectivePasswordPolicy.Create(16,true,10,PasswordPolicySource.DomainDefault,Now)!;
    private static ResetModificationPlan? Plan(OperationBinding b,ResetDispatchEvidence e,DirectoryAccount? a=null)=>
        ResetModificationPlan.Create("fixture",b,a??User,e,Policy,16,Now);
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-native-claim-"+Guid.NewGuid().ToString("N"));

    [Fact]
    public void DefaultResetDoesNotModifyOtherAttributes()
    {
        var b=Bind();Assert.Equal(new ResetModificationPlan(false,false),Plan(b,Evidence(b)));
    }
    [Fact]
    public void ExplicitApprovedFlagsRequireProvenAtomicBatch()
    {
        var b=Bind() with{AutoUnlock=true,ForceChange=true};
        Assert.Equal(new ResetModificationPlan(true,true),Plan(b,Evidence(b)));
        Assert.Null(Plan(b,Evidence(b) with{AtomicBatchProven=false}));
        Assert.Null(Plan(b,Evidence(b) with{ForceChangeApproved=false}));
        Assert.Null(Plan(b,Evidence(b) with{AutoUnlockApproved=false}));
    }
    [Fact]
    public void AlreadyUnlockedDoesNotWriteLockoutTime()
    {
        var b=Bind() with{AutoUnlock=true};
        Assert.Equal(new ResetModificationPlan(false,false),
            Plan(b,Evidence(b) with{AtomicBatchProven=false},User with{ComputedControl=0,LockoutTime=0}));
    }
    [Fact]
    public void WrongActorOrMissingHandoverDenied()
    {
        var b=Bind();var e=Evidence(b);
        Assert.Null(Plan(b,e with{ActorId=Guid.NewGuid()}));
        Assert.Null(Plan(b,e with{ConfigRevision=2}));
        Assert.Null(Plan(b,e with{BrowserPostClaimed=false}));
        Assert.Null(Plan(b,e with{HandoverReady=false}));
        Assert.Null(Plan(b,e with{ResetDelegationApproved=false}));
    }
    [Fact]
    public void VerificationRequiresSameTargetAndObservedRequestedEffects()
    {
        var before=User;var after=before with{PasswordLastSet=Now.ToFileTime()};
        Assert.True(new ResetModificationPlan(false,false).IsVerified(before,after,Now));
        Assert.False(new ResetModificationPlan(false,false).IsVerified(before,before,Now));
        Assert.False(new ResetModificationPlan(false,false).IsVerified(before,after with{DcFqdn="other.example.invalid"},Now));
        Assert.False(new ResetModificationPlan(true,false).IsVerified(before,after,Now));
        Assert.True(new ResetModificationPlan(true,true).IsVerified(before,after with{PasswordLastSet=0,LockoutTime=0,ComputedControl=0},Now));
    }
    [Fact]
    public void NativeDispatchClaimPersistsAcrossLedgerInstances()
    {
        System.IO.Directory.CreateDirectory(folder);
        string db=Path.Combine(folder,"audit.db");var ledger=new OperationLedger(db);ledger.Initialize();
        var b=Bind();var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"activity",Now));
        Assert.False(ledger.ClaimNativeDispatch(id,b,Now));
        Assert.True(ledger.ClaimConfirmation(id,b,Now));Assert.True(ledger.BeginExecution(id,b,Now));
        Assert.False(ledger.ClaimNativeDispatch(id,b with{ActorId=Guid.NewGuid()},Now));
        Assert.True(ledger.ClaimNativeDispatch(id,b,Now));
        var reopened=new OperationLedger(db);reopened.Initialize();
        Assert.False(reopened.ClaimNativeDispatch(id,b,Now));
        Assert.Equal(1,reopened.RecoverInterrupted(Now.AddSeconds(1)));
        Assert.False(reopened.ClaimNativeDispatch(id,b,Now.AddSeconds(1)));
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
