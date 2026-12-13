using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class PasswordPolicyTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    [Theory]
    [InlineData(null,true,24)]
    [InlineData(16,null,24)]
    [InlineData(16,true,null)]
    [InlineData(65,true,24)]
    [InlineData(-1,true,24)]
    public void UnknownOrUnsupportedPolicyDenied(int? min,bool? complexity,int? history)
        =>Assert.Null(EffectivePasswordPolicy.Create(min,complexity,history,PasswordPolicySource.DomainDefault,Now));

    [Fact]
    public void FineGrainedMinimumIsNotReplacedByDefault()
    {
        var policy=Assert.IsType<EffectivePasswordPolicy>(
            EffectivePasswordPolicy.Create(24,true,10,PasswordPolicySource.FineGrained,Now));
        Assert.False(policy.AllowsLength(16));Assert.True(policy.AllowsLength(24));
        Assert.Equal(PasswordPolicySource.FineGrained,policy.Source);
    }

    [Fact]
    public void ApplicationMinimumRemainsSixteen()
    {
        var policy=Assert.IsType<EffectivePasswordPolicy>(
            EffectivePasswordPolicy.Create(0,false,0,PasswordPolicySource.DomainDefault,Now));
        Assert.False(policy.AllowsLength(15));Assert.True(policy.AllowsLength(16));
    }

    [Fact]
    public void IntentProofRequiresExactBindingAndCommittedOutbox()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-proof-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var ledger=new OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
            var b=new OperationBinding(Guid.NewGuid(),Guid.NewGuid(),"fixture",Guid.NewGuid(),
                "S-1-5-21-1-2-3-1001","dc.example.invalid",1,MutationKind.Unlock);
            var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture",Now));
            Assert.False(ledger.HasExecutingIntent(id,b,Now));
            Assert.True(ledger.ClaimConfirmation(id,b,Now));
            Assert.False(ledger.HasExecutingIntent(id,b,Now));
            Assert.True(ledger.BeginExecution(id,b,Now));
            Assert.True(ledger.HasExecutingIntent(id,b,Now));
            Assert.False(ledger.HasExecutingIntent(id,b with {ActorId=Guid.NewGuid()},Now));
            Assert.False(ledger.HasExecutingIntent(id,b,Now.AddMinutes(5)));
            Assert.True(ledger.Complete(id,MutationOutcome.SuccessVerified,Now));
            Assert.False(ledger.HasExecutingIntent(id,b,Now));
        }
        finally {System.IO.Directory.Delete(folder,true);}
    }
}
