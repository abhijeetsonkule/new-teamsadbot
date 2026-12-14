using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class ServiceRecoveryPolicyTests
{
    [Fact]
    public void ExactBoundedCrashOnlyPolicyAccepted()
    {
        Assert.Equal(86400u,ServiceRecoveryPolicy.ResetSeconds);
        Assert.Equal(new[]{new ServiceRecoveryAction(1,30000),new ServiceRecoveryAction(1,120000),new ServiceRecoveryAction(0,0)},ServiceRecoveryPolicy.Actions);
        Assert.True(ServiceRecoveryPolicy.Matches(86400,false,false,false,ServiceRecoveryPolicy.Actions));
    }
    [Theory]
    [InlineData(0u)]
    [InlineData(60u)]
    [InlineData(uint.MaxValue)]
    public void WrongResetPeriodRejected(uint seconds)=>
        Assert.False(ServiceRecoveryPolicy.Matches(seconds,false,false,false,ServiceRecoveryPolicy.Actions));
    [Theory]
    [InlineData(true,false,false)]
    [InlineData(false,true,false)]
    [InlineData(false,false,true)]
    public void NonCrashRebootMessageOrCommandRejected(bool nonCrash,bool reboot,bool command)=>
        Assert.False(ServiceRecoveryPolicy.Matches(86400,nonCrash,reboot,command,ServiceRecoveryPolicy.Actions));
    [Fact]
    public void RepeatingRestartRejected()=>
        Assert.False(ServiceRecoveryPolicy.Matches(86400,false,false,false,
            new[]{new ServiceRecoveryAction(1,30000),new ServiceRecoveryAction(1,120000),new ServiceRecoveryAction(1,120000)}));
    [Theory]
    [InlineData(2u)]
    [InlineData(3u)]
    public void RebootOrRunCommandRejected(uint type)=>
        Assert.False(ServiceRecoveryPolicy.Matches(86400,false,false,false,
            new[]{new ServiceRecoveryAction(type,30000),new ServiceRecoveryAction(1,120000),new ServiceRecoveryAction(0,0)}));
    [Fact]
    public void MissingExtraOrWrongDelayRejected()
    {
        var actions=ServiceRecoveryPolicy.Actions.ToArray();
        Assert.False(ServiceRecoveryPolicy.Matches(86400,false,false,false,actions.Take(2).ToArray()));
        Assert.False(ServiceRecoveryPolicy.Matches(86400,false,false,false,actions.Append(new(0,0)).ToArray()));
        actions[0]=new(1,0);
        Assert.False(ServiceRecoveryPolicy.Matches(86400,false,false,false,actions));
    }
}
