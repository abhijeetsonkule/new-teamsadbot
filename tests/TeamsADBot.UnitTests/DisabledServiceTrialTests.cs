using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class DisabledServiceTrialTests
{
    private static readonly DisabledServiceTrialObservation Running=new(DisabledServiceTrialState.Running,42);
    [Fact]
    public void TrialStartsOnceAndDisablesStopsAfterReadiness()
    {
        var calls=new List<string>();
        Assert.True(DisabledServiceTrial.Run(()=>true,()=>calls.Add("manual"),()=>calls.Add("start"),
            ()=>Running,pid=>{Assert.Equal(42u,pid);calls.Add("verify");return true;},()=>calls.Add("wait"),
            ()=>{calls.Add("disable-stop");return true;}));
        Assert.Equal(new[]{"manual","start","verify","disable-stop"},calls);
    }
    [Fact]
    public void InitialDenialDoesNotTouchService()
    {
        int touches=0;
        Assert.False(DisabledServiceTrial.Run(()=>false,()=>touches++,()=>touches++,()=>Running,
            _=>true,()=>touches++,()=>{touches++;return true;}));
        Assert.Equal(0,touches);
    }
    [Fact]
    public void RevocationAfterManualStillCleansUpWithoutStarting()
    {
        bool approved=true;int starts=0,cleanup=0;
        Assert.False(DisabledServiceTrial.Run(()=>approved,()=>approved=false,()=>starts++,()=>Running,
            _=>true,()=>{},()=>{cleanup++;return true;}));
        Assert.Equal(0,starts);Assert.Equal(1,cleanup);
    }
    [Fact]
    public void StartFailureCleansUpWithoutRetry()
    {
        int starts=0,cleanup=0;
        Assert.False(DisabledServiceTrial.Run(()=>true,()=>{},()=>{starts++;throw new InvalidOperationException();},
            ()=>Running,_=>true,()=>{},()=>{cleanup++;return true;}));
        Assert.Equal(1,starts);Assert.Equal(1,cleanup);
    }
    [Fact]
    public void RunningWithoutReceiptIsBounded()
    {
        int checks=0,waits=0,cleanup=0;
        Assert.False(DisabledServiceTrial.Run(()=>true,()=>{},()=>{},()=>Running,
            _=>{checks++;return false;},()=>waits++,()=>{cleanup++;return true;}));
        Assert.Equal(DisabledServiceTrial.MaximumPolls,checks);
        Assert.Equal(DisabledServiceTrial.MaximumPolls-1,waits);Assert.Equal(1,cleanup);
    }
    [Fact]
    public void ReplacementPidNotAdopted()
    {
        int observations=0,verifications=0;
        Assert.False(DisabledServiceTrial.Run(()=>true,()=>{},()=>{},
            ()=>++observations==1?Running:Running with{Pid=43},
            _=>{verifications++;return false;},()=>{},()=>true));
        Assert.Equal(1,verifications);
    }
    [Fact]
    public void ChangedStateAfterReadinessDenies()
    {
        int observations=0;
        Assert.False(DisabledServiceTrial.Run(()=>true,()=>{},()=>{},
            ()=>++observations==1?Running:new(DisabledServiceTrialState.Stopped,0),_=>true,()=>{},()=>true));
    }
    [Fact]
    public void UnverifiedCleanupCannotSucceed()
    {
        Assert.False(DisabledServiceTrial.Run(()=>true,()=>{},()=>{},()=>Running,_=>true,()=>{},()=>false));
    }
}
