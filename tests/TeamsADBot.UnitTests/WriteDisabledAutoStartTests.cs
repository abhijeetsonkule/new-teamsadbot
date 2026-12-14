using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class WriteDisabledAutoStartTests
{
    private static readonly DisabledServiceTrialObservation Running=new(DisabledServiceTrialState.Running,42);
    [Fact]
    public void FinalSuccessLeavesServiceRunningOnlyAfterExactReadback()
    {
        var calls=new List<string>();
        Assert.True(WriteDisabledAutoStart.Run(()=>true,()=>calls.Add("demand"),()=>calls.Add("start"),()=>Running,
            pid=>{Assert.Equal(42u,pid);calls.Add("ready");return true;},()=>calls.Add("auto"),
            pid=>{Assert.Equal(42u,pid);calls.Add("final");return true;},()=>calls.Add("wait"),()=>{calls.Add("stop");return true;}));
        Assert.Equal(new[]{"demand","start","ready","auto","final"},calls);
    }
    [Fact]
    public void NoInitialApprovalMeansNoMutation()
    {
        int calls=0;
        Assert.False(WriteDisabledAutoStart.Run(()=>false,()=>calls++,()=>calls++,()=>Running,_=>true,()=>calls++,
            _=>true,()=>calls++,()=>{calls++;return true;}));
        Assert.Equal(0,calls);
    }
    [Fact]
    public void NoReceiptNeverEnablesAutomaticStart()
    {
        int checks=0,enabled=0,clean=0;
        Assert.False(WriteDisabledAutoStart.Run(()=>true,()=>{},()=>{},()=>Running,_=>{checks++;return false;},
            ()=>enabled++,_=>true,()=>{},()=>{clean++;return true;}));
        Assert.Equal(DisabledServiceTrial.MaximumPolls,checks);Assert.Equal(0,enabled);Assert.Equal(1,clean);
    }
    [Fact]
    public void ReadbackFailureDisablesAndStops()
    {
        int enabled=0,clean=0;
        Assert.False(WriteDisabledAutoStart.Run(()=>true,()=>{},()=>{},()=>Running,_=>true,()=>enabled++,
            _=>false,()=>{},()=>{clean++;return true;}));
        Assert.Equal(1,enabled);Assert.Equal(1,clean);
    }
    [Fact]
    public void RevokedApprovalAfterEnablingDisablesAndStops()
    {
        bool approved=true;int clean=0;
        Assert.False(WriteDisabledAutoStart.Run(()=>approved,()=>{},()=>{},()=>Running,_=>true,()=>approved=false,
            _=>true,()=>{},()=>{clean++;return true;}));
        Assert.Equal(1,clean);
    }
    [Fact]
    public void ChangedPidBetweenPendingAndRunningNotAdopted()
    {
        int reads=0,enabled=0,clean=0;
        Assert.False(WriteDisabledAutoStart.Run(()=>true,()=>{},()=>{},
            ()=>++reads==1?new(DisabledServiceTrialState.StartPending,41):Running,
            _=>true,()=>enabled++,_=>true,()=>{},()=>{clean++;return true;}));
        Assert.Equal(0,enabled);Assert.Equal(1,clean);
    }
    [Fact]
    public void ReplacedProcessAfterAutoStartCannotBeAccepted()
    {
        int reads=0,clean=0;
        Assert.False(WriteDisabledAutoStart.Run(()=>true,()=>{},()=>{},
            ()=>++reads<=2?Running:Running with{Pid=43},_=>true,()=>{},_=>true,()=>{},()=>{clean++;return true;}));
        Assert.Equal(1,clean);
    }
    [Fact]
    public void FailedStartDoesNotRetryAndCleanupUncertaintyIsReported()
    {
        int starts=0;
        Assert.Throws<InvalidOperationException>(()=>WriteDisabledAutoStart.Run(()=>true,()=>{},
            ()=>{starts++;throw new InvalidOperationException();},()=>Running,_=>true,()=>{},_=>true,()=>{},()=>false));
        Assert.Equal(1,starts);
    }
}
