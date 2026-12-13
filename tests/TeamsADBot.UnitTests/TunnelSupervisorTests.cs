using TeamsADBot.Core.Tunnel;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class TunnelSupervisorTests
{
    private static TunnelLaunchEvidence Approved()=>new(true,true,true,true,true,true,true,true);
    private sealed class Factory(Func<CancellationToken,Task<IOwnedTunnel?>> start):IOwnedTunnelFactory
    {
        public int Starts;
        public Task<IOwnedTunnel?> StartAsync(CancellationToken ct){Starts++;return start(ct);}
    }
    private sealed class Child(Func<CancellationToken,Task<TunnelObservation>> observe,bool failCleanup=false):IOwnedTunnel
    {
        public int Disposals;
        public Task<TunnelObservation> ObserveAsync(CancellationToken ct)=>observe(ct);
        public ValueTask DisposeAsync()
        {
            Disposals++;
            if(failCleanup)throw new InvalidOperationException("fixture cleanup uncertain");
            return ValueTask.CompletedTask;
        }
    }
    private static Task NoDelay(TimeSpan d,CancellationToken ct){ct.ThrowIfCancellationRequested();return Task.CompletedTask;}
    [Fact]
    public async Task NoLaunchWithoutApproval()
    {
        var f=new Factory(_=>throw new InvalidOperationException());
        var s=new TunnelSupervisor(f,()=>Approved() with{HostReady=false},NoDelay,()=>0);
        Assert.Equal(TunnelLifecycleState.Blocked,await s.RunAsync(default));
        Assert.Equal(0,f.Starts);
    }
    [Fact]
    public async Task VerifiedExitIsCleanedBeforeRetryAndBudgetIsBounded()
    {
        var children=new List<Child>();var waits=new List<TimeSpan>();
        var f=new Factory(_=>
        {
            Assert.All(children,c=>Assert.Equal(1,c.Disposals));
            var child=new Child(_=>Task.FromResult(TunnelObservation.Exited));
            children.Add(child);return Task.FromResult<IOwnedTunnel?>(child);
        });
        var s=new TunnelSupervisor(f,Approved,(d,_)=>{waits.Add(d);return Task.CompletedTask;},()=>0);
        Assert.Equal(TunnelLifecycleState.Exhausted,await s.RunAsync(default));
        Assert.Equal(5,f.Starts);Assert.All(children,c=>Assert.Equal(1,c.Disposals));
        Assert.Equal(new[]{2d,4d,8d,16d},waits.Select(x=>x.TotalSeconds).ToArray());
        Assert.Equal(5,s.Snapshot.LaunchAttempts);
    }
    [Fact]
    public async Task RevocationAfterHealthyProbeStopsAndCleans()
    {
        bool ready=true;
        var child=new Child(_=>{ready=false;return Task.FromResult(TunnelObservation.Healthy);});
        var f=new Factory(_=>Task.FromResult<IOwnedTunnel?>(child));
        var s=new TunnelSupervisor(f,()=>Approved() with{ProviderApproved=ready},NoDelay,()=>0);
        Assert.Equal(TunnelLifecycleState.Blocked,await s.RunAsync(default));
        Assert.Equal(1,f.Starts);Assert.Equal(1,child.Disposals);
    }
    [Fact]
    public async Task CancellationDuringHealthWaitStillCleansAndRejectsConcurrentRun()
    {
        using var cancel=new CancellationTokenSource();
        var observing=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var child=new Child(async ct=>
        {
            observing.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan,ct);
            return TunnelObservation.Healthy;
        });
        var f=new Factory(_=>Task.FromResult<IOwnedTunnel?>(child));
        var s=new TunnelSupervisor(f,Approved,NoDelay,()=>0);
        var run=s.RunAsync(cancel.Token);
        await observing.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(TunnelLifecycleState.Blocked,await s.RunAsync(default));
        cancel.Cancel();
        Assert.Equal(TunnelLifecycleState.Stopped,await run.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(1,f.Starts);Assert.Equal(1,child.Disposals);
    }
    [Fact]
    public async Task UncertainCleanupLatchesAndPreventsAllSubsequentLaunches()
    {
        var child=new Child(_=>Task.FromResult(TunnelObservation.Unhealthy),true);
        var f=new Factory(_=>Task.FromResult<IOwnedTunnel?>(child));
        var s=new TunnelSupervisor(f,Approved,NoDelay,()=>0);
        Assert.Equal(TunnelLifecycleState.OwnershipUnknown,await s.RunAsync(default));
        Assert.Equal(TunnelLifecycleState.OwnershipUnknown,await s.RunAsync(default));
        Assert.Equal(1,f.Starts);Assert.Equal(1,child.Disposals);
    }
    [Fact]
    public async Task UncertainStartNeverRetries()
    {
        var f=new Factory(_=>throw new InvalidOperationException("fixture start uncertain"));
        var s=new TunnelSupervisor(f,Approved,NoDelay,()=>0);
        Assert.Equal(TunnelLifecycleState.OwnershipUnknown,await s.RunAsync(default));
        Assert.Equal(TunnelLifecycleState.OwnershipUnknown,await s.RunAsync(default));Assert.Equal(1,f.Starts);
    }
    [Fact]
    public async Task VerifiedAbsentChildCanRetryButApprovalIsCheckedAgain()
    {
        bool approved=true;
        var f=new Factory(_=>Task.FromResult<IOwnedTunnel?>(null));
        var s=new TunnelSupervisor(f,()=>Approved() with{HostReady=approved},(d,ct)=>{approved=false;return Task.CompletedTask;},()=>0);
        Assert.Equal(TunnelLifecycleState.Blocked,await s.RunAsync(default));Assert.Equal(1,f.Starts);
    }
    [Fact]
    public async Task HealthyStateRequiresObservationAndCancellationStops()
    {
        using var cancel=new CancellationTokenSource();
        var child=new Child(_=>Task.FromResult(TunnelObservation.Healthy));
        var f=new Factory(_=>Task.FromResult<IOwnedTunnel?>(child));
        TunnelSupervisor? s=null;
        s=new TunnelSupervisor(f,Approved,(d,ct)=>
        {
            Assert.Equal(TunnelLifecycleState.Healthy,s!.Snapshot.State);
            Assert.Equal(TimeSpan.FromSeconds(5),d);cancel.Cancel();return Task.FromCanceled(ct);
        },()=>0);
        Assert.Equal(TunnelLifecycleState.Stopped,await s.RunAsync(cancel.Token));Assert.Equal(1,child.Disposals);
    }
}
