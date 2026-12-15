namespace TeamsADBot.Core.Tunnel;

public enum TunnelObservation { Healthy, Exited, Unhealthy }
public enum TunnelLifecycleState { Stopped, Blocked, Starting, Healthy, Backoff, Exhausted, OwnershipUnknown }
public sealed record TunnelLifecycleSnapshot(TunnelLifecycleState State,int LaunchAttempts);

// Implementations MUST own the entire child lifetime before it can execute.
// null means verified no child was created (or all children are confirmed gone).
// An exception means ownership may be uncertain: the supervisor must not retry.
// Windows native Job Object and validated provider probe are separate adapters.
public interface IOwnedTunnelFactory
{
    Task<IOwnedTunnel?> StartAsync(CancellationToken ct);
}
public interface IOwnedTunnel : IAsyncDisposable
{
    // Must be bounded and cancellation-aware; never expose raw child output.
    // Healthy requires an independently approved endpoint probe, not just PID.
    Task<TunnelObservation> ObserveAsync(CancellationToken ct);
    // DisposeAsync MUST confirm owned process tree termination or throw.
}

// Single in-process supervisor. A production factory must additionally hold
// exclusive cross-process ownership and verify protected binary/config paths.
public sealed class TunnelSupervisor
{
    private readonly IOwnedTunnelFactory factory;
    private readonly Func<TunnelLaunchEvidence> approval;
    private readonly Func<TimeSpan,CancellationToken,Task> delay;
    private readonly Func<int> jitter;
    private readonly TimeSpan initialGrace;
    private int running;
    private int ownershipUnknown;
    private TunnelLifecycleSnapshot snapshot=new(TunnelLifecycleState.Stopped,0);
    public TunnelLifecycleSnapshot Snapshot=>Volatile.Read(ref snapshot);
    public const int MaxLaunchAttempts=5;
    private static readonly TimeSpan HealthInterval=TimeSpan.FromSeconds(5);

    public TunnelSupervisor(IOwnedTunnelFactory factory,Func<TunnelLaunchEvidence> approval,
        Func<TimeSpan,CancellationToken,Task>? delay=null,Func<int>? jitter=null,TimeSpan? initialGrace=null)
    {
        this.initialGrace=initialGrace??TimeSpan.Zero;
        if(this.initialGrace<TimeSpan.Zero||this.initialGrace>TimeSpan.FromSeconds(30))throw new ArgumentOutOfRangeException(nameof(initialGrace));
        this.factory=factory;this.approval=approval;
        this.delay=delay??((d,ct)=>Task.Delay(d,ct));
        this.jitter=jitter??(()=>System.Security.Cryptography.RandomNumberGenerator.GetInt32(0,1001));
    }
    private void Publish(TunnelLifecycleState state,int attempts)=>Volatile.Write(ref snapshot,new(state,attempts));
    private bool Approved()
    {
        try{return approval().Ready;}
        catch{return false;}
    }
    private TunnelLifecycleState Latch(int attempts)
    {
        Interlocked.Exchange(ref ownershipUnknown,1);
        Publish(TunnelLifecycleState.OwnershipUnknown,attempts);
        return TunnelLifecycleState.OwnershipUnknown;
    }

    // Runs until stopped, revoked, exhausted or ownership becomes uncertain.
    // No detached task or automatic restart after returning.
    public async Task<TunnelLifecycleState> RunAsync(CancellationToken ct)
    {
        if(Interlocked.CompareExchange(ref running,1,0)!=0)
            return TunnelLifecycleState.Blocked;
        int attempts=0;
        try
        {
            if(Volatile.Read(ref ownershipUnknown)!=0)return Latch(Snapshot.LaunchAttempts);
            while(attempts<MaxLaunchAttempts)
            {
                ct.ThrowIfCancellationRequested();
                if(!Approved()){Publish(TunnelLifecycleState.Blocked,attempts);return TunnelLifecycleState.Blocked;}
                attempts++;Publish(TunnelLifecycleState.Starting,attempts);
                IOwnedTunnel? process;
                // Even cancellation during launch is uncertain unless the factory
                // explicitly returns null after confirming no surviving child.
                try{process=await factory.StartAsync(ct).ConfigureAwait(false);}
                catch{return Latch(attempts);}
                bool revoked=false;
                bool cancelled=false;
                if(process is not null)
                {
                    try
                    {
                        if(initialGrace>TimeSpan.Zero)await delay(initialGrace,ct).ConfigureAwait(false);
                        while(true)
                        {
                            ct.ThrowIfCancellationRequested();
                            if(!Approved()){revoked=true;break;}
                            TunnelObservation observed=await process.ObserveAsync(ct).ConfigureAwait(false);
                            if(observed!=TunnelObservation.Healthy)break;
                            // Never publish healthy on revoked/cancelled evidence.
                            ct.ThrowIfCancellationRequested();
                            if(!Approved()){revoked=true;break;}
                            Publish(TunnelLifecycleState.Healthy,attempts);
                            await delay(HealthInterval,ct).ConfigureAwait(false);
                        }
                    }
                    catch(OperationCanceledException) when(ct.IsCancellationRequested){cancelled=true;}
                    catch{/* Sanitized failure; retry only after confirmed cleanup. */}
                    // Cancellation must not cancel cleanup. The adapter owns the
                    // bounded termination/verification contract, not this token.
                    try{await process.DisposeAsync().ConfigureAwait(false);}
                    catch{return Latch(attempts);}
                }
                if(cancelled||ct.IsCancellationRequested){Publish(TunnelLifecycleState.Stopped,attempts);return TunnelLifecycleState.Stopped;}
                if(revoked||!Approved()){Publish(TunnelLifecycleState.Blocked,attempts);return TunnelLifecycleState.Blocked;}
                if(attempts==MaxLaunchAttempts)break;
                Publish(TunnelLifecycleState.Backoff,attempts);
                await delay(TunnelLaunchPolicy.RetryDelay(attempts,jitter()),ct).ConfigureAwait(false);
            }
            Publish(TunnelLifecycleState.Exhausted,attempts);
            return TunnelLifecycleState.Exhausted;
        }
        catch(OperationCanceledException) when(ct.IsCancellationRequested)
        {
            Publish(TunnelLifecycleState.Stopped,attempts);return TunnelLifecycleState.Stopped;
        }
        catch
        {
            // Only reached outside the owned process block; fail closed.
            Publish(TunnelLifecycleState.Blocked,attempts);return TunnelLifecycleState.Blocked;
        }
        finally{Volatile.Write(ref running,0);}
    }
}
