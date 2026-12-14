namespace TeamsADBot.Core.Configuration;

// Startup trial is not installation completion or permission to activate AD.
// Only a newly created, exclusively owned SCM handle may be used by callbacks.
public enum DisabledServiceTrialState { Stopped, StartPending, Running, Other }
public readonly record struct DisabledServiceTrialObservation(DisabledServiceTrialState State,uint Pid);
public static class DisabledServiceTrial
{
    // Bounded polling; this does not impose a timeout on synchronous native RPCs.
    public const int MaximumPolls=120;
    public static bool Run(Func<bool> approved,Action prepareManual,Action startOnce,
        Func<DisabledServiceTrialObservation> observe,Func<uint,bool> verifyReady,Action wait,
        Func<bool> disableAndStop)
    {
        ArgumentNullException.ThrowIfNull(approved);ArgumentNullException.ThrowIfNull(prepareManual);
        ArgumentNullException.ThrowIfNull(startOnce);ArgumentNullException.ThrowIfNull(observe);
        ArgumentNullException.ThrowIfNull(verifyReady);ArgumentNullException.ThrowIfNull(wait);
        ArgumentNullException.ThrowIfNull(disableAndStop);
        bool attempted=false,verified=false,clean=false;
        try
        {
            if(!approved())return false;
            attempted=true;
            prepareManual();
            if(!approved())return false;
            startOnce();
            uint pinned=0;
            for(int i=0;i<MaximumPolls;i++)
            {
                if(!approved())break;
                var state=observe();
                if(state.State==DisabledServiceTrialState.Running&&state.Pid!=0)
                {
                    if(pinned!=0&&pinned!=state.Pid)break;
                    pinned=state.Pid;
                    if(verifyReady(pinned))
                    {
                        verified=approved()&&observe()==state;
                        break;
                    }
                }
                else if(state.State!=DisabledServiceTrialState.StartPending||pinned!=0)break;
                if(i+1<MaximumPolls)wait();
            }
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){verified=false;}
        finally
        {
            if(attempted)clean=disableAndStop();
        }
        return verified&&clean&&approved();
    }
}
