namespace TeamsADBot.Core.Configuration;

// Separate final acceptance step after a verified first-start trial has
// stopped. The callbacks may address only the newly created SCM handle.
// Success means running with writes disabled, not installation completion.
public static class WriteDisabledAutoStart
{
    public static bool Run(Func<bool> approved,Action prepareDemandStart,Action startOnce,
        Func<DisabledServiceTrialObservation> observe,Func<uint,bool> verifyReady,
        Action enableAutoStart,Func<uint,bool> verifyFinal,Action wait,Func<bool> disableAndStop)
    {
        ArgumentNullException.ThrowIfNull(approved);ArgumentNullException.ThrowIfNull(prepareDemandStart);
        ArgumentNullException.ThrowIfNull(startOnce);ArgumentNullException.ThrowIfNull(observe);
        ArgumentNullException.ThrowIfNull(verifyReady);ArgumentNullException.ThrowIfNull(enableAutoStart);
        ArgumentNullException.ThrowIfNull(verifyFinal);ArgumentNullException.ThrowIfNull(wait);
        ArgumentNullException.ThrowIfNull(disableAndStop);
        bool attempted=false,success=false;
        try
        {
            if(!approved())return false;
            attempted=true;
            prepareDemandStart();
            if(!approved())return false;
            startOnce();
            uint pinned=0;
            for(int i=0;i<DisabledServiceTrial.MaximumPolls;i++)
            {
                if(!approved())return false;
                var state=observe();
                if(state.State==DisabledServiceTrialState.StartPending)
                {
                    if(pinned!=0&&state.Pid!=pinned)return false;
                    if(state.Pid!=0)pinned=state.Pid;
                }
                else if(state.State==DisabledServiceTrialState.Running&&state.Pid!=0)
                {
                    if(pinned!=0&&state.Pid!=pinned)return false;
                    pinned=state.Pid;
                    if(verifyReady(pinned))
                    {
                        if(!approved()||observe()!=state)return false;
                        enableAutoStart();
                        success=approved()&&verifyFinal(pinned)&&observe()==state&&approved();
                        return success;
                    }
                }
                else return false;
                if(i+1<DisabledServiceTrial.MaximumPolls)wait();
            }
            return false;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        finally
        {
            if(attempted&&!success&&!disableAndStop())
                throw new InvalidOperationException("SCM_FINAL_ROLLBACK_UNCERTAIN");
        }
    }
}
