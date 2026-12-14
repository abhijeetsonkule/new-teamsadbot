using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Management;

// All observations must come from a trusted Windows verifier, never the pipe peer.
public sealed record ServiceProcessObservation(uint ScmPid,uint ProcessPid,uint ServiceType,uint State,uint StartType,
    string? RegisteredCommand,string? RegisteredAccountSid,string? ImagePath,string? TokenUserSid,
    bool ServiceSidEnabled,bool Administrator,bool ProcessAlive);

public static class LocalManagerServiceProof
{
    // Stopped ownership check is deliberately stricter than an SCM status
    // query: exact disabled configuration, zero PID, own-process and account.
    public static bool MatchesStoppedDisabled(ServiceRegistrationPlan plan,uint pid,uint type,uint state,
        uint startType,string? command,string? accountSid)
    {
        ArgumentNullException.ThrowIfNull(plan);
        return pid==0&&state==1&&plan.Matches(type,startType,command,accountSid);
    }
    public static bool Matches(ServiceRegistrationPlan plan,uint pinnedPid,ServiceProcessObservation observation)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(observation);
        return pinnedPid!=0&&observation.ScmPid==pinnedPid&&observation.ProcessPid==pinnedPid&&
            observation.ServiceType==ServiceRegistrationPlan.OwnProcess&&observation.State==4&&
            observation.StartType is 2 or 3&&
            string.Equals(observation.RegisteredCommand,plan.BinaryCommand,StringComparison.Ordinal)&&
            string.Equals(observation.RegisteredAccountSid,plan.AccountSid,StringComparison.Ordinal)&&
            string.Equals(observation.ImagePath,plan.Layout.Executable,StringComparison.OrdinalIgnoreCase)&&
            string.Equals(observation.TokenUserSid,plan.AccountSid,StringComparison.Ordinal)&&
            observation.ServiceSidEnabled&&!observation.Administrator&&observation.ProcessAlive;
    }
}
