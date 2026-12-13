using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Management;

// All observations must come from a trusted Windows verifier, never the pipe peer.
public sealed record ServiceProcessObservation(uint ScmPid,uint ProcessPid,uint ServiceType,uint State,uint StartType,
    string? RegisteredCommand,string? RegisteredAccountSid,string? ImagePath,string? TokenUserSid,
    bool ServiceSidEnabled,bool Administrator,bool ProcessAlive);

public static class LocalManagerServiceProof
{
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
