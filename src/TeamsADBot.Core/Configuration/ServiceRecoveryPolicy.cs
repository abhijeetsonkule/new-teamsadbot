namespace TeamsADBot.Core.Configuration;

public readonly record struct ServiceRecoveryAction(uint Type,uint DelayMilliseconds);

// Fixed candidate policy: restart twice after a crash, then NONE (including
// subsequent failures), with a quiet-day counter reset. Never run a command,
// reboot the PC, change account or restart after a reported normal stop.
public static class ServiceRecoveryPolicy
{
    public const uint ResetSeconds=86400;
    public static IReadOnlyList<ServiceRecoveryAction> Actions {get;}=Array.AsReadOnly(new ServiceRecoveryAction[]
    {
        new(1,30000),new(1,120000),new(0,0)
    });
    public static bool Matches(uint resetSeconds,bool nonCrashFailures,bool hasRebootMessage,
        bool hasCommand,IReadOnlyList<ServiceRecoveryAction> actions)=>
        resetSeconds==ResetSeconds&&!nonCrashFailures&&!hasRebootMessage&&!hasCommand&&
        actions.SequenceEqual(Actions);
}
