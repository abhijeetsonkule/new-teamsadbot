namespace TeamsADBot.Core.Configuration;

public enum DisabledInstallStep { Approval, Staging, Registration }
public sealed record DisabledInstallResult(bool RegisteredDisabled,DisabledInstallStep Step,
    FreshStagingResult? Staging,bool ReconciliationRequired)
{
    public bool InstallationComplete=>false;
    public bool StartupTrialVerified {get;init;}
    public bool RunningWriteDisabled {get;init;}
    public bool ApprovalAuditIntentRecorded {get;init;}
    public bool ApprovalAuditOutcomeRecorded {get;init;}
}

// Trusted synchronous coordinator. The registration action owns its newly
// created handle, final checks and rollback; never delete an unknown service
// here. No enable/start API, and no destructive file rollback.
public static class DisabledInstallTransaction
{
    public static DisabledInstallResult Run(Func<bool> currentApproval,Func<FreshStagingResult> stage,Action registerDisabled)
    {
        ArgumentNullException.ThrowIfNull(currentApproval);
        ArgumentNullException.ThrowIfNull(stage);ArgumentNullException.ThrowIfNull(registerDisabled);
        var step=DisabledInstallStep.Approval;
        FreshStagingResult? staged=null;
        bool attempted=false;
        void Check(){if(!currentApproval())throw new UnauthorizedAccessException("INSTALL_REGISTRATION_REVOKED");}
        try
        {
            Check();step=DisabledInstallStep.Staging;attempted=true;
            staged=stage();
            if(!staged.Staged||staged.Step!=FreshStagingStep.FinalVerification||staged.ReconciliationRequired)
                return new(false,step,staged,staged.ReconciliationRequired||staged.Staged);
            step=DisabledInstallStep.Registration;Check();
            registerDisabled(); // final proof and rollback happen inside this action
            return new(true,step,staged,false);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException)
        {
            return new(false,step,staged,attempted);
        }
    }
}
