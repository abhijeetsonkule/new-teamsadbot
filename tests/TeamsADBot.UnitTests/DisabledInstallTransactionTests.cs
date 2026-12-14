using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class DisabledInstallTransactionTests
{
    private static FreshStagingResult Staged()=>new(true,FreshStagingStep.FinalVerification,false);
    [Fact]
    public void RegistersOnlyAfterSuccessfulFinalStaging()
    {
        var calls=new List<string>();
        var result=DisabledInstallTransaction.Run(()=>true,()=>{calls.Add("stage");return Staged();},()=>calls.Add("register"));
        Assert.Equal(new[]{"stage","register"},calls);
        Assert.True(result.RegisteredDisabled);Assert.False(result.InstallationComplete);
        Assert.False(result.ReconciliationRequired);
    }
    [Fact]
    public void InitialDenialDoesNotMutate()
    {
        int actions=0;
        var result=DisabledInstallTransaction.Run(()=>false,()=>{actions++;return Staged();},()=>actions++);
        Assert.Equal(0,actions);Assert.False(result.RegisteredDisabled);Assert.False(result.ReconciliationRequired);
        Assert.Equal(DisabledInstallStep.Approval,result.Step);
    }
    [Fact]
    public void FailedStagingStopsRegistrationAndPreservesRecoveryState()
    {
        int registered=0;
        var failed=new FreshStagingResult(false,FreshStagingStep.AuditStoragePermissions,true);
        var result=DisabledInstallTransaction.Run(()=>true,()=>failed,()=>registered++);
        Assert.Equal(0,registered);Assert.False(result.RegisteredDisabled);
        Assert.True(result.ReconciliationRequired);Assert.Equal(failed,result.Staging);
    }
    [Fact]
    public void IncompleteFinalStageCannotRegister()
    {
        int registered=0;
        var result=DisabledInstallTransaction.Run(()=>true,()=>new(true,FreshStagingStep.Configuration,false),()=>registered++);
        Assert.Equal(0,registered);Assert.False(result.RegisteredDisabled);Assert.True(result.ReconciliationRequired);
    }
    [Fact]
    public void RevocationAfterStagingRequiresReconciliation()
    {
        bool approved=true;int registered=0;
        var result=DisabledInstallTransaction.Run(()=>approved,()=>{approved=false;return Staged();},()=>registered++);
        Assert.Equal(0,registered);Assert.False(result.RegisteredDisabled);
        Assert.Equal(DisabledInstallStep.Registration,result.Step);Assert.True(result.ReconciliationRequired);
    }
    [Fact]
    public void RegistrationFailureDoesNotClaimSuccessOrDeleteFiles()
    {
        var result=DisabledInstallTransaction.Run(()=>true,Staged,()=>throw new InvalidOperationException());
        Assert.False(result.RegisteredDisabled);Assert.False(result.InstallationComplete);
        Assert.Equal(DisabledInstallStep.Registration,result.Step);Assert.True(result.ReconciliationRequired);
    }
}
