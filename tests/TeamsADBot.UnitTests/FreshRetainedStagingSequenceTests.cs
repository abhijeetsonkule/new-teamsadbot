using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class FreshRetainedStagingSequenceTests
{
    [Fact]
    public void RetainedFileProvisioningFollowsDatabaseAndPrecedesFinalVerification()
    {
        var calls=new List<string>();
        var result=FreshInstallStaging.Run(()=>true,()=>calls.Add("precheck"),()=>calls.Add("directories"),
            ()=>calls.Add("stop"),()=>calls.Add("exe"),()=>calls.Add("verify"),
            ()=>calls.Add("config"),()=>calls.Add("database"),()=>calls.Add("retained"));
        Assert.True(result.Staged);
        Assert.False(result.InstallationComplete);
        Assert.False(result.ReconciliationRequired);
        Assert.Equal(new[]{"precheck","directories","stop","exe","config","database","retained","verify"},calls);
    }
    [Fact]
    public void RetainedProvisioningFailureStopsBeforeFinalVerification()
    {
        bool verified=false;
        var result=FreshInstallStaging.Run(()=>true,()=>{},()=>{},()=>{},()=>{},()=>verified=true,
            ()=>{},()=>{},()=>throw new UnauthorizedAccessException());
        Assert.False(result.Staged);Assert.True(result.ReconciliationRequired);
        Assert.Equal(FreshStagingStep.AuditStoragePermissions,result.Step);
        Assert.False(verified);
    }
    [Fact]
    public void RevokedApprovalAfterDatabasePreventsPermissionProvisioning()
    {
        bool approved=true,provisioned=false,verified=false;
        var result=FreshInstallStaging.Run(()=>approved,()=>{},()=>{},()=>{},()=>{},()=>verified=true,
            ()=>{},()=>approved=false,()=>provisioned=true);
        Assert.False(result.Staged);Assert.True(result.ReconciliationRequired);
        Assert.Equal(FreshStagingStep.AuditDatabase,result.Step);
        Assert.False(provisioned);Assert.False(verified);
    }
    [Fact]
    public void RevokedApprovalAfterProvisioningPreventsFinalVerification()
    {
        bool approved=true,verified=false;
        var result=FreshInstallStaging.Run(()=>approved,()=>{},()=>{},()=>{},()=>{},()=>verified=true,
            ()=>{},()=>{},()=>approved=false);
        Assert.False(result.Staged);Assert.True(result.ReconciliationRequired);
        Assert.Equal(FreshStagingStep.AuditStoragePermissions,result.Step);
        Assert.False(verified);
    }
    [Fact]
    public void RetainedProvisioningWithoutDatabaseStageRejectedBeforeAnyAction()
    {
        bool touched=false;
        Assert.Throws<ArgumentException>(()=>FreshInstallStaging.Run(()=>true,()=>touched=true,
            ()=>{},()=>{},()=>{},()=>{},retainedAuditStorage:()=>{}));
        Assert.False(touched);
    }
}
