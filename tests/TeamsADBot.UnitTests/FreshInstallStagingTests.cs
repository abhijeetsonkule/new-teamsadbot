using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class FreshInstallStagingTests
{
    [Fact]
    public void MutexDescriptorAllowsOnlyAdministratorsAndSystem()
    {
        var descriptor=InstallerMutexPolicy.Build();
        Assert.True(InstallerMutexPolicy.Matches(descriptor));
        Assert.Equal(2,descriptor.DiscretionaryAcl!.Count);
    }
    [Fact]
    public void ExtraAceDenied()
    {
        var descriptor=InstallerMutexPolicy.Build();
        var acl=descriptor.DiscretionaryAcl!;
        acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,1,
            new SecurityIdentifier(WellKnownSidType.WorldSid,null),false,null));
        Assert.False(InstallerMutexPolicy.Matches(descriptor));
    }
    [Fact]
    public void StagesInOrderButNeverClaimsInstallationComplete()
    {
        var calls=new List<int>();
        var result=FreshInstallStaging.Run(()=>true,()=>calls.Add(0),()=>calls.Add(1),
            ()=>calls.Add(2),()=>calls.Add(3),()=>calls.Add(4));
        Assert.Equal(new[]{0,1,2,3,4},calls);
        Assert.True(result.Staged);Assert.False(result.InstallationComplete);
        Assert.False(result.ReconciliationRequired);
    }
    [Fact]
    public void DeniedBeforePrecheckDoesNotTouchPaths()
    {
        var result=FreshInstallStaging.Run(()=>false,Unexpected,Unexpected,Unexpected,Unexpected,Unexpected);
        Assert.False(result.Staged);Assert.Equal(FreshStagingStep.Precheck,result.Step);
        Assert.False(result.ReconciliationRequired);
    }
    [Fact]
    public void PrecheckFailureDoesNotStage()
    {
        var result=FreshInstallStaging.Run(()=>true,()=>throw new IOException(),Unexpected,Unexpected,Unexpected,Unexpected);
        Assert.False(result.Staged);Assert.Equal(FreshStagingStep.Precheck,result.Step);
        Assert.False(result.ReconciliationRequired);
    }
    [Fact]
    public void FailureAfterDirectoryAttemptStopsAndRequiresReconciliation()
    {
        int calls=0;
        var result=FreshInstallStaging.Run(()=>true,()=>{},()=>{calls++;throw new IOException();},
            Unexpected,Unexpected,Unexpected);
        Assert.Equal(1,calls);Assert.False(result.Staged);
        Assert.Equal(FreshStagingStep.Directories,result.Step);Assert.True(result.ReconciliationRequired);
    }
    [Fact]
    public void RevocationAfterStopMarkerPreventsCopy()
    {
        bool approval=true;int later=0;
        var result=FreshInstallStaging.Run(()=>approval,()=>{},()=>{},()=>approval=false,()=>later++,()=>later++);
        Assert.Equal(0,later);Assert.False(result.Staged);Assert.Equal(FreshStagingStep.StopMarker,result.Step);
        Assert.True(result.ReconciliationRequired);
    }
    private static void Unexpected()=>throw new InvalidOperationException("unexpected stage");
}
