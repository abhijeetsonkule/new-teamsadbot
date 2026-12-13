using System.Runtime.Versioning;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class ServiceRegistrationPlanTests
{
    private const string Sid="S-1-5-21-1-2-3-1101";
    private static InstallLayoutPlan Layout()=>InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData");
    private static ServiceRegistrationPlan Plan(string account=@"EXAMPLE\fixture-service",string sid=Sid)=>
        ServiceRegistrationPlan.Create(Layout(),account,sid,new string('A',64));
    [Fact]
    public void FixedQuotedBinaryAndDisabledOwnProcessReadback()
    {
        var plan=Plan();
        Assert.Equal("\"C:\\Program Files\\TeamsADBot\\TeamsADBot.exe\" --service",plan.BinaryCommand);
        Assert.True(plan.Matches(0x10,4,plan.BinaryCommand,Sid));
        Assert.False(plan.Matches(0x10,2,plan.BinaryCommand,Sid));
        Assert.False(plan.Matches(0x20,4,plan.BinaryCommand,Sid));
        Assert.False(plan.Matches(0x10,4,plan.BinaryCommand+" --extra",Sid));
        Assert.False(plan.Matches(0x10,4,plan.BinaryCommand,"S-1-5-21-1-2-3-1102"));
    }
    [Fact]
    public void UpnCandidateAcceptedButNotProofOfIdentity()
    {Assert.Equal("fixture-service@example.invalid",Plan("fixture-service@example.invalid").Account);}
    [Theory]
    [InlineData("LocalSystem")]
    [InlineData(@"NT AUTHORITY\NetworkService")]
    [InlineData(@".\fixture")]
    [InlineData(@"EXAMPLE\fixture$")]
    [InlineData(@"EXAMPLE\")]
    [InlineData(@"EXAMPLE\fixture --extra")]
    public void BuiltinLocalOrInvalidAccountRejected(string account)=>Assert.Throws<ArgumentException>(()=>Plan(account));
    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-21-1-2-3-invalid")]
    public void InvalidSidRejected(string sid)=>Assert.Throws<ArgumentException>(()=>Plan(sid:sid));
    [Fact]
    public void EveryIndependentGateIsRequired()
    {
        var e=new ServiceRegistrationEvidence(true,true,true,true,true,true,true);
        Assert.True(e.Ready);
        Assert.False((e with{ExclusiveInstaller=false}).Ready);
        Assert.False((e with{ArtifactVerified=false}).Ready);
        Assert.False((e with{DedicatedIdentityApproved=false}).Ready);
        Assert.False((e with{EffectiveAclVerified=false}).Ready);
        Assert.False((e with{AuditStorageVerified=false}).Ready);
        Assert.False((e with{DisabledConfigVerified=false}).Ready);
        Assert.False((e with{ServiceLogonApproved=false}).Ready);
    }
    [Fact]
    public void InvalidArtifactHashRejected()=>Assert.Throws<ArgumentException>(()=>
        ServiceRegistrationPlan.Create(Layout(),@"EXAMPLE\fixture-service",Sid,"not-a-hash"));
}
