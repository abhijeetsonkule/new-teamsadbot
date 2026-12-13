using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class InstallLayoutTests
{
    private const string ServiceSid="S-1-5-21-1-2-3-1101";
    private static InstallLayoutPlan Plan()=>InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData");
    [Fact]
    public void ProgramAndConfigRootsRemainReadOnlyAndCacheIsPrivate()
    {
        var plan=Plan();
        Assert.Equal(@"C:\Program Files\TeamsADBot\TeamsADBot.exe",plan.Executable);
        Assert.Equal(@"C:\ProgramData\TeamsADBot\audit.db",plan.AuditDatabase);
        Assert.Equal(InstallDirectoryAccess.ServiceRead,plan.Directories.Single(d=>d.Path==plan.ProgramRoot).Access);
        Assert.Equal(InstallDirectoryAccess.ServiceRead,plan.Directories.Single(d=>d.Path==plan.DataRoot).Access);
        Assert.Equal(InstallDirectoryAccess.ServiceModify,plan.Directories.Single(d=>d.Path==plan.ServiceCache).Access);
        Assert.Equal(InstallDirectoryAccess.ServiceModify,plan.Directories.Single(d=>d.Path==plan.ServiceTemp).Access);
        Assert.DoesNotContain(plan.Directories,d=>d.Path.EndsWith("oidc-keys",StringComparison.Ordinal));
        Assert.All(plan.Directories.Where(d=>d.Path.StartsWith(plan.ProgramRoot,StringComparison.Ordinal)),
            d=>Assert.Equal(InstallDirectoryAccess.ServiceRead,d.Access));
    }
    [Fact]
    public void ServiceEnvironmentPreservesUnrelatedValuesAndReplacesOnlyOwnedKeys()
    {
        var plan=Plan();
        var env=plan.MergeServiceEnvironment(["OTHER=unchanged=value","Temp=old","TMP=old","dotnet_bundle_extract_base_dir=old","TEMP=duplicate"]);
        Assert.Equal(4,env.Length);
        Assert.Equal("OTHER=unchanged=value",env[0]);
        Assert.Contains("DOTNET_BUNDLE_EXTRACT_BASE_DIR="+plan.ServiceCache,env);
        Assert.Contains("TEMP="+plan.ServiceTemp,env);
        Assert.Contains("TMP="+plan.ServiceTemp,env);
        Assert.Equal(env,plan.MergeServiceEnvironment(env));
    }
    [Theory]
    [InlineData("invalid")]
    [InlineData("=bad")]
    [InlineData("BAD KEY=x")]
    public void MalformedServiceEnvironmentRejected(string item)=>
        Assert.Throws<InvalidDataException>(()=>Plan().MergeServiceEnvironment([item]));
    [Fact]
    public void DuplicateUnrelatedEnvironmentRejected()=>
        Assert.Throws<InvalidDataException>(()=>Plan().MergeServiceEnvironment(["OTHER=a","other=b"]));
    [Theory]
    [InlineData(@"C:\Program Files",@"C:\Program Files")]
    [InlineData(@"C:\Program Files",@"C:\Program Files\child")]
    [InlineData(@"C:\Program Files\..\other",@"C:\ProgramData")]
    [InlineData(@"\\host\share",@"C:\ProgramData")]
    public void OverlapOrUnsafeRootRejected(string p,string d)=>
        Assert.Throws<InvalidOperationException>(()=>InstallLayoutPlan.Create(p,d));
    private static RawSecurityDescriptor Raw(DirectorySecurity s)=>new(s.GetSecurityDescriptorBinaryForm(),0);
    [Theory]
    [InlineData(InstallDirectoryAccess.ServiceRead)]
    [InlineData(InstallDirectoryAccess.ServiceModify)]
    [InlineData(InstallDirectoryAccess.AdministratorsOnly)]
    public void ExactProtectedDescriptorRoundTrips(InstallDirectoryAccess access)
    {
        var policy=new InstallDirectoryAcl(ServiceSid);
        Assert.True(policy.Matches(Raw(policy.Build(access)),access));
    }
    [Fact]
    public void WriteRightsOnReadOnlyRootAndBroadGroupRejected()
    {
        var policy=new InstallDirectoryAcl(ServiceSid);
        Assert.False(policy.Matches(Raw(policy.Build(InstallDirectoryAccess.ServiceModify)),InstallDirectoryAccess.ServiceRead));
        var sd=policy.Build(InstallDirectoryAccess.ServiceRead);
        sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid,null),
            FileSystemRights.ReadAndExecute,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        Assert.False(policy.Matches(Raw(sd),InstallDirectoryAccess.ServiceRead));
    }
    [Fact]
    public void ServiceCannotBeSystemOrAdministratorGroup()
    {
        Assert.Throws<ArgumentException>(()=>new InstallDirectoryAcl("S-1-5-18"));
        Assert.Throws<ArgumentException>(()=>new InstallDirectoryAcl("S-1-5-32-544"));
    }
    [Fact]
    public void ExistingConfigVerifierAcceptsReadOnlyRootDescriptor()
    {
        var plan=Plan();
        var policy=new InstallDirectoryAcl(ServiceSid);
        Assert.True(new WindowsConfigPathVerifier(plan.DataRoot,ServiceSid)
            .IsApprovedDescriptor(Raw(policy.Build(InstallDirectoryAccess.ServiceRead)),true));
    }
}
