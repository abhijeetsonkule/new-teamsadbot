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
        Assert.Equal(@"C:\ProgramData\TeamsADBot\oidc-keys",plan.BrowserKeyRing);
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
    [Theory]
    [InlineData("service",true)]
    [InlineData("admin",true)]
    [InlineData("other",false)]
    [InlineData("broad",false)]
    [InlineData("explicit",false)]
    public void KeyRingFileAclAllowsOnlyExactInheritedPrincipals(string mode,bool allowed)
    {
        var owner=new SecurityIdentifier(mode=="other"?"S-1-5-21-1-2-3-9999":
            mode=="admin"?"S-1-5-32-544":ServiceSid);
        var group=new SecurityIdentifier("S-1-5-32-544");
        var flags=mode=="explicit"?AceFlags.None:AceFlags.Inherited;
        var acl=new RawAcl(2,3);
        acl.InsertAce(0,new CommonAce(flags,AceQualifier.AccessAllowed,(int)FileSystemRights.FullControl,group,false,null));
        acl.InsertAce(1,new CommonAce(flags,AceQualifier.AccessAllowed,(int)FileSystemRights.FullControl,new SecurityIdentifier("S-1-5-18"),false,null));
        acl.InsertAce(2,new CommonAce(flags,AceQualifier.AccessAllowed,(int)(FileSystemRights.Modify|FileSystemRights.Synchronize),
            new SecurityIdentifier(mode=="broad"?"S-1-5-32-545":ServiceSid),false,null));
        var sd=new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent,owner,group,null,acl);
        Assert.Equal(allowed,new BrowserKeyRingFilePolicy(ServiceSid).Matches(sd));
    }
    [Theory]
    [InlineData("key-01234567-89ab-cdef-0123-456789abcdef.xml",true)]
    [InlineData("key-00000000-0000-0000-0000-000000000000.xml",false)]
    [InlineData("other.xml",false)]
    [InlineData("key-01234567-89ab-cdef-0123-456789abcdef.xml.bak",false)]
    [InlineData("revocation-20260101T0000000000000Z.xml",true)]
    public void KeyRingNamesAreRestricted(string name,bool allowed)=>Assert.Equal(allowed,BrowserKeyRingFilePolicy.KeyFileName(name));

}
