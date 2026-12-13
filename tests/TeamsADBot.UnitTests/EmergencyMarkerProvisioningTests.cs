using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class EmergencyMarkerProvisioningTests
{
    private const string ServiceSid="S-1-5-21-1-2-3-1101";
    private static RawSecurityDescriptor Raw(FileSecurity security)=>new(security.GetSecurityDescriptorBinaryForm(),0);
    private static WindowsConfigPathVerifier Verifier()=>new(@"C:\ProgramData\TeamsADBot",ServiceSid);

    [Fact]
    public void MarkerSecurityMatchesConfigReaderAndIsExplicitlyProtected()
    {
        var raw=Raw(EmergencyMarkerProvisioning.BuildSecurity(ServiceSid));
        Assert.True(Verifier().IsApprovedDescriptor(raw,false));
        Assert.True((raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0);
        Assert.Equal(3,raw.DiscretionaryAcl!.Count);
    }

    [Fact]
    public void BroaderServiceWriteAccessIsRejected()
    {
        var security=EmergencyMarkerProvisioning.BuildSecurity(ServiceSid);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(ServiceSid),FileSystemRights.WriteData,AccessControlType.Allow));
        Assert.False(Verifier().IsApprovedDescriptor(Raw(security),false));
    }

    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-19")]
    public void PrivilegedOrBuiltinServiceIdentityRejected(string sid)=>
        Assert.Throws<ArgumentException>(()=>EmergencyMarkerProvisioning.BuildSecurity(sid));

    [Fact]
    public void NewMarkerIsDurablyInitializedStoppedAndNotOverwritten()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-marker-"+Guid.NewGuid().ToString("N"));
        try
        {
            using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
            {
                EmergencyMarkerProvisioning.InitializeStopped(file);
                Assert.Throws<InvalidOperationException>(()=>EmergencyMarkerProvisioning.InitializeStopped(file));
            }
            Assert.Equal(new byte[]{1},File.ReadAllBytes(path));
        }
        finally{File.Delete(path);}
    }

    [Fact]
    public void ExistingZeroMarkerIsNotChangedByInitialization()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-marker-"+Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllBytes(path,[0]);
            using(var file=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                Assert.Throws<InvalidOperationException>(()=>EmergencyMarkerProvisioning.InitializeStopped(file));
            Assert.Equal(new byte[]{0},File.ReadAllBytes(path));
        }
        finally{File.Delete(path);}
    }
}
