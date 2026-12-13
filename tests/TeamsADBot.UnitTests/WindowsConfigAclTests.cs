using System.Runtime.Versioning;
using System.Security.AccessControl;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class WindowsConfigAclTests
{
    private const string Service="S-1-5-21-1-2-3-1001";
    private static WindowsConfigPathVerifier Verifier()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Windows CI required.");
        return new WindowsConfigPathVerifier(Path.Combine(Path.GetTempPath(),"fixture-config"),Service);
    }
    // Exact allowed masks: full control 0x1f01ff; read+execute+synchronize 0x1200a9.
    private const string Good="O:BAD:P(A;OICI;0x1f01ff;;;SY)(A;OICI;0x1f01ff;;;BA)(A;OICI;0x1200a9;;;"+Service+")";

    [Fact]
    public void ProtectedDirectoryWithExactServiceReadRightsAccepted()
        =>Assert.True(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(Good),true));

    [Fact]
    public void FileWithOnlyApprovedInheritedRightsAccepted()
    {
        string file="O:BAD:(A;ID;0x1f01ff;;;SY)(A;ID;0x1f01ff;;;BA)(A;ID;0x1200a9;;;"+Service+")";
        Assert.True(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(file),false));
    }

    [Theory]
    [InlineData("(A;OICI;0x1200a9;;;BU)")]
    [InlineData("(A;OICI;0x1200a9;;;WD)")]
    [InlineData("(A;OICI;0x1f01ff;;;AU)")]
    [InlineData("(D;OICI;0x1200a9;;;WD)")]
    public void ExtraOrAmbiguousAceDenied(string ace)
        =>Assert.False(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(Good+ace),true));

    [Fact]
    public void ServiceWritePermissionDenied()
        =>Assert.False(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(Good.Replace("0x1200a9","0x1301bf")),true));

    [Fact]
    public void UnprotectedOrIncorrectOwnerDenied()
    {
        Assert.False(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(Good.Replace("D:P","D:")),true));
        Assert.False(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(Good.Replace("O:BA","O:"+Service)),true));
    }
    [Fact]
    public void MissingInheritedReadRightsDenied()
        =>Assert.False(Verifier().IsApprovedDescriptor(new RawSecurityDescriptor(Good.Replace("OICI;0x1200a9",";0x1200a9")),true));
}
