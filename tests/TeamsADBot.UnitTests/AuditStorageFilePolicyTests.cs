using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class AuditStorageFilePolicyTests
{
    private const string Sid="S-1-5-21-1-2-3-1001";
    private static AuditStorageFilePolicy Policy()=>new(Sid);
    private static RawSecurityDescriptor Raw(FileSecurity sd)=>new(sd.GetSecurityDescriptorBinaryForm(),0);
    [Fact]
    public void ExactProtectedDataRightsOnly()
    {
        var policy=Policy();var sd=Raw(policy.BuildSecurity());
        Assert.True(policy.Matches(sd));
        Assert.Equal(3,sd.DiscretionaryAcl!.Count);
        Assert.Equal((FileSystemRights)0,AuditStorageFilePolicy.ServiceRights&
            (FileSystemRights.Delete|FileSystemRights.ChangePermissions|FileSystemRights.TakeOwnership|FileSystemRights.ExecuteFile));
    }
    [Fact]
    public void AdministratorOnlyStagingCannotPassServicePolicy()
    {
        Assert.False(Policy().Matches(Raw(BackupFilePolicy.BuildSecurity())));
    }
    [Theory]
    [InlineData(FileSystemRights.Delete)]
    [InlineData(FileSystemRights.ChangePermissions)]
    [InlineData(FileSystemRights.TakeOwnership)]
    public void ExtraServiceRightsDenied(FileSystemRights extra)
    {
        var policy=Policy();var sd=policy.BuildSecurity();
        sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(Sid),extra,AccessControlType.Allow));
        Assert.False(policy.Matches(Raw(sd)));
    }
    [Fact]
    public void AdditionalReaderDenied()
    {
        var policy=Policy();var sd=policy.BuildSecurity();
        sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid,null),
            FileSystemRights.Read,AccessControlType.Allow));
        Assert.False(policy.Matches(Raw(sd)));
    }
    [Fact]
    public void ServiceOwnershipDenied()
    {
        var policy=Policy();var sd=policy.BuildSecurity();sd.SetOwner(new SecurityIdentifier(Sid));
        Assert.False(policy.Matches(Raw(sd)));
    }
    [Fact]
    public void ExactThreeCanonicalFilesOnly()
    {
        var layout=InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData");
        Assert.Equal(new[]{layout.AuditDatabase,layout.AuditDatabase+"-wal",layout.AuditDatabase+"-shm"},
            AuditStorageFilePolicy.RequiredFiles(layout));
    }
    [Fact]
    public void MissingLayoutCannotPass()
    {
        var root=Path.Combine(Path.GetTempPath(),"teamsadbot-missing-"+Guid.NewGuid().ToString("N"));
        var layout=InstallLayoutPlan.Create(Path.Combine(root,"program"),Path.Combine(root,"data"));
        Assert.False(Policy().VerifyExisting(layout));
        Assert.False(Directory.Exists(root));
    }
}
