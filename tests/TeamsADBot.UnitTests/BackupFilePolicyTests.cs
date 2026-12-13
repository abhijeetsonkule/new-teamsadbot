using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class BackupFilePolicyTests
{
    private static RawSecurityDescriptor Raw(FileSecurity sd)=>new(sd.GetSecurityDescriptorBinaryForm(),0);
    [Fact]
    public void BackupAclIsProtectedAndAdminSystemOnly()
    {
        var sd=Raw(BackupFilePolicy.BuildSecurity());
        Assert.True(BackupFilePolicy.Matches(sd));
        Assert.Equal(2,sd.DiscretionaryAcl!.Count);
    }
    [Fact]
    public void ServiceReadAccessRejected()
    {
        var sd=BackupFilePolicy.BuildSecurity();
        sd.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-5-21-1-2-3-1101"),FileSystemRights.Read,AccessControlType.Allow));
        Assert.False(BackupFilePolicy.Matches(Raw(sd)));
    }
    [Theory]
    [InlineData("../audit")]
    [InlineData("00000000000000000000000000000000")]
    [InlineData("file:stream")]
    public void InvalidReceiptCannotBecomePath(string receipt)=>
        Assert.Throws<ArgumentException>(()=>BackupFilePolicy.Name(receipt,false));
    [Fact]
    public void NamesAreDeterministicAndSeparatePending()
    {
        const string id="12345678901234567890123456789012";
        Assert.Equal("audit-"+id+".dpapi",BackupFilePolicy.Name(id,false));
        Assert.Equal("audit-"+id+".dpapi.pending",BackupFilePolicy.Name(id,true));
    }
    [Fact]
    public void CiphertextFlushAndReadbackRejectOverwriteAndCorruption()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-backup-file-"+Guid.NewGuid().ToString("N"));
        try
        {
            byte[] fixture=[2,3,4,5];string hash;
            using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
            {
                hash=BackupFilePolicy.WriteNewCiphertext(file,fixture);
                BackupFilePolicy.VerifyCiphertext(file,fixture.Length,hash);
                Assert.Throws<InvalidOperationException>(()=>BackupFilePolicy.WriteNewCiphertext(file,[8]));
            }
            Assert.Equal(fixture,File.ReadAllBytes(path));
            File.WriteAllBytes(path,[2,3,4,6]);
            using var changed=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            Assert.Throws<InvalidDataException>(()=>BackupFilePolicy.VerifyCiphertext(changed,fixture.Length,hash));
        }
        finally{File.Delete(path);}
    }
    [Fact]
    public void EmptyCiphertextNotWritten()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-backup-file-"+Guid.NewGuid().ToString("N"));
        try
        {
            using var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
            Assert.Throws<InvalidDataException>(()=>BackupFilePolicy.WriteNewCiphertext(file,[]));
            Assert.Equal(0L,file.Length);
        }
        finally{File.Delete(path);}
    }
}
