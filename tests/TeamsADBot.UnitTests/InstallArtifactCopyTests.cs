using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class InstallArtifactCopyTests
{
    private static string Digest(byte[] data)=>Convert.ToHexString(SHA256.HashData(data));
    [Fact]
    public void ExactApprovedBytesCopiedAndReadBack()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-install-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            byte[] data=Enumerable.Range(0,150000).Select(i=>(byte)(i%251)).ToArray();
            string from=Path.Combine(folder,"source"),to=Path.Combine(folder,"stage");
            File.WriteAllBytes(from,data);
            using(var source=new FileStream(from,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var destination=new FileStream(to,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
                InstallArtifactCopy.CopyNew(source,destination,Digest(data));
            Assert.Equal(data,File.ReadAllBytes(to));
        }
        finally{Directory.Delete(folder,true);}
    }
    [Fact]
    public void WrongSourceDigestLeavesDestinationEmpty()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-install-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            string from=Path.Combine(folder,"source"),to=Path.Combine(folder,"stage");
            File.WriteAllBytes(from,[1,2,3]);
            using var source=new FileStream(from,FileMode.Open,FileAccess.Read,FileShare.Read);
            using var destination=new FileStream(to,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
            Assert.Throws<InvalidDataException>(()=>InstallArtifactCopy.CopyNew(source,destination,Digest([1,2,4])));
            Assert.Equal(0L,destination.Length);
        }
        finally{Directory.Delete(folder,true);}
    }
    [Fact]
    public void NonemptyDestinationNeverOverwritten()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-install-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            string from=Path.Combine(folder,"source"),to=Path.Combine(folder,"stage");
            File.WriteAllBytes(from,[1,2,3]);File.WriteAllBytes(to,[4,5,6]);
            using(var source=new FileStream(from,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var destination=new FileStream(to,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                Assert.Throws<InvalidOperationException>(()=>InstallArtifactCopy.CopyNew(source,destination,Digest([1,2,3])));
            Assert.Equal(new byte[]{4,5,6},File.ReadAllBytes(to));
        }
        finally{Directory.Delete(folder,true);}
    }
    [Theory]
    [InlineData("")]
    [InlineData("xyz")]
    public void MalformedHashRejected(string hash)
    {
        using var image=new MemoryStream([1,2]);
        Assert.Throws<ArgumentException>(()=>InstallArtifactCopy.Verify(image,hash));
    }
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void TooSmallImageRejected(int length)
    {
        byte[] bytes=new byte[length];using var image=new MemoryStream(bytes);
        Assert.Throws<InvalidDataException>(()=>InstallArtifactCopy.Verify(image,Digest(bytes)));
    }
    [Fact]
    public void ChangedImageRejectedOnReadback()
    {
        using var image=new MemoryStream([1,2,3]);
        InstallArtifactCopy.Verify(image,Digest([1,2,3]));
        image.Position=1;image.WriteByte(9);
        Assert.Throws<InvalidDataException>(()=>InstallArtifactCopy.Verify(image,Digest([1,2,3])));
    }
}
