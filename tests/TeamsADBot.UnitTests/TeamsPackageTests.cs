using System.Buffers.Binary;
using System.IO.Compression;
using System.Text.Json;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class TeamsPackageTests
{
    private static readonly TeamsPackageInput Input=new(Guid.NewGuid(),Guid.NewGuid(),"2.1.0","Fixture",
        "https://fixture-package.example.edu/support","https://fixture-package.example.edu/privacy","https://fixture-package.example.edu/terms");
    [Fact]
    public void ExactRootEntriesAndPersonalBotOnly()
    {
        using var zip=new ZipArchive(new MemoryStream(TeamsPackageBuilder.Build(Input,true)));
        Assert.Equal(new[]{"manifest.json","color.png","outline.png"},zip.Entries.Select(e=>e.FullName));
        using var manifest=JsonDocument.Parse(zip.GetEntry("manifest.json")!.Open());
        var m=manifest.RootElement;
        Assert.Equal(TeamsPackageBuilder.SchemaUrl,m.GetProperty("$schema").GetString());
        Assert.Equal("1.25",m.GetProperty("manifestVersion").GetString());
        Assert.Equal(Input.AppId,m.GetProperty("id").GetGuid());
        var bot=m.GetProperty("bots")[0];
        Assert.Equal(Input.BotId,bot.GetProperty("botId").GetGuid());
        Assert.Equal("personal",bot.GetProperty("scopes")[0].GetString());
        Assert.Single(bot.GetProperty("scopes").EnumerateArray());
        Assert.False(bot.GetProperty("supportsFiles").GetBoolean());
        Assert.Equal(new[]{"status","unlock","reset","help"},bot.GetProperty("commandLists")[0].GetProperty("commands").EnumerateArray().Select(c=>c.GetProperty("title").GetString()));
        Assert.Equal(0,m.GetProperty("validDomains").GetArrayLength());
        Assert.Equal(11,m.EnumerateObject().Count());
    }
    [Fact]
    public void IconsHaveExpectedDimensionsAndAlpha()
    {
        using var zip=new ZipArchive(new MemoryStream(TeamsPackageBuilder.Build(Input,true)));
        foreach(var (name,size,transparent) in new[]{("color.png",192,false),("outline.png",32,true)})
        {
            using var data=new MemoryStream();using(var entry=zip.GetEntry(name)!.Open())entry.CopyTo(data);
            var png=data.ToArray();
            Assert.Equal(new byte[]{137,80,78,71,13,10,26,10},png[..8]);
            Assert.Equal(size,BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(16)));
            Assert.Equal(size,BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(20)));
            Assert.Equal(6,png[25]);
            int len=BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(33));
            using var z=new ZLibStream(new MemoryStream(png,41,len),CompressionMode.Decompress);
            byte[] pixels=new byte[size*(size*4+1)];z.ReadExactly(pixels);Assert.Equal(-1,z.ReadByte());
            Assert.Equal(transparent?(byte)0:(byte)255,pixels[4]);
            Assert.Equal(255,pixels[(size*8/32)*(size*4+1)+(size*14/32)*4+4]);
        }
    }
    [Theory]
    [InlineData("http://fixture-package.example.edu")]
    [InlineData("https://localhost/")]
    [InlineData("https://192.0.2.1/")]
    [InlineData("https://example.com/")]
    [InlineData("https://fixture-package.example.edu/?token=secret")]
    [InlineData("https://user@fixture-package.example.edu/")]
    public void UnsafeOrPlaceholderMetadataRejected(string url)=>
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input with{Privacy=url},true));
    [Fact]
    public void ReviewAndNonzeroIdsRequired()
    {
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input,false));
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input with{AppId=Guid.Empty},true));
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input with{BotId=Guid.Empty},true));
    }
    [Theory]
    [InlineData("2.1")]
    [InlineData("02.1.0")]
    [InlineData("2.1.0-preview")]
    [InlineData("2.-1.0")]
    public void InvalidVersionRejected(string version)=>
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input with{Version=version},true));
    [Fact]
    public void SuppliedPreviousVersionRequiresStrictIncreaseAndStableIds()
    {
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input,true,"2.1.0"));
        Assert.Throws<InvalidDataException>(()=>TeamsPackageBuilder.Build(Input,true,"2.2.0"));
        Assert.Equal(TeamsPackageBuilder.Build(Input,true,"2.0.9"),TeamsPackageBuilder.Build(Input,true,"2.0.9"));
    }
}
