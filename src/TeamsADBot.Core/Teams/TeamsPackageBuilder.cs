using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;

namespace TeamsADBot.Core.Teams;

// Deliberately accepts only public manifest fields; no configuration object,
// tenant credentials, internal host, operation reference or engineer inventory.
public sealed record TeamsPackageInput(Guid AppId,Guid BotId,string Version,string Developer,
    string Website,string Privacy,string Terms);
public static class TeamsPackageBuilder
{
    public const string SchemaVersion="1.25";
    public const string SchemaUrl="https://developer.microsoft.com/json-schemas/teams/v1.25/MicrosoftTeams.schema.json";

    public static byte[] Build(TeamsPackageInput input,bool reviewedPublicMetadata,string? priorVersion=null)
    {
        if(!reviewedPublicMetadata||input.AppId==Guid.Empty||input.BotId==Guid.Empty||
            input.Developer.Length is <1 or >32||input.Developer!=input.Developer.Trim()||
            input.Developer.Any(char.IsControl)||!PublicHttps(input.Website)||!PublicHttps(input.Privacy)||!PublicHttps(input.Terms))
            throw new InvalidDataException("TEAMS_PACKAGE_METADATA_INVALID");
        var version=ParseVersion(input.Version);
        if(priorVersion is not null&&version<=ParseVersion(priorVersion))
            throw new InvalidDataException("TEAMS_PACKAGE_VERSION_NOT_INCREASED");
        var manifest=new Dictionary<string,object>
        {
            ["$schema"]=SchemaUrl,["manifestVersion"]=SchemaVersion,["version"]=input.Version,
            ["id"]=input.AppId.ToString("D"),
            ["developer"]=new{name=input.Developer,websiteUrl=input.Website,privacyUrl=input.Privacy,termsOfUseUrl=input.Terms},
            ["icons"]=new{color="color.png",outline="outline.png"},
            ["name"]=new{@short="AD Assistant",full="On-Premises Active Directory Operations Bot"},
            ["description"]=new{@short="Authorized AD account support",full="Inspect, unlock and reset eligible on-premises AD accounts with verified authorization."},
            ["accentColor"]="#004B87",
            ["bots"]=new[]{new{botId=input.BotId.ToString("D"),scopes=new[]{"personal"},supportsFiles=false,isNotificationOnly=false,
                commandLists=new[]{new{scopes=new[]{"personal"},commands=new[]{
                    new{title="status",description="status <username> - Show eligible AD account status"},
                    new{title="unlock",description="unlock <username> - Confirm account unlock"},
                    new{title="reset",description="reset <username> - Confirm password reset"},
                    new{title="help",description="Show commands and safeguards"}}}}}},
            ["validDomains"]=Array.Empty<string>()
        };
        using var stream=new MemoryStream();
        using(var zip=new ZipArchive(stream,ZipArchiveMode.Create,true))
        {
            Add(zip,"manifest.json",JsonSerializer.SerializeToUtf8Bytes(manifest,new JsonSerializerOptions{WriteIndented=true}));
            Add(zip,"color.png",Icon(192,false));
            Add(zip,"outline.png",Icon(32,true));
        }
        return stream.ToArray();
    }
    private static Version ParseVersion(string value)
    {
        var parts=value.Split('.');
        if(value.Length>32||parts.Length!=3||parts.Any(p=>p.Length==0||
            (p.Length>1&&p[0]=='0')||!p.All(char.IsAsciiDigit))||
            !Version.TryParse(value,out var version))
            throw new InvalidDataException("TEAMS_PACKAGE_VERSION_INVALID");
        return version;
    }
    private static bool PublicHttps(string value)
    {
        if(value.Length is <1 or >2048||value!=value.Trim()||value.Any(char.IsControl)||
            !Uri.TryCreate(value,UriKind.Absolute,out var uri)||uri.Scheme!="https"||!uri.IsDefaultPort||
            uri.HostNameType!=UriHostNameType.Dns||!uri.Host.Contains('.')||uri.Host.EndsWith('.')||
            uri.UserInfo.Length!=0||uri.Query.Length!=0||uri.Fragment.Length!=0||IPAddress.TryParse(uri.Host,out _))return false;
        string host=uri.IdnHost.ToLowerInvariant();
        return !new[]{"localhost","local","internal","invalid","test","example","example.com","example.net","example.org"}
            .Any(s=>host==s||host.EndsWith("."+s,StringComparison.Ordinal));
    }
    private static void Add(ZipArchive zip,string name,byte[] bytes)
    {
        var entry=zip.CreateEntry(name,CompressionLevel.Optimal);
        entry.LastWriteTime=new DateTimeOffset(2000,1,1,0,0,0,TimeSpan.Zero);
        using var output=entry.Open();output.Write(bytes);
    }

    // Original simple directory-tree icon; 192x192 opaque blue/white,
    // 32x32 white glyph on transparent background. PNG RGBA, no extra metadata.
    private static byte[] Icon(int size,bool outline)
    {
        using var output=new MemoryStream();
        output.Write(new byte[]{137,80,78,71,13,10,26,10});
        byte[] header=new byte[13];
        BinaryPrimitives.WriteInt32BigEndian(header,size);
        BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(4),size);
        header[8]=8;header[9]=6;
        Chunk(output,"IHDR",header);
        byte[] pixels=new byte[size*(1+size*4)];
        for(int y=0;y<size;y++)
        for(int x=0;x<size;x++)
        {
            int a=x*32/size,b=y*32/size;
            bool glyph=(a>=12&&a<=19&&b>=6&&b<=12)||
                (a>=15&&a<=16&&b>=13&&b<=18)||
                (a>=8&&a<=23&&b>=17&&b<=18)||
                ((a>=8&&a<=9||a>=22&&a<=23)&&b>=19&&b<=21)||
                ((a>=5&&a<=12||a>=19&&a<=26)&&b>=22&&b<=26);
            int i=y*(1+size*4)+1+x*4;
            pixels[i]=glyph?(byte)255:(byte)0;
            pixels[i+1]=glyph?(byte)255:outline?(byte)0:(byte)75;
            pixels[i+2]=glyph?(byte)255:outline?(byte)0:(byte)135;
            pixels[i+3]=glyph||!outline?(byte)255:(byte)0;
        }
        using var compressed=new MemoryStream();
        using(var z=new ZLibStream(compressed,CompressionLevel.Optimal,true))z.Write(pixels);
        Chunk(output,"IDAT",compressed.ToArray());Chunk(output,"IEND",[]);
        return output.ToArray();
    }
    private static void Chunk(Stream output,string name,byte[] bytes)
    {
        Span<byte> word=stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(word,bytes.Length);output.Write(word);
        byte[] type=Encoding.ASCII.GetBytes(name);output.Write(type);output.Write(bytes);
        uint crc=0xffffffff;
        foreach(byte b in type.Concat(bytes))
        {
            crc^=b;
            for(int bit=0;bit<8;bit++)crc=(crc&1)!=0?(crc>>1)^0xedb88320u:crc>>1;
        }
        BinaryPrimitives.WriteUInt32BigEndian(word,~crc);output.Write(word);
    }
}
