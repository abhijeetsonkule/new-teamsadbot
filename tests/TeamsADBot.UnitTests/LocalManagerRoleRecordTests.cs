using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;
[SupportedOSPlatform("windows")]
public sealed class LocalManagerRoleRecordTests
{
    private const string Service="S-1-5-21-1-2-3-1001",Admin="S-1-5-21-1-2-3-1002",Viewer="S-1-5-21-1-2-3-1003";
    private static LocalManagerRoleRecord Record()=>new(new(Service,1,[new(Admin,LocalManagerRole.Administrator),new(Viewer,LocalManagerRole.Viewer)]),Admin,Guid.NewGuid());
    private static JsonObject Plain()=>JsonNode.Parse("""
{"version":1,"serviceSid":"S-1-5-21-1-2-3-1001","revision":1,"actorSid":"S-1-5-21-1-2-3-1002","approvalReference":"11111111-1111-1111-1111-111111111111","grants":[{"sid":"S-1-5-21-1-2-3-1002","role":"Administrator"}]}
""")!.AsObject();
    private static LocalManagerRoleRecord Parse(JsonObject obj)=>LocalManagerRoleRecord.Parse(Encoding.UTF8.GetBytes(obj.ToJsonString()),Service);
    [Fact]
    public void EncryptedRecordRoundTripsExactSnapshotAndApproval()
    {
        var record=Record();var encoded=record.Encode();
        Assert.True(record.SameAs(LocalManagerRoleRecord.Decode(encoded,Service)));
        Assert.False(Encoding.UTF8.GetString(encoded).Contains(Admin,StringComparison.Ordinal));
    }
    [Fact]
    public void ConfigurationAndRoleEnvelopesAreNotInterchangeable()
    {
        Assert.ThrowsAny<CryptographicException>(()=>ProtectedConfigurationEnvelope.Decrypt(Record().Encode()));
        var config=ProtectedConfigurationEnvelope.Encrypt("fixture"u8);
        Assert.ThrowsAny<CryptographicException>(()=>LocalManagerRoleRecord.Decode(config,Service));
    }
    [Fact]
    public void ModifiedAuthenticationTagIsRejected()
    {
        var obj=JsonNode.Parse(Record().Encode())!.AsObject();
        byte[] tag=Convert.FromBase64String(obj["tag"]!.GetValue<string>());tag[0]^=1;
        obj["tag"]=Convert.ToBase64String(tag);
        Assert.ThrowsAny<CryptographicException>(()=>LocalManagerRoleRecord.Decode(Encoding.UTF8.GetBytes(obj.ToJsonString()),Service));
    }
    [Fact]
    public void UnknownDuplicateAndMissingPropertiesRejected()
    {
        var obj=Plain();obj["force"]=true;Assert.Throws<InvalidDataException>(()=>Parse(obj));
        obj=Plain();obj.Remove("actorSid");Assert.Throws<InvalidDataException>(()=>Parse(obj));
        var duplicate=Plain().ToJsonString().Insert(1,"\"version\":1,");
        Assert.Throws<InvalidDataException>(()=>LocalManagerRoleRecord.Parse(Encoding.UTF8.GetBytes(duplicate),Service));
    }
    [Fact]
    public void InvalidOrImplicitRoleNotAccepted()
    {
        var obj=Plain();obj["grants"]![0]!["role"]="Engineer";Assert.Throws<InvalidDataException>(()=>Parse(obj));
        obj=Plain();obj["grants"]![0]!["sid"]=Service;Assert.Throws<ArgumentException>(()=>Parse(obj));
        obj=Plain();obj["grants"]!.AsArray().Add(obj["grants"]![0]!.DeepClone());Assert.Throws<ArgumentException>(()=>Parse(obj));
    }
    [Fact]
    public void WrongServiceAndMissingApprovalRejected()
    {
        Assert.Throws<InvalidDataException>(()=>LocalManagerRoleRecord.Decode(Record().Encode(),Viewer));
        var obj=Plain();obj["approvalReference"]=Guid.Empty.ToString("D");Assert.Throws<InvalidDataException>(()=>Parse(obj));
    }
    [Fact]
    public void EmptySnapshotRemainsDisabledNotOpenPipe()
    {
        var obj=Plain();obj["grants"]=new JsonArray();var record=Parse(obj);
        Assert.Empty(record.Snapshot.Grants);Assert.Throws<ArgumentException>(()=>record.Snapshot.CreatePipePolicy());
    }
    [Fact]
    public void InvalidRevisionAndOversizedRecordDenied()
    {
        var obj=Plain();obj["revision"]=0;Assert.Throws<ArgumentException>(()=>Parse(obj));
        Assert.Throws<InvalidDataException>(()=>LocalManagerRoleRecord.Decode(new byte[LocalManagerRoleRecord.MaximumEnvelope+1],Service));
    }
}
