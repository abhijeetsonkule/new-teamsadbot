using System.Text.Json;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Tunnel;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class TunnelPilotApprovalTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string Host="FIXTURE",Sid="S-1-5-21-1-2-3-1001",Origin="https://fixture.ngrok-free.app/",Path=@"C:\Approved\ngrok.exe";
    private static readonly string Hash=new('A',64),Config=new('B',64),Agent=new('C',64);
    private static readonly Guid Install=Guid.NewGuid();
    private static string Ref()=>Guid.NewGuid().ToString("D");
    private static JsonObject Record()
    {
        var references=new JsonObject();
        foreach(string name in new[]{"G01","G02","G03","G06","G07","G10","G11","G12","publisher","versionCheck","configCheck","effectiveParents","inspection","quota","probe","jobOwnership"})references[name]=Ref();
        return JsonSerializer.SerializeToNode(new{version=1,mode="CLOSED_ENDPOINT_TEST",approvalId=Ref(),installationId=Install.ToString("D"),
            host=Host,serviceSid=Sid,artifactSha256=Hash,configEnvelopeSha256=Config,origin=Origin,agentPath=Path,issuedUtc=Now.ToString("O"),
            expiresUtc=Now.AddMinutes(30).ToString("O"),references,acquisition=new{version=1,approvalId=Ref(),installationId=Install.ToString("D"),
                provenanceReference=Ref(),termsReference=Ref(),endpointProtectionReference=Ref(),host=Host,issuedUtc=Now.ToString("O"),
                expiresUtc=Now.AddMinutes(45).ToString("O"),downloadUri="https://bin.equinox.io/c/fixture/ngrok-v3-stable-windows-amd64.zip",
                agentVersion="3.1.2",archiveSha256=Hash,exeSha256=Agent,allowUnsigned=false}})!.AsObject();
    }
    private static TunnelPilotApproval Parse(JsonObject value)=>TunnelPilotApproval.Parse(JsonSerializer.SerializeToUtf8Bytes(value),
        Host,Sid,Install,Hash,Config,Origin,Path,"3.1.2",Agent,Now);
    [Fact]
    public void ExactScopeShortLivedAndClosedOnly()
    {
        var a=Parse(Record());Assert.True(a.Current(Now));Assert.False(a.Current(Now.AddMinutes(30)));
    }
    [Theory]
    [InlineData("mode","LIVE")]
    [InlineData("configEnvelopeSha256","wrong")]
    [InlineData("agentPath","C:\\other\\ngrok.exe")]
    public void ChangedScopeDenied(string field,string value)
    {
        var record=Record();record[field]=value;
        Assert.Throws<UnauthorizedAccessException>(()=>Parse(record));
    }
    [Fact]
    public void MissingReferenceOrUnsignedExecutionDenied()
    {
        var missing=Record();missing["references"]!.AsObject().Remove("probe");
        Assert.Throws<InvalidDataException>(()=>Parse(missing));
        var unsigned=Record();unsigned["acquisition"]!["allowUnsigned"]=true;
        Assert.Throws<UnauthorizedAccessException>(()=>Parse(unsigned));
    }
}
