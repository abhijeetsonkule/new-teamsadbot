using System.Text.Json;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class ReadOnlyPilotPolicyTests
{
    private static readonly Guid Tenant=Guid.NewGuid(),Bot=Guid.NewGuid(),Install=Guid.NewGuid(),Actor=Guid.NewGuid();
    private const string Host="FIXTURE",Domain="S-1-5-21-1-2-3",Service=Domain+"-1001",Operator=Domain+"-1002";
    private static readonly string Artifact=new('A',64),Config=new('B',64);
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static string Ref()=>Guid.NewGuid().ToString("D");
    private static JsonObject Draft()
    {
        var d=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!.AsObject();
        d["revision"]=2;d["activeDirectory"]!["serviceAccountSid"]=Service;d["activeDirectory"]!["serviceAccountUpn"]="svc@example.invalid";
        d["azureBot"]!["tenantId"]=Tenant.ToString("D");d["azureBot"]!["appId"]=Bot.ToString("D");
        d["security"]!["readOnlyEnabled"]=true;
        d["authorizedEngineers"]=JsonSerializer.SerializeToNode(new[]{new{tenantId=Tenant.ToString("D"),oid=Actor.ToString("D"),
            upn="engineer@example.invalid",mappedAdSid=Operator,role="Engineer",verificationReference=Ref(),notes="",
            active=true,verifiedMember=true,permittedActions=new[]{"status"}}});
        return d;
    }
    private static JsonObject Approval()
    {
        var refs=new JsonObject();
        foreach(string name in new[]{"G01","G02","G03","G04","G06","G07","G08","G10","G11","G12","membership","privilegeInventory","effectiveParents","channelServiceUrl"})refs[name]=Ref();
        return JsonSerializer.SerializeToNode(new{version=1,mode="READ_ONLY_PILOT",approvalId=Ref(),installationId=Install.ToString("D"),
            host=Host,serviceSid=Service,artifactSha256=Artifact,configEnvelopeSha256=Config,revision=2,tenantId=Tenant.ToString("D"),
            botAppId=Bot.ToString("D"),serviceUrl="https://smba.trafficmanager.net/fixture/",botRecipientId="fixture-bot",domainSid=Domain,
            serviceObjectId=Ref(),issuedUtc=Now.ToString("O"),expiresUtc=Now.AddMinutes(30).ToString("O"),references=refs})!.AsObject();
    }
    private static ReadOnlyPilotPolicy Parse(JsonObject draft,JsonObject approval)=>ReadOnlyPilotPolicy.Parse(
        JsonSerializer.SerializeToUtf8Bytes(approval),JsonSerializer.SerializeToUtf8Bytes(draft),Host,Service,Install,Artifact,Config,Now);
    [Fact]
    public void ExactApprovedReadOnlyPolicyDoesNotPermitMutation()
    {
        var d=Draft();var p=Parse(d,Approval());
        Assert.False(p.TargetPolicy.UnlockEnabled);Assert.False(p.TargetPolicy.ResetEnabled);
        Assert.Equal(EngineerPermissions.Status,p.Engineers.Single().Permissions);
        Assert.Equal(Operator,p.Resolve(p.Engineers.Single()).AdSid);
        Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(JsonSerializer.SerializeToUtf8Bytes(d)));
    }
    [Theory]
    [InlineData("unlockEnabled")]
    [InlineData("resetEnabled")]
    public void MutationFlagRejected(string flag)
    {
        var d=Draft();d["security"]![flag]=true;
        Assert.Throws<InvalidDataException>(()=>Parse(d,Approval()));
    }
    [Theory]
    [InlineData("https://evil.example/")]
    [InlineData("http://smba.trafficmanager.net/fixture/")]
    public void UnapprovedConnectorOriginRejected(string url)
    {
        var a=Approval();a["serviceUrl"]=url;
        Assert.Throws<InvalidDataException>(()=>Parse(Draft(),a));
    }
    [Fact]
    public void MissingGateAndUnverifiedEngineerDenied()
    {
        var a=Approval();a["references"]!.AsObject().Remove("G08");
        Assert.Throws<InvalidDataException>(()=>Parse(Draft(),a));
        var d=Draft();d["authorizedEngineers"]![0]!["verifiedMember"]=false;
        Assert.Throws<InvalidDataException>(()=>Parse(d,Approval()));
    }
}
