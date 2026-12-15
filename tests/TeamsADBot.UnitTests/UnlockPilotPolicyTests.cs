using System.Text.Json;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class UnlockPilotPolicyTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly Guid Tenant=Guid.NewGuid(),Bot=Guid.NewGuid(),Actor=Guid.NewGuid(),Reader=Guid.NewGuid(),
        ServiceObject=Guid.NewGuid(),Target=Guid.NewGuid(),Protected=Guid.NewGuid(),RuntimeId=Guid.NewGuid();
    private const string Domain="S-1-5-21-1-2-3",Service=Domain+"-1001",Operator=Domain+"-1002",ReadOperator=Domain+"-1003";
    private static readonly UnlockPilotScope Scope=new("FIXTURE",Service,Guid.NewGuid(),new string('A',64),
        new string('B',64),Guid.NewGuid(),new string('C',64),Now.AddMinutes(40));
    private static ReadOnlyPilotPolicy ReadOnly()=>new(RuntimeId,Tenant,Bot,2,Now.AddMinutes(45),
        "https://smba.trafficmanager.net/fixture/","fixture-bot",Domain,ServiceObject,
        [new(Tenant,Actor,true,true,EngineerPermissions.Status,2),new(Tenant,Reader,true,true,EngineerPermissions.Status,2)],
        new Dictionary<Guid,string>{{Actor,Operator},{Reader,ReadOperator}},
        new("dc01.example.invalid",Service,ServiceObject,new HashSet<string>(),new HashSet<Guid>{Protected},
            new HashSet<Guid>{Target},true),new HashSet<string>());
    private static string Ref()=>Guid.NewGuid().ToString("D");
    private static JsonObject Config()
    {
        var d=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!.AsObject();
        d["revision"]=2;d["azureBot"]!["tenantId"]=Tenant.ToString("D");d["azureBot"]!["appId"]=Bot.ToString("D");
        d["activeDirectory"]!["serviceAccountSid"]=Service;d["activeDirectory"]!["serviceAccountUpn"]="svc@example.invalid";
        d["security"]!["readOnlyEnabled"]=true;
        d["authorizedEngineers"]=JsonSerializer.SerializeToNode(new[]{(Actor,Operator),(Reader,ReadOperator)}.Select(x=>new{
            tenantId=Tenant.ToString("D"),oid=x.Item1.ToString("D"),upn=x.Item1.ToString("N")+"@example.invalid",
            mappedAdSid=x.Item2,role="Engineer",verificationReference=Ref(),notes="",active=true,verifiedMember=true,
            permittedActions=new[]{"status"}}));
        return d;
    }
    private static JsonObject Record()
    {
        var refs=new JsonObject();
        foreach(var n in new[]{"G01","G02","G03","G04","G05","G06","G07","G08","G10","G11","G12",
            "delegatedUnlock","deniedUnrelatedRights","labUnlockAcceptance","actorMapping","emergencyStop"})refs[n]=Ref();
        return JsonSerializer.SerializeToNode(new{version=1,mode="UNLOCK_ONLY_PILOT",approvalId=Ref(),
            installationId=Scope.InstallationId.ToString("D"),host=Scope.Host,serviceSid=Service,artifactSha256=Scope.ArtifactSha256,
            runtimePackageSha256=Scope.RuntimePackageSha256,runtimeApprovalId=RuntimeId.ToString("D"),runtimeRevision=2,
            tunnelApprovalId=Scope.TunnelApprovalId.ToString("D"),tunnelApprovalSha256=Scope.TunnelApprovalSha256,
            tenantId=Tenant.ToString("D"),botAppId=Bot.ToString("D"),dcFqdn="dc01.example.invalid",revision=3,
            issuedUtc=Now.ToString("O"),expiresUtc=Now.AddMinutes(30).ToString("O"),
            operatorOids=new[]{Actor.ToString("D")},targetGuids=new[]{Target.ToString("D")},references=refs})!.AsObject();
    }
    private static UnlockPilotPolicy Parse(JsonObject r,JsonObject? config=null)=>UnlockPilotPolicy.Parse(
        JsonSerializer.SerializeToUtf8Bytes(r),JsonSerializer.SerializeToUtf8Bytes(config??Config()),ReadOnly(),Scope,Now);
    private static UnlockActivationEvidence Proof(UnlockPilotPolicy p)=>new(p.ApprovalSha256,Scope.RuntimePackageSha256,
        Scope.TunnelApprovalSha256,p.Revision,true,true,false);
    [Fact]
    public void ExactApprovalNarrowsRosterAndTargetAndNeverEnablesReset()
    {
        var p=Parse(Record());var runtime=Assert.IsType<TeamsRuntimePolicy>(p.Compose(Proof(p),Now));
        Assert.Equal(3L,runtime.Revision);Assert.True(runtime.TargetPolicy.UnlockEnabled);
        Assert.False(runtime.TargetPolicy.ResetEnabled);Assert.False(runtime.ResetInitiationEnabled);
        Assert.Equal(new[]{Target},runtime.TargetPolicy.PilotAllowlist!.ToArray());
        Assert.Equal(EngineerPermissions.Status|EngineerPermissions.Unlock,runtime.Engineers.Single(e=>e.ActorOid==Actor).Permissions);
        Assert.Equal(EngineerPermissions.Status,runtime.Engineers.Single(e=>e.ActorOid==Reader).Permissions);
        Assert.Equal(Operator,runtime.ResolveOperator(runtime.Engineers.Single(e=>e.ActorOid==Actor)).AdSid);
        Assert.False(runtime.ResolveOperator(ReadOnly().Engineers[0]).Authorized);
    }
    [Theory]
    [InlineData("mode","READ_ONLY_PILOT")]
    [InlineData("runtimePackageSha256","wrong")]
    [InlineData("tunnelApprovalSha256","wrong")]
    [InlineData("tenantId","00000000-0000-0000-0000-000000000001")]
    [InlineData("dcFqdn","other.example.invalid")]
    public void ChangedScopeDenied(string field,string value)
    {
        var r=Record();r[field]=value;Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Theory]
    [InlineData("G05")]
    [InlineData("G12")]
    [InlineData("labUnlockAcceptance")]
    [InlineData("deniedUnrelatedRights")]
    public void RequiredIndependentEvidenceCannotBeOmitted(string field)
    {
        var r=Record();r["references"]!.AsObject().Remove(field);Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Fact]
    public void UnknownOperatorExpandedTargetAndProtectedTargetDenied()
    {
        var r=Record();r["operatorOids"]=new JsonArray(JsonValue.Create(Ref()));Assert.Throws<InvalidDataException>(()=>Parse(r));
        r=Record();r["targetGuids"]=new JsonArray(JsonValue.Create(Ref()));Assert.Throws<InvalidDataException>(()=>Parse(r));
        r=Record();r["targetGuids"]=new JsonArray(JsonValue.Create(Protected.ToString("D")));Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Fact]
    public void StaleRevisionAndApprovalOutlivingTunnelDenied()
    {
        var r=Record();r["revision"]=2;Assert.Throws<InvalidDataException>(()=>Parse(r));
        r=Record();r["expiresUtc"]=Now.AddMinutes(41).ToString("O");Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Fact]
    public void ParsedApprovalCannotBypassActivationAndStopOrRevoke()
    {
        var p=Parse(Record());var proof=Proof(p);
        Assert.Null(p.Compose(proof with{DurableActivationCurrent=false},Now));
        Assert.Null(p.Compose(proof with{ServiceAndTunnelCurrent=false},Now));
        Assert.Null(p.Compose(proof with{EmergencyStopped=true},Now));
        Assert.Null(p.Compose(proof with{Revision=2},Now));
        Assert.Null(p.Compose(proof with{ApprovalSha256=new string('F',64)},Now));
        Assert.Null(p.Compose(proof with{TunnelApprovalSha256=new string('F',64)},Now));
        Assert.Null(p.Compose(proof,Now.AddMinutes(30)));
    }
    [Fact]
    public void StricterSettingsCannotBeIgnored()
    {
        var c=Config();c["security"]!["ticketRequired"]=true;Assert.Throws<InvalidDataException>(()=>Parse(Record(),c));
        c=Config();c["security"]!["confirmationSeconds"]=60;Assert.Throws<InvalidDataException>(()=>Parse(Record(),c));
        c=Config();c["security"]!["rateLimits"]!["writesPerHour"]=5;Assert.Throws<InvalidDataException>(()=>Parse(Record(),c));
    }
}
