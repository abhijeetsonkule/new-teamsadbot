using System.Text.Json;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LocalUnlockActivationClientTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string Sid="S-1-5-21-1-2-3-1001";
    private sealed class Clock:TimeProvider
    {public DateTimeOffset Time=Now;public override DateTimeOffset GetUtcNow()=>Time;}
    private static UnlockPilotPolicy Policy()
    {
        Guid tenant=Guid.NewGuid(),app=Guid.NewGuid(),actor=Guid.NewGuid(),target=Guid.NewGuid(),runtime=Guid.NewGuid(),svc=Guid.NewGuid();
        var scope=new UnlockPilotScope("FIXTURE",Sid,Guid.NewGuid(),new string('A',64),new string('B',64),Guid.NewGuid(),new string('C',64),Now.AddMinutes(40));
        var config=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!.AsObject();
        config["revision"]=2;config["security"]!["readOnlyEnabled"]=true;config["azureBot"]!["tenantId"]=tenant.ToString("D");
        config["azureBot"]!["appId"]=app.ToString("D");config["activeDirectory"]!["serviceAccountSid"]=Sid;
        config["activeDirectory"]!["serviceAccountUpn"]="svc@example.invalid";
        const string actorSid="S-1-5-21-1-2-3-1002";
        config["authorizedEngineers"]=JsonSerializer.SerializeToNode(new[]{new{tenantId=tenant.ToString("D"),oid=actor.ToString("D"),
            upn="engineer@example.invalid",mappedAdSid=actorSid,role="Engineer",verificationReference=Guid.NewGuid().ToString("D"),
            notes="",active=true,verifiedMember=true,permittedActions=new[]{"status"}}});
        var readOnly=new ReadOnlyPilotPolicy(runtime,tenant,app,2,Now.AddMinutes(45),"https://smba.trafficmanager.net/fixture/",
            "fixture-bot","S-1-5-21-1-2-3",svc,[new(tenant,actor,true,true,EngineerPermissions.Status,2)],
            new Dictionary<Guid,string>{{actor,actorSid}},new("dc01.example.invalid",Sid,svc,new HashSet<string>(),
                new HashSet<Guid>(),new HashSet<Guid>{target},true),new HashSet<string>());
        var refs=new JsonObject();
        foreach(var n in new[]{"G01","G02","G03","G04","G05","G06","G07","G08","G10","G11","G12",
            "delegatedUnlock","deniedUnrelatedRights","labUnlockAcceptance","actorMapping","emergencyStop"})refs[n]=Guid.NewGuid().ToString("D");
        var record=JsonSerializer.SerializeToUtf8Bytes(new{version=1,mode="UNLOCK_ONLY_PILOT",approvalId=Guid.NewGuid().ToString("D"),
            installationId=scope.InstallationId.ToString("D"),host=scope.Host,serviceSid=Sid,artifactSha256=scope.ArtifactSha256,
            runtimePackageSha256=scope.RuntimePackageSha256,runtimeApprovalId=runtime.ToString("D"),runtimeRevision=2,
            tunnelApprovalId=scope.TunnelApprovalId.ToString("D"),tunnelApprovalSha256=scope.TunnelApprovalSha256,
            tenantId=tenant.ToString("D"),botAppId=app.ToString("D"),dcFqdn="dc01.example.invalid",revision=3,
            issuedUtc=Now.ToString("O"),expiresUtc=Now.AddMinutes(30).ToString("O"),operatorOids=new[]{actor.ToString("D")},
            targetGuids=new[]{target.ToString("D")},references=refs});
        return UnlockPilotPolicy.Parse(record,JsonSerializer.SerializeToUtf8Bytes(config),readOnly,scope,Now);
    }
    [Theory]
    [InlineData("success")]
    [InlineData("wrong-binding")]
    [InlineData("expired")]
    [InlineData("ack-lost")]
    [InlineData("rollback-failed")]
    [InlineData("apply-throws")]
    [InlineData("apply-stopped")]
    [InlineData("cancel-after-apply")]
    public async Task ActivationOrchestrationNeverClaimsSuccessWithoutExactAcknowledgement(string mode)
    {
        var policy=Policy();var clock=new Clock();var binding=policy.BindActivation(Guid.NewGuid());
        var challenge=new UnlockServiceChallenge(Guid.NewGuid(),binding,Now.AddMinutes(2));
        if(mode=="wrong-binding")challenge=challenge with{Binding=binding with{Revision=99}};
        if(mode=="expired")challenge=challenge with{ExpiresUtc=Now};
        using var cancel=new CancellationTokenSource();
        int applies=0,acks=0,stops=0;string receipt=Guid.NewGuid().ToString("N");
        var result=await LocalUnlockActivationClient.ExecuteAsync(policy,clock,()=>true,_=>Task.FromResult(challenge),
            (c,current)=>{
                applies++;Assert.True(current());
                if(mode=="apply-throws")throw new IOException("fixture");
                if(mode=="apply-stopped")return new(false,true,null,null);
                if(mode=="cancel-after-apply")cancel.Cancel();
                return new(true,false,receipt,null);
            },(c,r,_)=>{acks++;Assert.Equal(receipt,r);return Task.FromResult(mode=="success");},
            ()=>{stops++;return mode!="rollback-failed";},cancel.Token);
        Assert.Equal(mode=="success",result.Acknowledged);
        Assert.Equal(mode=="rollback-failed",result.RecoveryRequired);
        Assert.Equal(mode is "ack-lost" or "apply-throws" or "apply-stopped" or "cancel-after-apply",result.StopConfirmed);
        Assert.Equal(mode is "wrong-binding" or "expired"?0:1,applies);
        Assert.Equal(mode is "success" or "ack-lost" or "rollback-failed"?1:0,acks);
        Assert.Equal(mode is "ack-lost" or "rollback-failed" or "apply-throws" or "cancel-after-apply"?1:0,stops);
    }
    [Fact]
    public async Task ArbitraryFrameRejectedBeforeTransportWrite()
    {
        using var stream=new MemoryStream();
        await Assert.ThrowsAsync<InvalidDataException>(()=>LocalUnlockActivationClient.ExchangeAsync(stream,
            [0,0,0,0,0,0,0,0],104,()=>true,default));Assert.Equal(0L,stream.Length);
    }
}
