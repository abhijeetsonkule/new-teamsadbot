using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class FreshInstallConfigurationTests
{
    private const string Sid="S-1-5-21-1-2-3-1001";
    private static byte[] Draft(long revision=1,string sid=Sid,string upn="svc@example.invalid")
    {
        var node=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!;
        node["revision"]=revision;
        node["activeDirectory"]!["serviceAccountSid"]=sid;
        node["activeDirectory"]!["serviceAccountUpn"]=upn;
        node["azureBot"]!["appSecret"]="synthetic-secret-for-roundtrip";
        return Encoding.UTF8.GetBytes(node.ToJsonString());
    }
    [Fact]
    public void OnlyRevisionOneBoundToApprovedServiceIdentityAccepted()
    {
        Assert.Equal("svc@example.invalid",FreshInstallConfiguration.Validate(Draft(),Sid));
        Assert.Throws<InvalidDataException>(()=>FreshInstallConfiguration.Validate(Draft(2),Sid));
        Assert.Throws<InvalidDataException>(()=>FreshInstallConfiguration.Validate(Draft(sid:"S-1-5-21-1-2-3-1002"),Sid));
    }
    [Theory]
    [InlineData("")]
    [InlineData("not-upn")]
    [InlineData("svc@@example.invalid")]
    public void InvalidUpnDenied(string upn)=>
        Assert.Throws<InvalidDataException>(()=>FreshInstallConfiguration.Validate(Draft(upn:upn),Sid));
    [Fact]
    public void ActiveDraftDenied()
    {
        var node=JsonNode.Parse(Draft())!;
        node["security"]!["unlockEnabled"]=true;
        Assert.Throws<InvalidDataException>(()=>FreshInstallConfiguration.Validate(Encoding.UTF8.GetBytes(node.ToJsonString()),Sid));
    }
    [Fact]
    public void EncryptedRoundtripAndNoOverwrite()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-config-"+Guid.NewGuid().ToString("N"));
        try
        {
            byte[] draft=Draft();
            using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
            {
                FreshInstallConfiguration.WriteNew(file,draft,Sid);
                Assert.Throws<InvalidOperationException>(()=>FreshInstallConfiguration.WriteNew(file,draft,Sid));
                FreshInstallConfiguration.Verify(file,draft,Sid);
                Assert.Throws<InvalidDataException>(()=>FreshInstallConfiguration.Verify(file,Draft(upn:"other@example.invalid"),Sid));
            }
            Assert.DoesNotContain("synthetic-secret-for-roundtrip",File.ReadAllText(path),StringComparison.Ordinal);
        }
        finally{File.Delete(path);}
    }
    [Fact]
    public void ConfigurationFailureStopsFinalVerification()
    {
        int verified=0;
        var result=FreshInstallStaging.Run(()=>true,()=>{},()=>{},()=>{},()=>{},()=>verified++,()=>throw new IOException());
        Assert.False(result.Staged);Assert.True(result.ReconciliationRequired);
        Assert.Equal(FreshStagingStep.Configuration,result.Step);Assert.Equal(0,verified);
    }
    [Fact]
    public void ConfigurationRunsBeforeFinalVerification()
    {
        var calls=new List<int>();
        var result=FreshInstallStaging.Run(()=>true,()=>calls.Add(1),()=>calls.Add(2),()=>calls.Add(3),
            ()=>calls.Add(4),()=>calls.Add(6),()=>calls.Add(5));
        Assert.Equal(new[]{1,2,3,4,5,6},calls);
        Assert.True(result.Staged);Assert.False(result.InstallationComplete);
    }
}
