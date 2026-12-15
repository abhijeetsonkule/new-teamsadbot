using System.Text.Json;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class ReadOnlyRuntimeRevisionTests
{
    private static readonly Guid Tenant=Guid.NewGuid(),Actor=Guid.NewGuid();
    private static byte[] Baseline()
    {
        var d=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!;
        d["azureBot"]!["tenantId"]=Tenant.ToString("D");
        return JsonSerializer.SerializeToUtf8Bytes(d);
    }
    private static EngineerCandidate Candidate(params string[] actions)=>new(Tenant.ToString("D"),Actor.ToString("D"),
        "operator@example.invalid","S-1-5-21-1-2-3-1002",Guid.NewGuid().ToString("D"),actions);
    [Fact]
    public void RevisionChangesOnlyRosterFlagAndRevision()
    {
        byte[] baseline=Baseline(),candidate=ReadOnlyRuntimeRevision.Build(baseline,2,[Candidate("status")]);
        ReadOnlyRuntimeRevision.ValidateAgainst(baseline,candidate,2);
        Assert.Single(ReadOnlyRuntimeRevision.ReadRoster(candidate));
        Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(candidate));
        Assert.Throws<InvalidDataException>(()=>ReadOnlyRuntimeRevision.ValidateAgainst(baseline,candidate,3));
    }
    [Fact]
    public void CannotChangeCriticalSettings()
    {
        byte[] baseline=Baseline();var node=JsonNode.Parse(ReadOnlyRuntimeRevision.Build(baseline,2,[Candidate("status")]))!;
        node["azureBot"]!["appSecret"]="different";
        Assert.Throws<InvalidDataException>(()=>ReadOnlyRuntimeRevision.ValidateAgainst(baseline,JsonSerializer.SerializeToUtf8Bytes(node),2));
    }
    [Theory]
    [InlineData("unlock")]
    [InlineData("reset")]
    public void CannotPrepareMutationRoster(string action)=>
        Assert.Throws<InvalidDataException>(()=>ReadOnlyRuntimeRevision.Build(Baseline(),2,[Candidate(action)]));
    [Fact]
    public void ActiveAndRevocationPackageRoundTrip()
    {
        string hash=new('A',64);
        var active=ReadOnlyRuntimeRevision.Parse(new ReadOnlyRuntimeRevision(2,hash,[1],[2]).Encode());
        Assert.False(active.Revoked);Assert.Equal(2L,active.Revision);
        var revoked=ReadOnlyRuntimeRevision.Parse(new ReadOnlyRuntimeRevision(3,hash,null,null).Encode());
        Assert.True(revoked.Revoked);Assert.Equal(3L,revoked.Revision);
        Assert.Throws<InvalidDataException>(()=>new ReadOnlyRuntimeRevision(3,hash,[1],null).Encode());
    }
}
