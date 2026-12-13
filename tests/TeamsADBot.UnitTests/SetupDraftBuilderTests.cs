using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class SetupDraftBuilderTests
{
    private static readonly Guid Tenant=Guid.NewGuid(),Oid=Guid.NewGuid();
    private static Dictionary<string,string> Fields()=>new()
    {
        ["activeDirectory.domainFqdn"]="example.invalid",["activeDirectory.domainControllerFqdn"]="dc.example.invalid",
        ["activeDirectory.baseDn"]="DC=example,DC=invalid",["activeDirectory.approvedUserOus"]="OU=Employees,DC=example,DC=invalid",
        ["azureBot.tenantId"]=Tenant.ToString("D"),["azureBot.appSecret"]="synthetic-only"
    };
    private static EngineerCandidate Candidate()=>new(Tenant.ToString("D"),Oid.ToString("D"),"fixture@example.invalid",
        "S-1-5-21-1-2-3-1001","fixture-review",["status","unlock"]);
    [Fact]
    public void DisabledFeaturesAndInactiveCandidates()
    {
        byte[] bytes=SetupDraftBuilder.Build(Fields(),[Candidate()]);
        try
        {
            Assert.Equal(1L,ConfigurationDraftValidator.Validate(bytes));
            using var json=JsonDocument.Parse(bytes);var root=json.RootElement;var e=root.GetProperty("authorizedEngineers")[0];
            Assert.False(e.GetProperty("active").GetBoolean());Assert.False(e.GetProperty("verifiedMember").GetBoolean());
            foreach(string key in new[]{"readOnlyEnabled","unlockEnabled","resetEnabled"})Assert.False(root.GetProperty("security").GetProperty(key).GetBoolean());
            Assert.False(root.GetProperty("handover").GetProperty("approved").GetBoolean());
        }
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
    [Fact]
    public void BlankInputsCannotSilentlyUseExampleDomain()=>Assert.Throws<InvalidDataException>(()=>SetupDraftBuilder.Build(new Dictionary<string,string>(),[]));
    [Theory]
    [InlineData("security.resetEnabled")]
    [InlineData("activeDirectory.authentication")]
    [InlineData("activeDirectory.serviceAccountPassword")]
    public void UnapprovedFieldsRejected(string key)
    {var f=Fields();f[key]="true";Assert.Throws<InvalidDataException>(()=>SetupDraftBuilder.Build(f,[]));}
    [Fact]
    public void DuplicateOrCrossTenantRejected()
    {
        Assert.Throws<InvalidDataException>(()=>SetupDraftBuilder.Build(Fields(),[Candidate(),Candidate()]));
        Assert.Throws<InvalidDataException>(()=>SetupDraftBuilder.Build(Fields(),[Candidate() with{TenantId=Guid.NewGuid().ToString("D")}]));
    }
    [Fact]
    public void EditedActiveOrVerifiedEngineerRejected()
    {
        var bytes=SetupDraftBuilder.Build(Fields(),[Candidate()]);
        try
        {
            var root=JsonNode.Parse(bytes)!.AsObject();var e=root["authorizedEngineers"]![0]!;
            e["active"]=true;Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(JsonSerializer.SerializeToUtf8Bytes(root)));
            e["active"]=false;e["verifiedMember"]=true;
            Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(JsonSerializer.SerializeToUtf8Bytes(root)));
        }
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
}
