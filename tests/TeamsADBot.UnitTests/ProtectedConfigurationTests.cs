using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class ProtectedConfigurationTests
{
    [Fact]
    [SupportedOSPlatform("windows")]
    public void DpapiEnvelopeRoundTripsAndUsesFreshNonce()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Windows CI required.");
        byte[] sample=Encoding.UTF8.GetBytes("{\"fixture\":\"synthetic-config-canary\"}");
        byte[]? recovered=null;
        try
        {
            byte[] first=ProtectedConfigurationEnvelope.Encrypt(sample);
            byte[] second=ProtectedConfigurationEnvelope.Encrypt(sample);
            Assert.DoesNotContain("synthetic-config-canary",Encoding.UTF8.GetString(first));
            var a=JsonNode.Parse(first)!.AsObject();
            var b=JsonNode.Parse(second)!.AsObject();
            Assert.NotEqual(a["nonce"]!.GetValue<string>(),b["nonce"]!.GetValue<string>());
            Assert.NotEqual(a["wrappedKey"]!.GetValue<string>(),b["wrappedKey"]!.GetValue<string>());
            Assert.Equal(5,a.Count);
            recovered=ProtectedConfigurationEnvelope.Decrypt(first);
            Assert.Equal(sample,recovered);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sample);
            if(recovered is not null)CryptographicOperations.ZeroMemory(recovered);
        }
    }

    [Theory]
    [InlineData("ciphertext")]
    [InlineData("tag")]
    [InlineData("nonce")]
    [InlineData("wrappedKey")]
    [SupportedOSPlatform("windows")]
    public void TamperedEnvelopeDenied(string field)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Windows CI required.");
        byte[] sample=[1,2,3,4];
        var node=JsonNode.Parse(ProtectedConfigurationEnvelope.Encrypt(sample))!.AsObject();
        byte[] changed=Convert.FromBase64String(node[field]!.GetValue<string>());
        changed[0]^=1;node[field]=Convert.ToBase64String(changed);
        Assert.ThrowsAny<CryptographicException>(()=>ProtectedConfigurationEnvelope.Decrypt(Encoding.UTF8.GetBytes(node.ToJsonString())));
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void UnknownVersionAndPlaintextRejected()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException("Windows CI required.");
        var node=JsonNode.Parse(ProtectedConfigurationEnvelope.Encrypt(new byte[]{1,2,3}))!.AsObject();
        node["version"]=2;
        Assert.ThrowsAny<CryptographicException>(()=>ProtectedConfigurationEnvelope.Decrypt(Encoding.UTF8.GetBytes(node.ToJsonString())));
        Assert.ThrowsAny<CryptographicException>(()=>ProtectedConfigurationEnvelope.Decrypt("not encrypted"u8));
    }

    private static ActivationEvidence Approved=>new(true,true,true,true,true,true,true,true,true,true,true,true,false);

    [Fact]
    public void AllFeaturesDefaultOff()
    {
        Assert.Equal(new EffectiveFeatures(false,false,false),EffectiveFeatures.Evaluate(new RequestedFeatures(),Approved));
    }
    [Fact]
    public void MissingCommonSecurityEvidenceBlocksAll()
    {
        var request=new RequestedFeatures(true,true,true);
        foreach(var evidence in new[]{Approved with{ProtectedAclVerified=false},Approved with{AuditReady=false},
            Approved with{ServiceIdentityVerified=false},Approved with{KerberosPolicyApproved=false},
            Approved with{TenantBindingVerified=false},Approved with{ConfigurationValidated=false}})
            Assert.Equal(new EffectiveFeatures(false,false,false),EffectiveFeatures.Evaluate(request,evidence));
    }
    [Fact]
    public void ResetApprovalIsSeparateAndEmergencyStopsWrites()
    {
        var request=new RequestedFeatures(true,true,true);
        Assert.Equal(new EffectiveFeatures(true,true,false),EffectiveFeatures.Evaluate(request,Approved with{ProviderDataPathApproved=false}));
        Assert.Equal(new EffectiveFeatures(true,true,false),EffectiveFeatures.Evaluate(request,Approved with{BrowserHandoverVerified=false}));
        Assert.Equal(new EffectiveFeatures(true,false,false),EffectiveFeatures.Evaluate(request,Approved with{EmergencyStop=true}));
    }
}
