using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Nodes;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class ConfigurationDraftTests : IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-draft-"+Guid.NewGuid().ToString("N"));
    private sealed class FixtureVerifier(bool allow):IProtectedPathVerifier
    {public bool IsApproved(string path,bool directory)=>allow;}
    private static byte[] Bytes(JsonNode node)=>Encoding.UTF8.GetBytes(node.ToJsonString());
    private static JsonNode Node()=>JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!;
    [Fact]
    public void CanonicalDisabledDraftAccepted()=>Assert.Equal(1L,ConfigurationDraftValidator.Validate(Bytes(Node())));
    [Theory]
    [InlineData("port")]
    [InlineData("authentication")]
    [InlineData("signingRequired")]
    [InlineData("sealingRequired")]
    [InlineData("automaticFailover")]
    public void TransportCannotBeRelaxed(string field)
    {
        var node=Node();node["activeDirectory"]![field]=field switch
        {
            "port"=>JsonValue.Create(636),"authentication"=>JsonValue.Create("Negotiate"),
            "automaticFailover"=>JsonValue.Create(true),_=>JsonValue.Create(false)
        };
        Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(Bytes(node)));
    }
    [Fact]
    public void UnknownAndDuplicateFieldsRejected()
    {
        var node=Node();node["activeDirectory"]!["ignoreSslCertificateErrors"]=true;
        Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(Bytes(node)));
        string original=ConfigurationDraftValidator.DisabledExample;
        string duplicate=original.Replace("\"schemaVersion\": 3,","\"schemaVersion\": 3,\"schemaVersion\": 3,");
        Assert.NotEqual(original,duplicate);
        Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(Encoding.UTF8.GetBytes(duplicate)));
    }
    [Fact]
    public void IncompleteDraftCannotActivate()
    {
        var node=Node();node["security"]!["unlockEnabled"]=true;
        Assert.Throws<InvalidDataException>(()=>ConfigurationDraftValidator.Validate(Bytes(node)));
    }
    [Fact]
    [SupportedOSPlatform("windows")]
    public void UnapprovedPathDoesNotWrite()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        System.IO.Directory.CreateDirectory(folder);
        var store=new ProtectedDraftStore(folder,new FixtureVerifier(false));
        Assert.Throws<InvalidOperationException>(()=>store.Save(Bytes(Node())));
        Assert.Empty(System.IO.Directory.GetFiles(folder));
    }
    [Fact]
    [SupportedOSPlatform("windows")]
    public void EncryptedRevisionPreservesPriorAndRejectsCorruption()
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        System.IO.Directory.CreateDirectory(folder);
        // Synthetic temp directory, no claim of actual production ACL verification.
        var store=new ProtectedDraftStore(folder,new FixtureVerifier(true));
        var node=Node();node["azureBot"]!["appSecret"]="synthetic-config-canary";
        store.Save(Bytes(node));
        string path=Path.Combine(folder,"config.enc");
        Assert.DoesNotContain("synthetic-config-canary",File.ReadAllText(path));
        Assert.Throws<InvalidDataException>(()=>store.Save(Bytes(node)));
        node["revision"]=2;store.Save(Bytes(node));
        var plain=store.Read();
        try{Assert.Equal(2L,ConfigurationDraftValidator.Validate(plain));}
        finally{CryptographicOperations.ZeroMemory(plain);}
        var backup=Assert.Single(System.IO.Directory.GetFiles(folder,"*.bak"));
        var prior=ProtectedConfigurationEnvelope.Decrypt(File.ReadAllBytes(backup));
        try{Assert.Equal(1L,ConfigurationDraftValidator.Validate(prior));}
        finally{CryptographicOperations.ZeroMemory(prior);}
        File.WriteAllText(path,"corrupt");Assert.ThrowsAny<CryptographicException>(()=>store.Read());
        node["revision"]=3;Assert.ThrowsAny<CryptographicException>(()=>store.Save(Bytes(node)));
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
