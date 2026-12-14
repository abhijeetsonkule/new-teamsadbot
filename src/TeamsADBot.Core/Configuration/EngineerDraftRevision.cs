using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.Cryptography;

namespace TeamsADBot.Core.Configuration;

// Only a proposed revision: all candidates remain inactive/unverified.
// Preserve every other field, including secrets, without returning them to UI.
public static class EngineerDraftRevision
{
    public static IReadOnlyList<EngineerCandidate> Read(ReadOnlyMemory<byte> draft)
    {
        ConfigurationDraftValidator.Validate(draft);
        using var doc=JsonDocument.Parse(draft);
        return doc.RootElement.GetProperty("authorizedEngineers").EnumerateArray().Select(e=>new EngineerCandidate(
            e.GetProperty("tenantId").GetString()!,e.GetProperty("oid").GetString()!,e.GetProperty("upn").GetString()!,
            e.GetProperty("mappedAdSid").GetString()!,e.GetProperty("verificationReference").GetString()!,
            e.GetProperty("permittedActions").EnumerateArray().Select(a=>a.GetString()!).ToArray())).ToArray();
    }
    public static byte[] Build(ReadOnlyMemory<byte> draft,IReadOnlyList<EngineerCandidate> candidates)
    {
        long revision=ConfigurationDraftValidator.Validate(draft);
        var root=JsonNode.Parse(draft.Span)!.AsObject();
        root["revision"]=checked(revision+1);
        var array=new JsonArray();
        foreach(var e in candidates)
            array.Add(new JsonObject{["tenantId"]=e.TenantId,["oid"]=e.Oid,["upn"]=e.Upn,["mappedAdSid"]=e.MappedAdSid,
                ["verificationReference"]=e.VerificationReference,["role"]="Engineer",["notes"]="",["active"]=false,["verifiedMember"]=false,
                ["permittedActions"]=new JsonArray(e.ProposedActions.Select(x=>(JsonNode?)JsonValue.Create(x)).ToArray())});
        root["authorizedEngineers"]=array;
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(root);
        try{ConfigurationDraftValidator.Validate(bytes);return bytes;}
        catch{CryptographicOperations.ZeroMemory(bytes);throw;}
    }
}
