using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TeamsADBot.Core.Configuration;

// Baseline remains the disabled installation record. Only revision, roster
// and readOnlyEnabled may differ. No arbitrary critical config edits.
public sealed record ReadOnlyRuntimeRevision(long Revision,string BaselineSha256,byte[]? ConfigEnvelope,byte[]? Approval)
{
    public const string FileName="read-only-runtime.json";
    public const int MaxBytes=800*1024;
    public bool Revoked=>ConfigEnvelope is null;
    public static string Digest(ReadOnlySpan<byte> bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    public byte[] Encode()
    {
        Check();
        return JsonSerializer.SerializeToUtf8Bytes(new{revision=Revision,baselineSha256=BaselineSha256,
            configEnvelope=ConfigEnvelope,approval=Approval});
    }
    public static ReadOnlyRuntimeRevision Parse(ReadOnlyMemory<byte> bytes)
    {
        if(bytes.IsEmpty||bytes.Length>MaxBytes)throw Invalid();
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=3});
        var root=doc.RootElement;
        if(root.ValueKind!=JsonValueKind.Object)throw Invalid();
        var names=new HashSet<string>(new[]{"revision","baselineSha256","configEnvelope","approval"},StringComparer.Ordinal);
        foreach(var p in root.EnumerateObject())if(!names.Remove(p.Name))throw Invalid();
        if(names.Count!=0)throw Invalid();
        byte[]? Get(string k)=>root.GetProperty(k).ValueKind==JsonValueKind.Null?null:root.GetProperty(k).GetBytesFromBase64();
        var result=new ReadOnlyRuntimeRevision(root.GetProperty("revision").GetInt64(),root.GetProperty("baselineSha256").GetString()??"",
            Get("configEnvelope"),Get("approval"));
        result.Check();return result;
    }
    private void Check()
    {
        if(Revision<2||BaselineSha256.Length!=64||!BaselineSha256.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F')||
            (ConfigEnvelope is null)!=(Approval is null)||
            ConfigEnvelope is {Length:<1 or >512*1024}||Approval is {Length:<1 or >32768})throw Invalid();
    }
    public static byte[] Build(ReadOnlyMemory<byte> baseline,long revision,IReadOnlyList<EngineerCandidate> candidates)
    {
        if(ConfigurationDraftValidator.Validate(baseline)!=1||revision<2||candidates.Count is <1 or >256)
            throw Invalid();
        var root=JsonNode.Parse(baseline.Span)!.AsObject();
        root["revision"]=revision;root["security"]!["readOnlyEnabled"]=true;
        var rows=new JsonArray();
        foreach(var e in candidates)
        {
            // Only explicitly selected status permission is accepted.
            if(e.ProposedActions.Count!=1||e.ProposedActions[0]!="status")throw Invalid();
            rows.Add(new JsonObject{["tenantId"]=e.TenantId,["oid"]=e.Oid,["upn"]=e.Upn,["mappedAdSid"]=e.MappedAdSid,
                ["verificationReference"]=e.VerificationReference,["role"]="Engineer",["notes"]="",
                ["active"]=true,["verifiedMember"]=true,["permittedActions"]=new JsonArray(JsonValue.Create("status"))});
        }
        root["authorizedEngineers"]=rows;
        byte[] plain=JsonSerializer.SerializeToUtf8Bytes(root);
        try{ValidateAgainst(baseline,plain,revision);return plain;}
        catch{CryptographicOperations.ZeroMemory(plain);throw;}
    }
    public static void ValidateAgainst(ReadOnlyMemory<byte> baseline,ReadOnlyMemory<byte> candidate,long revision)
    {
        if(ConfigurationDraftValidator.Validate(baseline)!=1||ConfigurationDraftValidator.ValidateReadOnly(candidate)!=revision)throw Invalid();
        var a=JsonNode.Parse(baseline.Span)!.AsObject();var b=JsonNode.Parse(candidate.Span)!.AsObject();
        b["revision"]=1;b["security"]!["readOnlyEnabled"]=false;
        a.Remove("authorizedEngineers");b.Remove("authorizedEngineers");
        if(!JsonNode.DeepEquals(a,b))throw Invalid();
    }
    public static IReadOnlyList<EngineerCandidate> ReadRoster(ReadOnlyMemory<byte> candidate)
    {
        ConfigurationDraftValidator.ValidateReadOnly(candidate);
        using var doc=JsonDocument.Parse(candidate);
        return doc.RootElement.GetProperty("authorizedEngineers").EnumerateArray().Where(e=>e.GetProperty("active").GetBoolean())
            .Select(e=>new EngineerCandidate(e.GetProperty("tenantId").GetString()!,e.GetProperty("oid").GetString()!,
            e.GetProperty("upn").GetString()!,e.GetProperty("mappedAdSid").GetString()!,e.GetProperty("verificationReference").GetString()!,
            new[]{"status"})).ToArray();
    }
    private static InvalidDataException Invalid()=>new("READ_ONLY_REVISION_INVALID");
}
