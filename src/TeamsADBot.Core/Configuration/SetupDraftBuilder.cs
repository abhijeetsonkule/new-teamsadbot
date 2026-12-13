using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TeamsADBot.Core.Configuration;
public sealed record EngineerCandidate(string TenantId,string Oid,string Upn,string MappedAdSid,
    string VerificationReference,IReadOnlyList<string> ProposedActions);

// Draft only: no activation, transport override, SCM password or approval field.
public static class SetupDraftBuilder
{
    private static readonly string[] TextFields=[
        "activeDirectory.domainFqdn","activeDirectory.domainControllerFqdn","activeDirectory.baseDn",
        "activeDirectory.serviceAccountSid","activeDirectory.serviceAccountUpn","azureBot.appId","azureBot.tenantId",
        "azureBot.appSecret","teams.appId","teams.developerName","teams.websiteUrl","teams.privacyUrl","teams.termsUrl",
        "tunnel.assignedHttpsOrigin","tunnel.authToken","tunnel.agentPath","tunnel.agentVersion","tunnel.agentSha256",
        "handover.webAppClientId","handover.webAppClientSecret","handover.redirectUri","audit.backupPath"];
    private static readonly string[] Numbers=["security.generatedPasswordLength","security.browserSessionMinutes","audit.retentionDays"];
    private static readonly string[] Lists=["activeDirectory.approvedUserOus","security.customProtectedGroupSids","security.protectedAccountSids","security.protectedObjectGuids"];
    private static readonly string[] Dates=["azureBot.secretExpiryUtc","handover.webAppSecretExpiryUtc"];
    public static byte[] Build(IReadOnlyDictionary<string,string> fields,IReadOnlyList<EngineerCandidate> candidates,long revision=1)
    {
        var root=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!.AsObject();root["revision"]=revision;
        foreach(string name in new[]{"domainFqdn","domainControllerFqdn","baseDn"})root["activeDirectory"]![name]="";
        root["activeDirectory"]!["approvedUserOus"]=new JsonArray();
        foreach(var pair in fields)
        {
            var parts=pair.Key.Split('.');if(parts.Length!=2)throw new InvalidDataException("SETUP_FIELD_INVALID");
            string value=pair.Value;JsonNode? node;
            if(TextFields.Contains(pair.Key,StringComparer.Ordinal))node=JsonValue.Create(value);
            else if(Numbers.Contains(pair.Key,StringComparer.Ordinal))
            {
                if(!int.TryParse(value,System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out int number))
                    throw new InvalidDataException("SETUP_NUMBER_INVALID");
                node=JsonValue.Create(number);
            }
            else if(Lists.Contains(pair.Key,StringComparer.Ordinal))
                node=new JsonArray(value.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries)
                    .Select(v=>(JsonNode?)JsonValue.Create(v)).ToArray());
            else if(Dates.Contains(pair.Key,StringComparer.Ordinal))
            {
                if(value.Length==0)node=null;
                else if(DateTimeOffset.TryParse(value,System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.None,out var expiry))
                    node=JsonValue.Create(expiry.ToUniversalTime());
                else throw new InvalidDataException("SETUP_DATE_INVALID");
            }
            else throw new InvalidDataException("SETUP_FIELD_INVALID");
            root[parts[0]]![parts[1]]=node;
        }
        var engineers=new JsonArray();
        foreach(var c in candidates)
            engineers.Add(new JsonObject{
                ["tenantId"]=c.TenantId,["oid"]=c.Oid,["upn"]=c.Upn,["mappedAdSid"]=c.MappedAdSid,
                ["role"]="Engineer",["verificationReference"]=c.VerificationReference,["notes"]="",
                ["active"]=false,["verifiedMember"]=false,
                ["permittedActions"]=new JsonArray(c.ProposedActions.Select(v=>(JsonNode?)JsonValue.Create(v)).ToArray())});
        root["authorizedEngineers"]=engineers;
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(root);
        try{ConfigurationDraftValidator.Validate(bytes);return bytes;}
        catch{CryptographicOperations.ZeroMemory(bytes);throw;}
    }
}
