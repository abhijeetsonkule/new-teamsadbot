using System.Text.Json;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.Core.Configuration;

// Setup-only schema-3 draft: no active features or active/verified engineer records accepted.
// Full deployment validation and independent approvals belong to later wiring.
public static class ConfigurationDraftValidator
{
    public const string DisabledExample="""
{
  "schemaVersion": 3,
  "revision": 1,
  "activeDirectory": {
    "domainFqdn": "example.invalid",
    "domainControllerFqdn": "dc01.example.invalid",
    "baseDn": "DC=example,DC=invalid",
    "approvedUserOus": ["OU=Employees,DC=example,DC=invalid"],
    "serviceAccountSid": "",
    "serviceAccountUpn": "",
    "port": 389,
    "authentication": "KerberosOnly",
    "signingRequired": true,
    "sealingRequired": true,
    "kerberosPolicyReviewRequired": true,
    "automaticFailover": false
  },
  "azureBot": {"appId":"", "tenantId":"", "appSecret":"", "secretExpiryUtc":null},
  "teams": {"appId":"", "developerName":"", "websiteUrl":"", "privacyUrl":"", "termsUrl":""},
  "tunnel": {"provider":"Ngrok", "assignedHttpsOrigin":"", "authToken":"", "agentPath":"", "agentVersion":"", "agentSha256":""},
  "security": {
    "readOnlyEnabled":false, "unlockEnabled":false, "resetEnabled":false,
    "generatedPasswordLength":16, "forceChangeAllowed":false,
    "forceChangeDefault":false, "autoUnlockOnResetDefault":true,
    "ticketRequired":false,
    "confirmationSeconds":300, "browserSessionMinutes":15,
    "customProtectedGroupSids":[], "protectedObjectGuids":[],
    "protectedAccountSids":[], "eligibleEmployeeGuids":[],
    "eligibilityMode":"ApprovedOu",
    "rateLimits":{"statusPerMinutePerEngineer":30,"confirmPerMinutePerEngineer":5,"resetPerHourPerEngineer":10,"writesPerHour":30}
  },
  "authorizedEngineers": [],
  "handover": {"mode":"AuthenticatedBrowser", "approved":false, "webAppClientId":"", "webAppClientSecret":"", "webAppSecretExpiryUtc":null, "redirectUri":"", "providerDataPathApproved":false},
  "audit": {"retentionDays":90, "backupEnabled":true, "backupPath":"", "timeZoneId":"India Standard Time"}
}
""";
    public static long Validate(ReadOnlyMemory<byte> utf8)=>ValidateMode(utf8,false);
    // Separate runtime validator: setup and fresh installation still accept
    // disabled drafts only. No mutation or browser handover activation.
    public static long ValidateReadOnly(ReadOnlyMemory<byte> utf8)=>ValidateMode(utf8,true);
    private static long ValidateMode(ReadOnlyMemory<byte> utf8,bool readOnly)
    {
        try
        {
            if(utf8.IsEmpty||utf8.Length>256*1024)throw Invalid();
            using var doc=JsonDocument.Parse(utf8,new JsonDocumentOptions{MaxDepth=12});
            using var template=JsonDocument.Parse(DisabledExample);
            var root=doc.RootElement;
            CheckShape(root,template.RootElement);
            Fixed(root,"schemaVersion",3);
            long revision=root.GetProperty("revision").GetInt64();
            if(revision<(readOnly?2:1))throw Invalid();
            var ad=root.GetProperty("activeDirectory");
            Fixed(ad,"port",389);Fixed(ad,"authentication","KerberosOnly");
            Fixed(ad,"signingRequired",true);Fixed(ad,"sealingRequired",true);
            Fixed(ad,"kerberosPolicyReviewRequired",true);Fixed(ad,"automaticFailover",false);
            string domain=Str(ad,"domainFqdn"),dc=Str(ad,"domainControllerFqdn"),dn=Str(ad,"baseDn");
            if(!Dns(domain)||!Dns(dc)||!dc.EndsWith("."+domain,StringComparison.OrdinalIgnoreCase)||
                !string.Equals(dn,string.Join(",",domain.Split('.').Select(x=>"DC="+x)),StringComparison.OrdinalIgnoreCase))
                throw Invalid();
            var ous=Strings(ad,"approvedUserOus",16);
            if(ous.Length==0||ous.Any(x=>!DistinguishedNameScope.IsEmployeeOuUnderDomain(x,dn)))throw Invalid();
            var bot=root.GetProperty("azureBot");
            GuidOrBlank(bot,"appId");GuidOrBlank(bot,"tenantId");
            var teams=root.GetProperty("teams");
            GuidOrBlank(teams,"appId");
            foreach(var name in new[]{"websiteUrl","privacyUrl","termsUrl"})HttpsOrBlank(teams,name);
            var tunnel=root.GetProperty("tunnel");
            Fixed(tunnel,"provider","Ngrok");HttpsOrBlank(tunnel,"assignedHttpsOrigin",true);
            string hash=Str(tunnel,"agentSha256");
            if(hash.Length!=0&&(hash.Length!=64||!hash.All(Uri.IsHexDigit)))throw Invalid();
            var security=root.GetProperty("security");
            Fixed(security,"readOnlyEnabled",readOnly);Fixed(security,"unlockEnabled",false);Fixed(security,"resetEnabled",false);
            Range(security,"generatedPasswordLength",16,64);Range(security,"confirmationSeconds",1,300);
            Range(security,"browserSessionMinutes",1,15);
            if(security.GetProperty("forceChangeDefault").GetBoolean()&&!security.GetProperty("forceChangeAllowed").GetBoolean())throw Invalid();
            foreach(var name in new[]{"customProtectedGroupSids","protectedAccountSids"})
                foreach(var sid in Strings(security,name,4096))
                    if(sid.Length>184||!sid.StartsWith("S-1-",StringComparison.Ordinal)||
                        sid.Skip(1).Any(c=>c!='-'&&!char.IsAsciiDigit(c)))throw Invalid();
            foreach(var name in new[]{"protectedObjectGuids","eligibleEmployeeGuids"})
                foreach(var id in Strings(security,name,4096))
                    if(!Guid.TryParseExact(id,"D",out var guid)||guid==Guid.Empty)throw Invalid();
            if(Str(security,"eligibilityMode") is not ("ApprovedOu" or "ExplicitGuidAllowlist"))throw Invalid();
            var rates=security.GetProperty("rateLimits");
            Range(rates,"statusPerMinutePerEngineer",1,30);Range(rates,"confirmPerMinutePerEngineer",1,5);
            Range(rates,"resetPerHourPerEngineer",1,10);Range(rates,"writesPerHour",1,30);
            ValidateCandidates(root.GetProperty("authorizedEngineers"),Str(bot,"tenantId"),readOnly);
            var handover=root.GetProperty("handover");
            Fixed(handover,"mode","AuthenticatedBrowser");Fixed(handover,"approved",false);
            Fixed(handover,"providerDataPathApproved",false);GuidOrBlank(handover,"webAppClientId");
            HttpsOrBlank(handover,"redirectUri");
            var audit=root.GetProperty("audit");
            Range(audit,"retentionDays",1,3650);
            if(string.IsNullOrWhiteSpace(Str(audit,"timeZoneId")))throw Invalid();
            return revision;
        }
        catch(Exception ex) when(ex is JsonException or InvalidOperationException or FormatException or KeyNotFoundException or ArgumentException or OverflowException)
        {throw Invalid();}
    }
    private static InvalidDataException Invalid()=>new("CONFIG_DRAFT_INVALID");
    private static void CheckShape(JsonElement actual,JsonElement expected)
    {
        if(expected.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {actual.GetBoolean();return;}
        if(expected.ValueKind==JsonValueKind.Null)
        {if(actual.ValueKind!=JsonValueKind.Null&&(actual.ValueKind!=JsonValueKind.String||!actual.TryGetDateTimeOffset(out _)))throw Invalid();return;}
        if(actual.ValueKind!=expected.ValueKind)throw Invalid();
        switch(expected.ValueKind)
        {
            case JsonValueKind.Object:
                var remaining=expected.EnumerateObject().ToDictionary(x=>x.Name,x=>x.Value,StringComparer.Ordinal);
                foreach(var p in actual.EnumerateObject())
                {if(!remaining.Remove(p.Name,out var field))throw Invalid();
                     if(p.Name=="authorizedEngineers"){if(p.Value.ValueKind!=JsonValueKind.Array)throw Invalid();}
                     else CheckShape(p.Value,field);}
                if(remaining.Count!=0)throw Invalid();
                break;
            case JsonValueKind.String:
                var s=actual.GetString()!;
                if(s.Length>8192||s.Any(char.IsControl))throw Invalid();
                break;
            case JsonValueKind.Number:
                actual.GetInt64();break;
            case JsonValueKind.Array:
                if(actual.GetArrayLength()>4096)throw Invalid();
                foreach(var item in actual.EnumerateArray())
                    if(item.ValueKind!=JsonValueKind.String||item.GetString() is not {Length:>0 and <=4096} v||v.Any(char.IsControl))throw Invalid();
                break;
        }
    }
    private static void ValidateCandidates(JsonElement array,string expectedTenant,bool readOnly)
    {
        if(array.GetArrayLength()>256)throw Invalid();
        using var shape=JsonDocument.Parse("""
{"tenantId":"","oid":"","upn":"","mappedAdSid":"","role":"","verificationReference":"","notes":"",
 "active":false,"verifiedMember":false,"permittedActions":[]}
""");
        var seen=new HashSet<Guid>();int activeCount=0;
        foreach(var e in array.EnumerateArray())
        {
            CheckShape(e,shape.RootElement);
            bool active=e.GetProperty("active").GetBoolean(),member=e.GetProperty("verifiedMember").GetBoolean();
            if(!readOnly&&(active||member)||readOnly&&active!=member)throw Invalid();
            if(!Guid.TryParseExact(expectedTenant,"D",out var tenant)||tenant==Guid.Empty||
                !Guid.TryParseExact(Str(e,"tenantId"),"D",out var actual)||actual!=tenant||
                !Guid.TryParseExact(Str(e,"oid"),"D",out var oid)||oid==Guid.Empty||!seen.Add(oid))throw Invalid();
            string upn=Str(e,"upn"),sid=Str(e,"mappedAdSid");
            if(upn.Length is <3 or >256||upn.Any(char.IsWhiteSpace)||upn.Count(c=>c=='@')!=1||
                upn.StartsWith('@')||upn.EndsWith('@')||Str(e,"role")!="Engineer"||
                Str(e,"verificationReference").Length>256||Str(e,"notes").Length>512||
                (sid.Length!=0&&(sid.Length>184||!sid.StartsWith("S-1-",StringComparison.Ordinal)||
                sid.Skip(1).Any(c=>c!='-'&&!char.IsAsciiDigit(c)))))throw Invalid();
            var actions=Strings(e,"permittedActions",3);
            if(actions.Any(a=>a is not ("status" or "unlock" or "reset")))throw Invalid();
            if(active)
            {
                if(!readOnly||actions.Length!=1||actions[0]!="status"||string.IsNullOrWhiteSpace(sid)||
                    !Guid.TryParseExact(Str(e,"verificationReference"),"D",out var memberRef)||memberRef==Guid.Empty)
                    throw Invalid();
                activeCount++;
            }
        }
        if(readOnly&&activeCount==0)throw Invalid();
    }
    private static string Str(JsonElement e,string n)=>e.GetProperty(n).GetString()??throw Invalid();
    private static string[] Strings(JsonElement e,string n,int max)
    {
        var a=e.GetProperty(n);if(a.GetArrayLength()>max)throw Invalid();
        var values=a.EnumerateArray().Select(x=>x.GetString()!).ToArray();
        if(values.Any(string.IsNullOrWhiteSpace)||values.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=values.Length)throw Invalid();
        return values;
    }
    private static bool Dns(string v)=>v.Length<=253&&v.Contains('.')&&!v.EndsWith('.')&&Uri.CheckHostName(v)==UriHostNameType.Dns&&v.All(c=>char.IsAsciiLetterOrDigit(c)||c is '.' or '-');
    private static void Fixed(JsonElement e,string n,int value){if(e.GetProperty(n).GetInt32()!=value)throw Invalid();}
    private static void Fixed(JsonElement e,string n,bool value){if(e.GetProperty(n).GetBoolean()!=value)throw Invalid();}
    private static void Fixed(JsonElement e,string n,string value){if(Str(e,n)!=value)throw Invalid();}
    private static void Range(JsonElement e,string n,int min,int max){int v=e.GetProperty(n).GetInt32();if(v<min||v>max)throw Invalid();}
    private static void GuidOrBlank(JsonElement e,string n){string v=Str(e,n);if(v.Length!=0&&(!Guid.TryParseExact(v,"D",out var g)||g==Guid.Empty))throw Invalid();}
    private static void HttpsOrBlank(JsonElement e,string n,bool origin=false)
    {
        string v=Str(e,n);if(v.Length==0)return;
        if(v.Length>2048||!Uri.TryCreate(v,UriKind.Absolute,out var u)||u.Scheme!="https"||u.UserInfo.Length!=0||
            u.Fragment.Length!=0||u.Query.Length!=0||!Dns(u.Host)||(origin&&u.AbsolutePath!="/"))throw Invalid();
    }
}
