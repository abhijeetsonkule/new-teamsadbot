using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.Core.Teams;

// Exact, separately approved read-only deployment scope. No mutation
// authority, unsigned identity, external guest or arbitrary connector URL.
public sealed record ReadOnlyPilotPolicy(Guid ApprovalId,Guid TenantId,Guid BotAppId,long Revision,
    DateTimeOffset ExpiresUtc,string ServiceUrl,string BotRecipientId,string DomainSid,Guid ServiceObjectId,
    IReadOnlyList<EngineerRecord> Engineers,IReadOnlyDictionary<Guid,string> OperatorSids,TargetPolicy TargetPolicy,
    IReadOnlySet<string> ProtectedGroups)
{
    public static ReadOnlyPilotPolicy Parse(ReadOnlyMemory<byte> approval,ReadOnlyMemory<byte> config,
        string host,string serviceSid,Guid installation,string artifactHash,string configHash,DateTimeOffset now)
    {
        long revision=ConfigurationDraftValidator.ValidateReadOnly(config);
        FreshInstallConfiguration.ValidateReadOnly(config,serviceSid);
        if(approval.IsEmpty||approval.Length>32768||installation==Guid.Empty)throw Invalid();
        using var d=JsonDocument.Parse(approval,new JsonDocumentOptions{MaxDepth=5});
        using var conf=JsonDocument.Parse(config);
        var root=d.RootElement;var settings=conf.RootElement;
        Shape(root,"version","mode","approvalId","installationId","host","serviceSid","artifactSha256","configEnvelopeSha256",
            "revision","tenantId","botAppId","serviceUrl","botRecipientId","domainSid","serviceObjectId","issuedUtc","expiresUtc","references");
        string Get(string k)=>root.GetProperty(k).GetString()??throw Invalid();
        if(root.GetProperty("version").GetInt32()!=1||Get("mode")!="READ_ONLY_PILOT"||Get("host")!=host||
            Get("serviceSid")!=serviceSid||Ref(root.GetProperty("installationId"))!=installation||
            !Hash(artifactHash)||!Hash(configHash)||Get("artifactSha256")!=artifactHash||Get("configEnvelopeSha256")!=configHash||
            root.GetProperty("revision").GetInt64()!=revision)throw Invalid();
        var refs=root.GetProperty("references");
        Shape(refs,"G01","G02","G03","G04","G06","G07","G08","G10","G11","G12","membership","privilegeInventory","effectiveParents","channelServiceUrl");
        foreach(var v in refs.EnumerateObject())_=Ref(v.Value);
        var issued=Time(root.GetProperty("issuedUtc"));var expires=Time(root.GetProperty("expiresUtc"));
        if(issued>now||expires<=now||expires<=issued||expires-issued>TimeSpan.FromHours(1))throw Invalid();
        var bot=settings.GetProperty("azureBot");
        var tenant=Ref(root.GetProperty("tenantId"));var app=Ref(root.GetProperty("botAppId"));
        if(bot.GetProperty("tenantId").GetString()!=tenant.ToString("D")||bot.GetProperty("appId").GetString()!=app.ToString("D"))throw Invalid();
        string url=Get("serviceUrl"),recipient=Get("botRecipientId"),domain=Get("domainSid");
        if(!ValidServiceUrl(url)||recipient.Length is <1 or >256||recipient.Any(char.IsControl)||
            !DirectoryMembership.IsAccountSid(serviceSid,domain))throw Invalid();
        var engineers=new List<EngineerRecord>();var sids=new Dictionary<Guid,string>();
        foreach(var e in settings.GetProperty("authorizedEngineers").EnumerateArray())
        {
            if(!e.GetProperty("active").GetBoolean())continue;
            var oid=Ref(e.GetProperty("oid"));string sid=e.GetProperty("mappedAdSid").GetString()!;
            if(!DirectoryMembership.IsAccountSid(sid,domain)||sid==serviceSid||sids.ContainsValue(sid)||!sids.TryAdd(oid,sid))throw Invalid();
            engineers.Add(new(tenant,oid,true,true,EngineerPermissions.Status,revision));
        }
        var security=settings.GetProperty("security");var ad=settings.GetProperty("activeDirectory");
        string[] Strings(string k)=>security.GetProperty(k).EnumerateArray().Select(x=>x.GetString()!).ToArray();
        HashSet<string> protectedSids=new(Strings("protectedAccountSids"),StringComparer.Ordinal);
        HashSet<string> groups=new(Strings("customProtectedGroupSids"),StringComparer.Ordinal);
        HashSet<Guid> protectedIds=new(Strings("protectedObjectGuids").Select(Guid.Parse));
        HashSet<Guid>? pilot=security.GetProperty("eligibilityMode").GetString()=="ExplicitGuidAllowlist"?
            new(Strings("eligibleEmployeeGuids").Select(Guid.Parse)):null;
        if(pilot is {Count:0})throw Invalid();
        // Existing ledger enforces 30 reads/minute. Do not silently ignore a
        // stricter configured limit in this first runtime candidate.
        if(security.GetProperty("rateLimits").GetProperty("statusPerMinutePerEngineer").GetInt32()!=30)throw Invalid();
        var serviceObject=Ref(root.GetProperty("serviceObjectId"));
        var target=new TargetPolicy(ad.GetProperty("domainControllerFqdn").GetString()!,serviceSid,serviceObject,
            protectedSids,protectedIds,pilot,true,false,false);
        return new(Ref(root.GetProperty("approvalId")),tenant,app,revision,expires,url,recipient,domain,serviceObject,
            engineers.AsReadOnly(),new System.Collections.ObjectModel.ReadOnlyDictionary<Guid,string>(sids),target,groups);
    }
    public bool Allows(AuthenticatedTeamsContext actor)=>EngineerAuthorization.Resolve(actor,TenantId,Engineers,Revision) is not null;
    public OperatorIdentity Resolve(EngineerRecord record)=>record.TenantId==TenantId&&record.ConfigurationRevision==Revision&&
        record.Active&&record.VerifiedMember&&OperatorSids.TryGetValue(record.ActorOid,out var sid)?
        new(true,true,sid,false):new(false,false,null,false);
    public static bool ValidServiceUrl(string value)=>value.Length<=512&&Uri.TryCreate(value,UriKind.Absolute,out var u)&&
        u.Scheme=="https"&&u.IsDefaultPort&&u.UserInfo.Length==0&&u.Query.Length==0&&u.Fragment.Length==0&&
        value==u.AbsoluteUri&&u.AbsolutePath.EndsWith('/')&&
        (u.Host=="smba.trafficmanager.net"||u.Host.EndsWith(".botframework.com",StringComparison.OrdinalIgnoreCase));
    private static bool Hash(string x)=>x.Length==64&&x.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static Guid Ref(JsonElement e)=>Guid.TryParseExact(e.GetString(),"D",out var g)&&g!=Guid.Empty?g:throw Invalid();
    private static DateTimeOffset Time(JsonElement e)=>DateTimeOffset.TryParseExact(e.GetString(),"O",CultureInfo.InvariantCulture,
        DateTimeStyles.None,out var t)&&t.Offset==TimeSpan.Zero?t:throw Invalid();
    private static void Shape(JsonElement e,params string[] fields)
    {
        if(e.ValueKind!=JsonValueKind.Object)throw Invalid();
        var names=new HashSet<string>(fields,StringComparer.Ordinal);
        foreach(var item in e.EnumerateObject())if(!names.Remove(item.Name))throw Invalid();
        if(names.Count!=0)throw Invalid();
    }
    private static InvalidDataException Invalid()=>new("READ_ONLY_PILOT_DENIED");
}
