using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.Core.Teams;

// Supplied only by a trusted protected native reader. The tunnel approval
// digest is the exact independently reviewed READ_ONLY_TEAMS_ENDPOINT record,
// not an origin string or a successful closed-only probe.
public sealed record UnlockPilotScope(string Host,string ServiceSid,Guid InstallationId,string ArtifactSha256,
    string RuntimePackageSha256,Guid TunnelApprovalId,string TunnelApprovalSha256,DateTimeOffset TunnelExpiresUtc);

// These observations are NOT supplied by a Teams activity or by the approval
// file. A future native activation transaction must establish all of them.
public sealed record UnlockActivationEvidence(string ApprovalSha256,string RuntimePackageSha256,string TunnelApprovalSha256,
    long Revision,bool DurableActivationCurrent,bool ServiceAndTunnelCurrent,bool EmergencyStopped);

// Narrow, separately approved designated-account unlock pilot. Parsing does
// not activate writes or clear STOP. Reset is never enabled by this policy.
public sealed record UnlockPilotReview(Guid ApprovalId,long Revision,string ApprovalSha256,DateTimeOffset ExpiresUtc,
    Guid InstallationId,string RuntimePackageSha256,Guid TunnelApprovalId,string TunnelApprovalSha256,
    Guid TenantId,string DcFqdn,int OperatorCount,int TargetCount);

public sealed class UnlockPilotPolicy
{
    public const int MaxBytes=32768;
    public const string FileName="unlock-pilot-approval.json";
    public Guid ApprovalId {get;}
    public long Revision {get;}
    public DateTimeOffset IssuedUtc {get;}
    public DateTimeOffset ExpiresUtc {get;}
    public string ApprovalSha256 {get;}
    private readonly UnlockPilotScope scope;
    private readonly Guid tenant;
    private readonly IReadOnlyList<EngineerRecord> engineers;
    private readonly IReadOnlyDictionary<Guid,string> sids;
    private readonly TargetPolicy target;

    private UnlockPilotPolicy(Guid id,long revision,DateTimeOffset issued,DateTimeOffset expires,string hash,
        UnlockPilotScope scope,ReadOnlyPilotPolicy readOnly,IReadOnlySet<Guid> operators,IReadOnlySet<Guid> targets)
    {
        ApprovalId=id;Revision=revision;IssuedUtc=issued;ExpiresUtc=expires;ApprovalSha256=hash;this.scope=scope;
        tenant=readOnly.TenantId;
        engineers=Array.AsReadOnly(readOnly.Engineers.Select(e=>e with {ConfigurationRevision=revision,
            Permissions=EngineerPermissions.Status|(operators.Contains(e.ActorOid)?EngineerPermissions.Unlock:EngineerPermissions.None)}).ToArray());
        sids=readOnly.OperatorSids.ToFrozenDictionary();
        target=readOnly.TargetPolicy with {UnlockEnabled=true,ResetEnabled=false,PilotAllowlist=targets.ToFrozenSet(),
            ProtectedSids=readOnly.TargetPolicy.ProtectedSids.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            ProtectedObjectIds=readOnly.TargetPolicy.ProtectedObjectIds.ToFrozenSet()};
    }
    public static UnlockPilotPolicy Parse(ReadOnlyMemory<byte> bytes,ReadOnlyMemory<byte> readOnlyConfig,
        ReadOnlyPilotPolicy readOnly,UnlockPilotScope scope,DateTimeOffset now)
    {
        if(bytes.IsEmpty||bytes.Length>MaxBytes||scope.InstallationId==Guid.Empty||scope.TunnelApprovalId==Guid.Empty||
            !Hash(scope.ArtifactSha256)||!Hash(scope.RuntimePackageSha256)||!Hash(scope.TunnelApprovalSha256)||
            scope.ServiceSid!=readOnly.TargetPolicy.ServiceSid||!readOnly.TargetPolicy.InventoryVerified||
            readOnly.TargetPolicy.UnlockEnabled||readOnly.TargetPolicy.ResetEnabled||
            ConfigurationDraftValidator.ValidateReadOnly(readOnlyConfig)!=readOnly.Revision)throw Invalid();
        // Current ledger limits and ticket/TTL behavior must match config.
        // Stricter options cannot silently be ignored by this first pilot.
        using var config=JsonDocument.Parse(readOnlyConfig);
        var security=config.RootElement.GetProperty("security");var rates=security.GetProperty("rateLimits");
        if(security.GetProperty("ticketRequired").GetBoolean()||security.GetProperty("confirmationSeconds").GetInt32()!=300||
            rates.GetProperty("statusPerMinutePerEngineer").GetInt32()!=30||rates.GetProperty("confirmPerMinutePerEngineer").GetInt32()!=5||
            rates.GetProperty("writesPerHour").GetInt32()!=30)throw Invalid();
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=5});var root=doc.RootElement;
        Shape(root,"version","mode","approvalId","installationId","host","serviceSid","artifactSha256","runtimePackageSha256",
            "runtimeApprovalId","runtimeRevision","tunnelApprovalId","tunnelApprovalSha256","tenantId","botAppId","dcFqdn",
            "revision","issuedUtc","expiresUtc","operatorOids","targetGuids","references");
        string Get(string k)=>root.GetProperty(k).GetString()??throw Invalid();
        var id=Ref(root.GetProperty("approvalId"));long revision=root.GetProperty("revision").GetInt64();
        if(root.GetProperty("version").GetInt32()!=1||Get("mode")!="UNLOCK_ONLY_PILOT"||
            id==readOnly.ApprovalId||id==scope.TunnelApprovalId||revision<=readOnly.Revision||
            Ref(root.GetProperty("installationId"))!=scope.InstallationId||Get("host")!=scope.Host||Get("serviceSid")!=scope.ServiceSid||
            Get("artifactSha256")!=scope.ArtifactSha256||Get("runtimePackageSha256")!=scope.RuntimePackageSha256||
            Ref(root.GetProperty("runtimeApprovalId"))!=readOnly.ApprovalId||root.GetProperty("runtimeRevision").GetInt64()!=readOnly.Revision||
            Ref(root.GetProperty("tunnelApprovalId"))!=scope.TunnelApprovalId||Get("tunnelApprovalSha256")!=scope.TunnelApprovalSha256||
            Ref(root.GetProperty("tenantId"))!=readOnly.TenantId||Ref(root.GetProperty("botAppId"))!=readOnly.BotAppId||
            Get("dcFqdn")!=readOnly.TargetPolicy.ApprovedDcFqdn)throw Invalid();
        var refs=root.GetProperty("references");
        Shape(refs,"G01","G02","G03","G04","G05","G06","G07","G08","G10","G11","G12",
            "delegatedUnlock","deniedUnrelatedRights","labUnlockAcceptance","actorMapping","emergencyStop");
        foreach(var r in refs.EnumerateObject())_=Ref(r.Value);
        if(Ref(refs.GetProperty("G05"))==Ref(refs.GetProperty("G12"))||
            Ref(refs.GetProperty("labUnlockAcceptance"))==Ref(refs.GetProperty("deniedUnrelatedRights")))throw Invalid();
        var issued=Time(root.GetProperty("issuedUtc"));var expires=Time(root.GetProperty("expiresUtc"));
        if(issued>now||expires<=now||expires<=issued||expires-issued>TimeSpan.FromHours(1)||
            expires>readOnly.ExpiresUtc||expires>scope.TunnelExpiresUtc)throw Invalid();
        var operators=Ids(root.GetProperty("operatorOids"),256);var targets=Ids(root.GetProperty("targetGuids"),4096);
        foreach(var oid in operators)
        {
            var matches=readOnly.Engineers.Where(e=>e.ActorOid==oid).Take(2).ToArray();
            if(matches.Length!=1||matches[0].Permissions!=EngineerPermissions.Status||
                !readOnly.Resolve(matches[0]).MappingVerified||!readOnly.Resolve(matches[0]).Authorized)throw Invalid();
        }
        if(targets.Contains(readOnly.TargetPolicy.ServiceObjectId)||targets.Overlaps(readOnly.TargetPolicy.ProtectedObjectIds)||
            readOnly.TargetPolicy.PilotAllowlist is { } prior&&!targets.IsSubsetOf(prior))throw Invalid();
        return new(id,revision,issued,expires,ReadOnlyRuntimeRevision.Digest(bytes.Span),scope,readOnly,operators,targets);
    }

    // Sanitized local review only; never supplies dispatch authority or secrets.
    public UnlockPilotReview Review()=>new(ApprovalId,Revision,ApprovalSha256,ExpiresUtc,scope.InstallationId,
        scope.RuntimePackageSha256,scope.TunnelApprovalId,scope.TunnelApprovalSha256,tenant,target.ApprovedDcFqdn,
        engineers.Count(e=>(e.Permissions&EngineerPermissions.Unlock)!=0),target.PilotAllowlist!.Count);

    // The service instance must be generated once per service process, never
    // restored from disk or accepted from a local/public request.
    public UnlockActivationBinding BindActivation(Guid serviceInstance)=>new(ApprovalId,Revision,ApprovalSha256,
        scope.RuntimePackageSha256,scope.TunnelApprovalSha256,serviceInstance,IssuedUtc,ExpiresUtc);

    // A successful parser or CI run cannot supply activation evidence. The
    // native reader must re-establish the exact current digest/receipt/STOP
    // before every request and dispatch. Old cards use the old revision.
    public TeamsRuntimePolicy? Compose(UnlockActivationEvidence evidence,DateTimeOffset now)
    {
        if(now<IssuedUtc||now>=ExpiresUtc||!evidence.DurableActivationCurrent||!evidence.ServiceAndTunnelCurrent||
            evidence.EmergencyStopped||evidence.Revision!=Revision||evidence.ApprovalSha256!=ApprovalSha256||
            evidence.RuntimePackageSha256!=scope.RuntimePackageSha256||evidence.TunnelApprovalSha256!=scope.TunnelApprovalSha256)return null;
        OperatorIdentity Resolve(EngineerRecord e)=>e.TenantId==tenant&&e.ConfigurationRevision==Revision&&e.Active&&e.VerifiedMember&&
            engineers.Contains(e)&&sids.TryGetValue(e.ActorOid,out var sid)?new(true,true,sid,false):new(false,false,null,false);
        return new(tenant,Revision,engineers,target,Resolve,true,false);
    }
    private static HashSet<Guid> Ids(JsonElement e,int maximum)
    {
        if(e.ValueKind!=JsonValueKind.Array||e.GetArrayLength()<1||e.GetArrayLength()>maximum)throw Invalid();
        var result=new HashSet<Guid>();
        foreach(var item in e.EnumerateArray())if(!result.Add(Ref(item)))throw Invalid();
        return result;
    }
    private static bool Hash(string x)=>x.Length==64&&x.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static Guid Ref(JsonElement e)=>Guid.TryParseExact(e.GetString(),"D",out var g)&&g!=Guid.Empty?g:throw Invalid();
    private static DateTimeOffset Time(JsonElement e)=>DateTimeOffset.TryParseExact(e.GetString(),"O",CultureInfo.InvariantCulture,
        DateTimeStyles.None,out var t)&&t.Offset==TimeSpan.Zero?t:throw Invalid();
    private static void Shape(JsonElement e,params string[] fields)
    {
        if(e.ValueKind!=JsonValueKind.Object)throw Invalid();
        var names=new HashSet<string>(fields,StringComparer.Ordinal);
        foreach(var p in e.EnumerateObject())if(!names.Remove(p.Name))throw Invalid();
        if(names.Count!=0)throw Invalid();
    }
    private static InvalidDataException Invalid()=>new("UNLOCK_PILOT_DENIED");
}
