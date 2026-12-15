using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using TeamsADBot.App.Directory;
using TeamsADBot.App.Setup;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Teams;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Hosting;

// Installed, separately approved read-only candidate. No config mutation,
// no native mutation session or OIDC/reset route; public reads need an independent current tunnel proof.
[SupportedOSPlatform("windows")]
internal sealed class WindowsReadOnlyRuntime
{
    internal const string ApprovalName=ReadOnlyRuntimeRevision.FileName;
    private readonly ServiceRegistrationPlan plan;
    private readonly LocalRoleApproval local;
    private readonly ReadOnlyPilotPolicy policy;
    private readonly string baselineEnvelopeHash,packageHash,secret;
    private readonly DateTimeOffset secretExpiry;
    private readonly ApprovedReadScope scope;
    private readonly OperationLedger ledger;
    private volatile bool ready;
    private readonly WindowsUnlockServiceActivation unlock;
    internal LocalUnlockManagerCommands UnlockCommands {get;}
    private Func<bool>? publicGate;
    private Func<UnlockPilotScope?>? verifiedTunnelScope;
    internal Guid BotAppId=>policy.BotAppId;
    internal ReadOnlyTunnelBinding TunnelBinding=>new(packageHash,policy.ApprovalId,policy.Revision,policy.TenantId,policy.BotAppId,policy.ExpiresUtc);
    // Transport ownership and STOP are separate observations. Existing
    // read-only public policy still requires confirmed STOP=1.
    internal bool RuntimeScopeCurrent()=>ready&&Ownership();
    internal bool ReadyForTunnel()=>RuntimeScopeCurrent()&&StoppedMarker();
    internal bool TransportAllowed()=>RuntimeScopeCurrent()&&unlock.TransportAllowed();
    internal void TunnelChildLost()=>unlock.ChildLost();
    private bool StoppedMarker()=>new EmergencyWriteLatch(plan.Layout.DataRoot,
        new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid)).ConfirmPersistedStop()&&Protected(plan.Layout.EmergencyMarker);
    internal void BindPublicGate(Func<bool> gate)
    {
        if(Interlocked.CompareExchange(ref publicGate,gate,null) is not null)
            throw new InvalidOperationException("READ_ONLY_PUBLIC_GATE_ALREADY_BOUND");
    }
    internal void BindVerifiedTunnelScope(Func<UnlockPilotScope?> proof)
    {
        if(Interlocked.CompareExchange(ref verifiedTunnelScope,proof,null) is not null)
            throw new InvalidOperationException("READ_ONLY_TUNNEL_SCOPE_ALREADY_BOUND");
    }
    // Inactive activation preparation: derive policy from the exact current
    // protected package, never caller-supplied config, or a mere tunnel URL.
    // No challenge/marker release or mutation registration from this reader.
    internal UnlockPilotPolicy? ReadUnlockApproval()
    {
        byte[]? plain=null;
        try
        {
            var tunnel=Volatile.Read(ref verifiedTunnelScope)?.Invoke();
            if(tunnel is null||!RuntimeScopeCurrent()||tunnel.RuntimePackageSha256!=packageHash)return null;
            string path=Path.Combine(plan.Layout.DataRoot,ApprovalName);
            if(!Protected(path))return null;
            byte[] bytes=Read(path,ReadOnlyRuntimeRevision.MaxBytes);
            if(ReadOnlyRuntimeRevision.Digest(bytes)!=packageHash)return null;
            var package=ReadOnlyRuntimeRevision.Parse(bytes);
            if(package.Revoked||package.Revision!=policy.Revision)return null;
            plain=ProtectedConfigurationEnvelope.Decrypt(package.ConfigEnvelope!);
            var result=WindowsUnlockApprovalReader.TryRead(plan,plain,policy,tunnel,
                ()=>RuntimeScopeCurrent()&&Protected(path)&&Volatile.Read(ref verifiedTunnelScope)?.Invoke()==tunnel);
            return result;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
        finally{if(plain is not null)CryptographicOperations.ZeroMemory(plain);}
    }
    private WindowsReadOnlyRuntime(ServiceRegistrationPlan plan,LocalRoleApproval local,ReadOnlyPilotPolicy policy,
        string baselineEnvelopeHash,string packageHash,string secret,DateTimeOffset expiry,ApprovedReadScope scope)
    {
        this.plan=plan;this.local=local;this.policy=policy;this.baselineEnvelopeHash=baselineEnvelopeHash;this.packageHash=packageHash;
        this.secret=secret;secretExpiry=expiry;this.scope=scope;
        ledger=OperationLedger.ForRetainedStorage(plan.Layout.AuditDatabase,Storage);
        unlock=new(plan,ledger,()=>RuntimeScopeCurrent()&&Volatile.Read(ref verifiedTunnelScope)?.Invoke() is not null);
        UnlockCommands=unlock.CreateCommands(ReadUnlockApproval);
    }
    private bool Protected(string path)
    {
        var verifier=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        return verifier.IsApproved(plan.Layout.DataRoot,true)&&verifier.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
    }
    private static byte[] Read(string path,int max)
    {
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(f.Length<1||f.Length>max)throw new InvalidDataException("READ_ONLY_PILOT_SIZE");
        byte[] b=new byte[(int)f.Length];f.ReadExactly(b);return b;
    }
    private bool Storage()
    {
        try
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            var principal=new WindowsPrincipal(identity);
            var group=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
            return impersonated is null&&identity.IsAuthenticated&&identity.User?.Value==plan.AccountSid&&
                !principal.IsInRole(WindowsBuiltInRole.Administrator)&&principal.IsInRole(group)&&
                new AuditStorageFilePolicy(plan.AccountSid).VerifyExisting(plan.Layout);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    private bool BaseCurrent()
    {
        try
        {
            var layout=plan.Layout;var approval=Path.Combine(layout.DataRoot,ApprovalName);
            if(!Storage()||DateTimeOffset.UtcNow>=policy.ExpiresUtc||DateTimeOffset.UtcNow>=secretExpiry||
                !local.SameAs(WindowsLocalRoleApproval.Read(plan))||
                !Protected(layout.Config)||!Protected(approval)||!Protected(layout.EmergencyMarker))return false;
            byte[] encoded=Read(layout.Config,512*1024);
            try
            {
                return ReadOnlyRuntimeRevision.Digest(encoded)==baselineEnvelopeHash&&
                    ReadOnlyRuntimeRevision.Digest(Read(approval,ReadOnlyRuntimeRevision.MaxBytes))==packageHash&&
                    ledger.IsCurrentReadOnlyRevision(packageHash);
            }
            finally{CryptographicOperations.ZeroMemory(encoded);}
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    private bool Ownership()
    {
        try
        {
            if(!BaseCurrent())return false;
            using var proof=WindowsInstalledServiceProof.Open(plan,BaseCurrent);
            return proof.Verify((uint)Environment.ProcessId);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    internal TeamsRuntimePolicy? CurrentPolicy()
    {
        try
        {
            if(!RuntimeScopeCurrent()||Volatile.Read(ref publicGate)?.Invoke()!=true)return null;
            var active=unlock.Current();
            if(active is not null)return active;
            // No read-only fallback once a challenge has been issued, even
            // after revocation. Fresh process and STOP recovery are required.
            return unlock.ReadOnlyAllowed()?new(policy.TenantId,policy.Revision,policy.Engineers,policy.TargetPolicy,policy.Resolve,true,false):null;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
    }
    internal bool Current()=>CurrentPolicy() is not null;
    internal async Task PollActivationAsync(CancellationToken stop)
    {
        try
        {
            while(!stop.IsCancellationRequested)
            {
                if(unlock.State is UnlockServiceState.AwaitingAdministrator or UnlockServiceState.Active)
                    _=unlock.TransportAllowed();
                await Task.Delay(TimeSpan.FromSeconds(1),stop).ConfigureAwait(false);
            }
        }
        catch(OperationCanceledException) when(stop.IsCancellationRequested){}
        finally{unlock.Stop();}
    }
    internal static WindowsReadOnlyRuntime? TryOpen(InstallLayoutPlan layout)
    {
        byte[]? encoded=null,plain=null,baseline=null;
        try
        {
            var plan=WindowsLocalRoleApproval.ReadServicePlan(layout);
            if(plan is null)return null;
            var local=WindowsLocalRoleApproval.Read(plan);if(local is null)return null;
            var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
            string approval=Path.Combine(layout.DataRoot,ApprovalName);
            bool Protected(string path)=>paths.IsApproved(layout.DataRoot,true)&&paths.IsApproved(path,false)&&
                WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
            if(!Protected(layout.Config)||!Protected(approval))return null;
            encoded=Read(layout.Config,512*1024);baseline=ProtectedConfigurationEnvelope.Decrypt(encoded);
            FreshInstallConfiguration.Validate(baseline,plan.AccountSid);
            string baselineHash=ReadOnlyRuntimeRevision.Digest(encoded);
            byte[] bytes=Read(approval,ReadOnlyRuntimeRevision.MaxBytes);
            string packageHash=ReadOnlyRuntimeRevision.Digest(bytes);
            var package=ReadOnlyRuntimeRevision.Parse(bytes);
            if(package.Revoked||package.BaselineSha256!=ReadOnlyRuntimeRevision.Digest(baseline))return null;
            plain=ProtectedConfigurationEnvelope.Decrypt(package.ConfigEnvelope!);
            ReadOnlyRuntimeRevision.ValidateAgainst(baseline,plain,package.Revision);
            var policy=ReadOnlyPilotPolicy.Parse(package.Approval!,plain,Environment.MachineName,plan.AccountSid,local.InstallationReference,
                plan.ExecutableSha256.ToUpperInvariant(),ReadOnlyRuntimeRevision.Digest(package.ConfigEnvelope!),DateTimeOffset.UtcNow);
            using var doc=JsonDocument.Parse(plain);
            var ad=doc.RootElement.GetProperty("activeDirectory");var bot=doc.RootElement.GetProperty("azureBot");
            string secret=bot.GetProperty("appSecret").GetString()??"";
            if(string.IsNullOrWhiteSpace(secret)||!bot.GetProperty("secretExpiryUtc").TryGetDateTimeOffset(out var expiry)||
                expiry<=DateTimeOffset.UtcNow)return null;
            var endpoint=new ApprovedDirectoryEndpoint(policy.TargetPolicy.ApprovedDcFqdn,ad.GetProperty("baseDn").GetString()!,
                plan.AccountSid,true,true);
            var scope=new ApprovedReadScope(endpoint,policy.DomainSid,
                ad.GetProperty("approvedUserOus").EnumerateArray().Select(x=>x.GetString()!).ToArray(),policy.ProtectedGroups,true,true);
            // Construct now so OU/domain validation is performed before binding.
            _=new NativeDirectoryReader(scope);
            var runtime=new WindowsReadOnlyRuntime(plan,local,policy,baselineHash,packageHash,secret,expiry,scope);
            return runtime.BaseCurrent()&&runtime.StoppedMarker()?runtime:null;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
        finally{if(encoded is not null)CryptographicOperations.ZeroMemory(encoded);if(plain is not null)CryptographicOperations.ZeroMemory(plain);if(baseline is not null)CryptographicOperations.ZeroMemory(baseline);}
    }
    internal async Task InitializeAsync(CancellationToken stop)
    {
        try
        {
            for(int i=0;i<10&&!stop.IsCancellationRequested&&!Ownership();i++)
                await Task.Delay(TimeSpan.FromSeconds(1),stop).ConfigureAwait(false);
            if(stop.IsCancellationRequested||!Ownership()||!StoppedMarker())return;
            using(var ldap=KerberosConnectionFactory.OpenReadOnlySession(scope.Endpoint)){}
            ready=!stop.IsCancellationRequested&&Ownership()&&StoppedMarker();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){ready=false;}
    }
    internal void Stop(){ready=false;unlock.Stop();}
    // Pinned SDK 1.6.150 connection configuration shape from its official
    // EmptyAgent sample. No environment/appsettings override or disk secret.
    internal Dictionary<string,string?> SdkSettings()=>new()
    {
        ["AgentApplication:StartTypingTimer"]="false",["AgentApplication:RemoveRecipientMention"]="false",
        ["AgentApplication:NormalizeMentions"]="false",
        ["Connections:ServiceConnection:Settings:AuthType"]="ClientSecret",
        ["Connections:ServiceConnection:Settings:AuthorityEndpoint"]="https://login.microsoftonline.com/"+policy.TenantId.ToString("D"),
        ["Connections:ServiceConnection:Settings:ClientId"]=policy.BotAppId.ToString("D"),
        ["Connections:ServiceConnection:Settings:ClientSecret"]=secret,
        ["Connections:ServiceConnection:Settings:Scopes:0"]="https://api.botframework.com/.default",
        ["ConnectionsMap:0:ServiceUrl"]="^"+System.Text.RegularExpressions.Regex.Escape(policy.ServiceUrl)+"$",
        ["ConnectionsMap:0:Connection"]="ServiceConnection"
    };
    internal TeamsCommandRouter Router()=>new(ledger,new GuardedReader(this),new NoMutation(),
        ()=>CurrentPolicy()??throw new UnauthorizedAccessException("INSTALLED_POLICY_REVOKED"),TimeProvider.System,
        (id,binding,authorize)=>{
            var active=CurrentPolicy();
            if(active is null||!active.TargetPolicy.UnlockEnabled||binding.Action!=MutationKind.Unlock||
                binding.ConfigRevision!=active.Revision||!authorize().Approved)
                throw new UnauthorizedAccessException("NATIVE_UNLOCK_DENIED");
            return new NativeMutationSession(scope,ledger,binding,id,authorize,TimeProvider.System,
                false,new EmergencyWriteLatch(plan.Layout.DataRoot,new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid)));
        });
    internal async Task<bool> AllowRequestAsync(HttpRequest request,CancellationToken ct)
    {
        try
        {
            var initial=CurrentPolicy();
            if(initial is null||request.HttpContext.User.Identity?.IsAuthenticated!=true)return false;
            var claims=request.HttpContext.User.FindAll("serviceurl").Select(x=>x.Value).ToArray();
            if(claims.Length!=1||claims[0]!=policy.ServiceUrl)return false;
            // No disk buffering; Kestrel already caps body at 256 KiB.
            request.EnableBuffering(256*1024,256*1024);
            using var doc=await JsonDocument.ParseAsync(request.Body,new JsonDocumentOptions{MaxDepth=24},ct).ConfigureAwait(false);
            request.Body.Position=0;
            var e=doc.RootElement;
            if(!Unique(e)||e.ValueKind!=JsonValueKind.Object||Get(e,"type")!="message"||Get(e,"channelId")!="msteams"||
                Get(e,"serviceUrl")!=policy.ServiceUrl||
                e.TryGetProperty("attachments",out var attachments)&&
                    (attachments.ValueKind!=JsonValueKind.Array||attachments.GetArrayLength()!=0)||
                !e.TryGetProperty("from",out var from)||!e.TryGetProperty("conversation",out var conv)||
                !e.TryGetProperty("recipient",out var recipient)||Get(recipient,"id")!=policy.BotRecipientId||
                !Guid.TryParse(Get(from,"aadObjectId"),out var actor)||Get(conv,"conversationType")!="personal")return false;
            if(e.TryGetProperty("value",out var value)&&value.ValueKind!=JsonValueKind.Null)
            {
                if(!initial.TargetPolicy.UnlockEnabled||!string.IsNullOrWhiteSpace(Get(e,"text"))||
                    TeamsCommandParser.ParseSubmit(value) is null)return false;
            }
            string? tenant=Get(conv,"tenantId");
            if(e.TryGetProperty("channelData",out var data)&&data.TryGetProperty("tenant",out var t))
            {
                string? channelTenant=Get(t,"id");
                if(channelTenant is null||tenant is not null&&!string.Equals(tenant,channelTenant,StringComparison.OrdinalIgnoreCase))return false;
                tenant=channelTenant;
            }
            return Guid.TryParse(tenant,out var tenantId)&&EngineerAuthorization.Resolve(new(true,"msteams","personal",tenantId,actor,
                Get(conv,"id")??"",Get(e,"id")??""),initial.TenantId,initial.Engineers,initial.Revision) is not null&&
                CurrentPolicy()?.Revision==initial.Revision;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    private static string? Get(JsonElement e,string k)=>e.ValueKind==JsonValueKind.Object&&e.TryGetProperty(k,out var v)&&
        v.ValueKind==JsonValueKind.String?v.GetString():null;
    private static bool Unique(JsonElement e)
    {
        if(e.ValueKind==JsonValueKind.Object)
        {
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var p in e.EnumerateObject())if(!names.Add(p.Name)||!Unique(p.Value))return false;
        }
        else if(e.ValueKind==JsonValueKind.Array)
            foreach(var p in e.EnumerateArray())if(!Unique(p))return false;
        return true;
    }
    private sealed class GuardedReader(WindowsReadOnlyRuntime runtime):IDirectoryReader
    {
        public async Task<DirectoryAccount?> FindExactAsync(string name,CancellationToken ct)
        {
            if(!runtime.Current())return null;
            var result=await new NativeDirectoryReader(runtime.scope).FindExactAsync(name,ct).ConfigureAwait(false);
            return runtime.Current()?result:null;
        }
    }
    private sealed class NoMutation:IDirectoryMutationSession
    {
        public DirectoryAccount? ReadById(Guid id)=>null;
        public DispatchResult Unlock(DirectoryAccount current)=>throw new UnauthorizedAccessException("READ_ONLY_ONLY");
        public DispatchResult ResetPassword(DirectoryAccount current,ReadOnlySpan<char> password)=>throw new UnauthorizedAccessException("READ_ONLY_ONLY");
    }
}
