using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using TeamsADBot.App.Hosting;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Teams;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Setup;

// Independently derive the administrator's scope from the exact protected
// local files and durable evidence, not from the service's IPC response.
// The service independently proves its live child and exact receipt; a
// historical local tunnel receipt is NOT a current connectivity claim.
[SupportedOSPlatform("windows")]
internal sealed class WindowsUnlockAdminReview
{
    private readonly ServiceRegistrationPlan plan;
    private readonly LocalRoleApproval local;
    private readonly UnlockPilotPolicy policy;
    private readonly Func<bool> current;
    private WindowsUnlockAdminReview(ServiceRegistrationPlan plan,LocalRoleApproval local,UnlockPilotPolicy policy,Func<bool> current)
    {this.plan=plan;this.local=local;this.policy=policy;this.current=current;}
    internal UnlockPilotReview Summary=>policy.Review();
    internal Task<LocalUnlockActivationResult> ExecuteAsync(CancellationToken stop)=>
        WindowsLocalManagerClient.ActivateUnlockAsync(plan,local,policy,current,stop);

    internal static WindowsUnlockAdminReview Read(ServiceRegistrationPlan plan)
    {
        var local=WindowsEmergencyDisable.Review(plan);
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("UNLOCK_REVIEW_ADMIN");
        var layout=plan.Layout;var paths=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        var dirs=new InstallDirectoryAcl(plan.AccountSid);var storage=new AuditStorageFilePolicy(plan.AccountSid);
        bool Protected(string path)=>paths.IsApproved(layout.DataRoot,true)&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
        bool Storage()
        {
            try
            {
                using var impersonated=WindowsIdentity.GetCurrent(true);using var actor=WindowsIdentity.GetCurrent();
                return impersonated is null&&actor.IsAuthenticated&&actor.User?.Value==sid&&
                    WindowsManagerRoleBootstrap.IsElevated()&&local.SameAs(WindowsLocalRoleApproval.Read(plan))&&
                    local.Record.Snapshot.RoleFor(sid)==LocalManagerRole.Administrator&&
                    layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
                    dirs.VerifyDirectory(layout.ProgramRoot,InstallDirectoryAccess.ServiceRead)&&
                    dirs.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead)&&storage.VerifyExisting(layout);
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        byte[] ReadProtected(string path,int max)
        {
            if(!Storage()||!Protected(path))throw new UnauthorizedAccessException("UNLOCK_REVIEW_PATH");
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length<1||file.Length>max)throw new InvalidDataException("UNLOCK_REVIEW_SIZE");
            byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
            if(!Protected(path))throw new UnauthorizedAccessException("UNLOCK_REVIEW_PATH");
            return bytes;
        }
        string revisionPath=Path.Combine(layout.DataRoot,ReadOnlyRuntimeRevision.FileName);
        string tunnelPath=Path.Combine(layout.DataRoot,WindowsTunnelRuntime.ReadOnlyApprovalName);
        string yaml=Path.Combine(layout.DataRoot,"ngrok.yml");
        byte[]? baseline=null,config=null,encoded=null;
        try
        {
            if(!Storage()||!Protected(layout.EmergencyMarker)||
                !new EmergencyWriteLatch(layout.DataRoot,paths).ConfirmPersistedStop())
                throw new UnauthorizedAccessException("UNLOCK_REVIEW_STOP");
            using var proof=WindowsInstalledServiceProof.Open(plan,Storage);
            encoded=ReadProtected(layout.Config,512*1024);
            string baselineHash=ReadOnlyRuntimeRevision.Digest(encoded);
            baseline=ProtectedConfigurationEnvelope.Decrypt(encoded);
            FreshInstallConfiguration.Validate(baseline,plan.AccountSid);
            byte[] revisionBytes=ReadProtected(revisionPath,ReadOnlyRuntimeRevision.MaxBytes);
            string revisionHash=ReadOnlyRuntimeRevision.Digest(revisionBytes);
            var package=ReadOnlyRuntimeRevision.Parse(revisionBytes);
            if(package.Revoked||package.BaselineSha256!=ReadOnlyRuntimeRevision.Digest(baseline))
                throw new InvalidDataException("UNLOCK_REVIEW_RUNTIME");
            config=ProtectedConfigurationEnvelope.Decrypt(package.ConfigEnvelope!);
            ReadOnlyRuntimeRevision.ValidateAgainst(baseline,config,package.Revision);
            var readOnly=ReadOnlyPilotPolicy.Parse(package.Approval!,config,Environment.MachineName,plan.AccountSid,
                local.InstallationReference,plan.ExecutableSha256.ToUpperInvariant(),
                ReadOnlyRuntimeRevision.Digest(package.ConfigEnvelope!),DateTimeOffset.UtcNow);
            using var doc=JsonDocument.Parse(baseline);
            var tunnelConfig=doc.RootElement.GetProperty("tunnel");
            string Get(string k)=>tunnelConfig.GetProperty(k).GetString()??"";
            string agent=Get("agentPath"),origin=Get("assignedHttpsOrigin"),version=Get("agentVersion"),hash=Get("agentSha256");
            _=FirstRunAgentPath.Select(agent,layout.ProgramRoot,layout.DataRoot);
            var agentFolder=Path.GetDirectoryName(agent)!;var agentPaths=new WindowsConfigPathVerifier(agentFolder,plan.AccountSid);
            var input=new ExactPaths((path,directory)=>directory?
                path==agentFolder&&agentPaths.IsApproved(path,true)||path==layout.DataRoot&&paths.IsApproved(path,true):
                path==agent&&agentPaths.IsApproved(path,false)||path==yaml&&Protected(yaml));
            var tunnelBytes=ReadProtected(tunnelPath,TunnelPilotApproval.MaximumBytes);
            string tunnelHash=ReadOnlyRuntimeRevision.Digest(tunnelBytes);
            var binding=new ReadOnlyTunnelBinding(revisionHash,readOnly.ApprovalId,readOnly.Revision,
                readOnly.TenantId,readOnly.BotAppId,readOnly.ExpiresUtc);
            var tunnel=TunnelPilotApproval.Parse(tunnelBytes,Environment.MachineName,plan.AccountSid,local.InstallationReference,
                plan.ExecutableSha256.ToUpperInvariant(),baselineHash,origin,agent,version,hash,DateTimeOffset.UtcNow,binding);
            using(var verified=TunnelInputGuard.Open(tunnel.Acquisition.Release,tunnel.Origin,agent,yaml,input))
                if(!WindowsAgentTrust.Verify(agent,tunnel.Acquisition))throw new UnauthorizedAccessException("UNLOCK_REVIEW_AGENT");
            var bot=doc.RootElement.GetProperty("azureBot");
            if(!bot.GetProperty("secretExpiryUtc").TryGetDateTimeOffset(out var secretExpiry)||
                secretExpiry<=DateTimeOffset.UtcNow)throw new InvalidDataException("UNLOCK_REVIEW_SECRET_EXPIRY");
            var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
            var scope=new UnlockPilotScope(Environment.MachineName,plan.AccountSid,local.InstallationReference,
                plan.ExecutableSha256.ToUpperInvariant(),revisionHash,tunnel.ApprovalId,tunnelHash,tunnel.ExpiresUtc);
            // Recheck protected bytes and durable receipts before every admin
            // transaction callback. No marker data open here: that would
            // conflict with the transaction's exclusive marker handle.
            bool Current()
            {
                try
                {
                    var now=DateTimeOffset.UtcNow;
                    return Storage()&&now<secretExpiry&&now<readOnly.ExpiresUtc&&tunnel.Current(now)&&
                        Protected(layout.EmergencyMarker)&&input.IsApproved(agent,false)&&input.IsApproved(yaml,false)&&
                        ReadOnlyRuntimeRevision.Digest(ReadProtected(layout.Config,512*1024))==baselineHash&&
                        ReadOnlyRuntimeRevision.Digest(ReadProtected(revisionPath,ReadOnlyRuntimeRevision.MaxBytes))==revisionHash&&
                        ReadOnlyRuntimeRevision.Digest(ReadProtected(tunnelPath,TunnelPilotApproval.MaximumBytes))==tunnelHash&&
                        ledger.IsCurrentReadOnlyRevision(revisionHash)&&ledger.IsCurrentReadOnlyTunnelProof(tunnel.ApprovalId,plan.AccountSid);
                }
                catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
            }
            var policy=WindowsUnlockApprovalReader.TryRead(plan,config,readOnly,scope,Current)
                ??throw new UnauthorizedAccessException("UNLOCK_REVIEW_APPROVAL");
            if(!Current())throw new UnauthorizedAccessException("UNLOCK_REVIEW_CHANGED");
            return new(plan,local,policy,Current);
        }
        finally
        {
            if(encoded is not null)CryptographicOperations.ZeroMemory(encoded);
            if(baseline is not null)CryptographicOperations.ZeroMemory(baseline);
            if(config is not null)CryptographicOperations.ZeroMemory(config);
        }
    }
    private sealed class ExactPaths(Func<string,bool,bool> approved):IProtectedPathVerifier
    {public bool IsApproved(string path,bool directory)=>approved(path,directory);}
}
