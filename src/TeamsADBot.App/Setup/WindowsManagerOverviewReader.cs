using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

[SupportedOSPlatform("windows")]
internal static class WindowsManagerOverviewReader
{
    internal static async Task<LocalManagerClientOverview> ReadAsync(string path,CancellationToken stop)
    {
        using var impersonated=WindowsIdentity.GetCurrent(true);
        using var identity=WindowsIdentity.GetCurrent();
        if(impersonated is not null||!identity.IsAuthenticated||identity.User is null||
            new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("LOCAL_MANAGER_CLIENT_DENIED");
        string actor=identity.User.Value;
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal)||
            !string.Equals(path,Path.GetFullPath(path),StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("LOCAL_MANAGER_CLIENT_APPROVAL_PATH");
        string parent=Path.GetDirectoryName(path)??throw new UnauthorizedAccessException("LOCAL_MANAGER_CLIENT_APPROVAL_PATH");
        var paths=new WindowsConfigPathVerifier(parent,actor);
        bool Protected()=>paths.IsApproved(parent,true)&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,actor);
        if(!Protected())throw new UnauthorizedAccessException("LOCAL_MANAGER_CLIENT_APPROVAL_PATH");
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is <1 or >LocalRoleApproval.MaximumBytes)throw new InvalidDataException("LOCAL_MANAGER_CLIENT_APPROVAL_SIZE");
        byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
        try
        {
            using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=8});
            var root=doc.RootElement;
            var plan=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),root.GetProperty("account").GetString()??"",
                root.GetProperty("serviceSid").GetString()??"",root.GetProperty("artifactSha256").GetString()??"");
            var approval=LocalRoleApproval.Parse(bytes,plan,Environment.MachineName,DateTimeOffset.UtcNow);
            if(approval.Record.Snapshot.RoleFor(actor) is null)throw new UnauthorizedAccessException("LOCAL_MANAGER_CLIENT_DENIED");
            byte[] digest=SHA256.HashData(bytes);
            bool Current()
            {
                try
                {
                    if(stop.IsCancellationRequested||DateTimeOffset.UtcNow>=approval.ExpiresUtc||!Protected()||file.Length!=bytes.Length)return false;
                    file.Position=0;return CryptographicOperations.FixedTimeEquals(digest,SHA256.HashData(file));
                }
                catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
            }
            // The per-user copy is only the independently provisioned expected
            // scope. Service-side current role/receipt and exact pipe ACL still
            // govern access. Client proves live SCM PID and exact pipe owner/DACL;
            // full protected image and token proof stays inside the service.
            return await WindowsLocalManagerClient.ReadVerifiedOnceAsync(approval.Record.Snapshot.CreatePipePolicy(),
                plan,Current,sid=>sid==actor&&Current()?approval.Record.Snapshot.RoleFor(actor):null,stop).ConfigureAwait(false);
        }
        finally{CryptographicOperations.ZeroMemory(bytes);}
    }
}
