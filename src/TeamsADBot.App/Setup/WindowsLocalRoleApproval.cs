using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Audit;

namespace TeamsADBot.App.Setup;

// Fixed, local, protected evidence file. No implicit approval creation or
// renewal; provisioning/revocation belongs to the host administrator. Current
// checks reread the exact file. OS administrators remain a trusted boundary.
[SupportedOSPlatform("windows")]
internal static class WindowsLocalRoleApproval
{
    internal const string FileName="local-role-approval.json";
    internal static LocalRoleApproval? Read(ServiceRegistrationPlan plan)
    {
        try
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(impersonated is not null||!identity.IsAuthenticated)return null;
            var principal=new WindowsPrincipal(identity);
            bool admin=principal.IsInRole(WindowsBuiltInRole.Administrator);
            if(!admin)
            {
                var serviceSid=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
                if(identity.User?.Value!=plan.AccountSid||!principal.IsInRole(serviceSid))return null;
            }
            if(!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))return null;
            string root=plan.Layout.DataRoot,path=Path.Combine(root,FileName);
            var verifier=new WindowsConfigPathVerifier(root,plan.AccountSid);
            bool Protected()=>verifier.IsApproved(root,true)&&verifier.IsApproved(path,false)&&
                WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
            if(!Protected())return null;
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <1 or >LocalRoleApproval.MaximumBytes)return null;
            byte[] bytes=new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                var result=LocalRoleApproval.Parse(bytes,plan,Environment.MachineName,DateTimeOffset.UtcNow);
                return Protected()?result:null;
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
    }

    internal static ServiceRegistrationPlan? ReadServicePlan(InstallLayoutPlan layout)
    {
        try
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(impersonated is not null||!identity.IsAuthenticated||identity.User is null)return null;
            string sid=identity.User.Value;
            var principal=new WindowsPrincipal(identity);
            var group=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
            if(principal.IsInRole(WindowsBuiltInRole.Administrator)||!principal.IsInRole(group))return null;
            string path=Path.Combine(layout.DataRoot,FileName);
            var verifier=new WindowsConfigPathVerifier(layout.DataRoot,sid);
            if(!verifier.IsApproved(layout.DataRoot,true)||!verifier.IsApproved(path,false)||
                !WindowsLocalRoleRecordStore.ExactFileAcl(path,sid))return null;
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <1 or >LocalRoleApproval.MaximumBytes)return null;
            byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
            try
            {
                using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=8});
                var root=doc.RootElement;
                var plan=ServiceRegistrationPlan.Create(layout,root.GetProperty("account").GetString()??"",
                    sid,root.GetProperty("artifactSha256").GetString()??"");
                var expected=LocalRoleApproval.Parse(bytes,plan,Environment.MachineName,DateTimeOffset.UtcNow);
                return expected.SameAs(Read(plan))?plan:null;
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
    }

    // Written approval references alone never prove effective access. Keep the
    // existing independently verified parent/installation callbacks mandatory.
    internal static PreparedLocalRoleBootstrap Bootstrap(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> approvedDraft,
        LocalRoleApproval expected,Func<string,bool> effectiveParentApproved)
    {
        ArgumentNullException.ThrowIfNull(expected);ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        var initial=Read(plan)??throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_REQUIRED");
        if(!expected.SameAs(initial))throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_CHANGED");
        bool Current(LocalManagerRoleRecord record)
        {
            var latest=Read(plan);
            return latest is not null&&initial.SameAs(latest)&&
                latest.Matches(record,DateTimeOffset.UtcNow)&&initial.Record.SameAs(record);
        }
        return WindowsInitialRoleBootstrap.Execute(plan,approvedDraft,initial.Record,Current,effectiveParentApproved);
    }

    internal static Task ServeOverviewAsync(ServiceRegistrationPlan plan,Func<bool> currentServiceOwnershipApproved,
        Func<string,bool> effectiveParentApproved,Func<LocalManagerOverview> observe,CancellationToken cancellationToken,
        LocalUnlockManagerCommands? unlock=null)
    {
        return WindowsLocalManagerPipe.ServeApprovedInitialOverviewAsync(plan,currentServiceOwnershipApproved,
            effectiveParentApproved,(record,digest)=>Read(plan)?.Matches(record,DateTimeOffset.UtcNow)==true&&
                digest.Length==64&&digest.All(x=>x is >= '0' and <= '9' or >= 'A' and <= 'F'),observe,cancellationToken,unlock);
    }
}
