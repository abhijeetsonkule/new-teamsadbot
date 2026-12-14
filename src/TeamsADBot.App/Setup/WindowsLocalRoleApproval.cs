using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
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

    // Written approval references alone never prove effective access. Keep the
    // existing independently verified parent/installation callbacks mandatory.
    internal static PreparedLocalRoleBootstrap Bootstrap(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> approvedDraft,
        Func<string,bool> effectiveParentApproved)
    {
        ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        var initial=Read(plan)??throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_REQUIRED");
        bool Current(LocalManagerRoleRecord record)
        {
            var latest=Read(plan);
            return latest is not null&&latest.InstallationReference==initial.InstallationReference&&
                latest.EffectiveParentsReference==initial.EffectiveParentsReference&&
                latest.IssuedUtc==initial.IssuedUtc&&latest.ExpiresUtc==initial.ExpiresUtc&&
                latest.Matches(record,DateTimeOffset.UtcNow)&&initial.Record.SameAs(record);
        }
        return WindowsInitialRoleBootstrap.Execute(plan,approvedDraft,initial.Record,Current,effectiveParentApproved);
    }

    internal static Task ServeOverviewAsync(ServiceRegistrationPlan plan,Func<bool> currentServiceOwnershipApproved,
        Func<string,bool> effectiveParentApproved,Func<LocalManagerOverview> observe,CancellationToken cancellationToken)
    {
        return WindowsLocalManagerPipe.ServeApprovedInitialOverviewAsync(plan,currentServiceOwnershipApproved,
            effectiveParentApproved,(record,digest)=>Read(plan)?.Matches(record,DateTimeOffset.UtcNow)==true&&
                digest.Length==64&&digest.All(x=>x is >= '0' and <= '9' or >= 'A' and <= 'F'),observe,cancellationToken);
    }
}
