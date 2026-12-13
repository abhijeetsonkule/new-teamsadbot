using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

[SupportedOSPlatform("windows")]
internal static class WindowsFreshInstallConfiguration
{
    internal static void VerifyIdentity(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft)
    {
        string upn=FreshInstallConfiguration.Validate(draft,plan.AccountSid);
        // Independently resolve both forms; unavailable translation is a denial.
        if(((SecurityIdentifier)new NTAccount(upn).Translate(typeof(SecurityIdentifier))).Value!=plan.AccountSid||
            ((SecurityIdentifier)new NTAccount(plan.Account).Translate(typeof(SecurityIdentifier))).Value!=plan.AccountSid)
            throw new UnauthorizedAccessException("INSTALL_CONFIG_IDENTITY_MISMATCH");
    }

    internal static void WriteFresh(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,
        Func<bool> approved,Func<string,bool> effectiveParentApproved)
    {
        var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        void Check()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                !approved()||!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)||
                !effectiveParentApproved(plan.Layout.DataRoot)||!paths.IsApproved(plan.Layout.DataRoot,true))
                throw new UnauthorizedAccessException("INSTALL_CONFIG_UNAPPROVED");
        }
        Check();VerifyIdentity(plan,draft);Check();
        if(File.Exists(plan.Layout.Config)||System.IO.Directory.Exists(plan.Layout.Config))
            throw new InvalidOperationException("INSTALL_CONFIG_EXISTS");
        string staged=Path.Combine(plan.Layout.DataRoot,"config-"+Guid.NewGuid().ToString("N")+".enc.pending");
        // Explicit admin/SYSTEM full and service RX at creation, before secrets.
        using(var file=new FileInfo(staged).Create(FileMode.CreateNew,FileSystemRights.FullControl,
            FileShare.None,4096,FileOptions.WriteThrough,EmergencyMarkerProvisioning.BuildSecurity(plan.AccountSid)))
            FreshInstallConfiguration.WriteNew(file,draft,plan.AccountSid);
        if(!paths.IsApproved(staged,false))throw new UnauthorizedAccessException("INSTALL_CONFIG_ACL_MISMATCH");
        Check();
        File.Move(staged,plan.Layout.Config,false);
        if(!paths.IsApproved(plan.Layout.Config,false))throw new UnauthorizedAccessException("INSTALL_CONFIG_ACL_MISMATCH");
        using var installed=new FileStream(plan.Layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
        FreshInstallConfiguration.Verify(installed,draft,plan.AccountSid);
        Check();
        // No overwrite, fallback or plaintext export. Uncertain files are retained for reconciliation.
    }
}
