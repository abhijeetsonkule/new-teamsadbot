using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Admin-only initialization followed by explicitly approved retained-file
// provisioning. Structural final ACLs are not actual service-token acceptance.
[SupportedOSPlatform("windows")]
internal static class WindowsFreshInstallAudit
{
    internal static void CreateFresh(ServiceRegistrationPlan plan,Func<bool> approved,Func<string,bool> effectiveParentApproved)
    {
        void Check()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                !approved()||!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)||
                !effectiveParentApproved(plan.Layout.DataRoot)||
                !new InstallDirectoryAcl(plan.AccountSid).VerifyDirectory(plan.Layout.DataRoot,InstallDirectoryAccess.ServiceRead))
                throw new UnauthorizedAccessException("INSTALL_AUDIT_UNAPPROVED");
        }
        Check();
        string path=plan.Layout.AuditDatabase;
        foreach(string candidate in new[]{path,path+"-wal",path+"-shm",path+"-journal"})
            if(File.Exists(candidate)||System.IO.Directory.Exists(candidate))
                throw new InvalidOperationException("INSTALL_AUDIT_EXISTS");
        // Reserve canonical name with protected ACL before SQLite opens it.
        using(var file=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,
            4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))
            file.Flush(true);
        Check();VerifyAcl(plan);
        new OperationLedger(path).InitializeFreshEmpty();
        Check();VerifyAcl(plan);
    }

    internal static void VerifyAcl(ServiceRegistrationPlan plan)
    {
        string path=plan.Layout.AuditDatabase;
        if((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||
            !BackupFilePolicy.Matches(new RawSecurityDescriptor(new FileInfo(path)
                .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0)))
            throw new UnauthorizedAccessException("INSTALL_AUDIT_ACL_MISMATCH");
    }

    internal static void VerifyFresh(ServiceRegistrationPlan plan)
    {
        VerifyAcl(plan);
        new OperationLedger(plan.Layout.AuditDatabase).VerifyFreshEmpty();
        VerifyAcl(plan);
    }

    internal static void VerifyRetained(ServiceRegistrationPlan plan)
    {
        var policy=new AuditStorageFilePolicy(plan.AccountSid);
        if(!policy.VerifyExisting(plan.Layout))throw new UnauthorizedAccessException("INSTALL_AUDIT_ACL_MISMATCH");
        new OperationLedger(plan.Layout.AuditDatabase).VerifyRetainedFreshEmpty();
        if(!policy.VerifyExisting(plan.Layout))throw new UnauthorizedAccessException("INSTALL_AUDIT_ACL_MISMATCH");
    }

    // Explicitly approved fresh provisioning under the same owned installer mutex.
    // The staging coordinator calls this; no wizard or service entry point yet.
    // No existing retained files are adopted; partial changes require
    // reconciliation and must not satisfy service-ready evidence.
    internal static void PrepareRetainedServiceFiles(ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        Func<bool> provisioningApproved,Func<string,bool> effectiveParentApproved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(mutex);
        ArgumentNullException.ThrowIfNull(provisioningApproved);ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        void Check()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(!mutex.IsHeld()||impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                !provisioningApproved()||LocalPreflight.ReadServiceState()!=ObservedServiceState.Absent||
                !plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)||
                !effectiveParentApproved(plan.Layout.DataRoot)||
                !new InstallDirectoryAcl(plan.AccountSid).VerifyDirectory(plan.Layout.DataRoot,InstallDirectoryAccess.ServiceRead))
                throw new UnauthorizedAccessException("INSTALL_AUDIT_PROVISIONING_UNAPPROVED");
        }
        Check();VerifyFresh(plan);Check();
        var ledger=new OperationLedger(plan.Layout.AuditDatabase);
        ledger.PrepareFreshRetainedSidecars();
        Check();VerifyAcl(plan);
        var policy=new AuditStorageFilePolicy(plan.AccountSid);
        foreach(string file in AuditStorageFilePolicy.RequiredFiles(plan.Layout))
        {
            Check();
            if((File.GetAttributes(file)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
                throw new UnauthorizedAccessException("INSTALL_AUDIT_FILE_UNSAFE");
            new FileInfo(file).SetAccessControl(policy.BuildSecurity());
        }
        Check();
        if(!policy.VerifyExisting(plan.Layout))throw new UnauthorizedAccessException("INSTALL_AUDIT_ACL_MISMATCH");
        VerifyRetained(plan);
        Check();
        // Structural provisioning only. Effective service-token proof and
        // operational connection strategy are separately required.
    }
}
