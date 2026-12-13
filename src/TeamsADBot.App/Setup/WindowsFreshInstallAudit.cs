using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Fresh admin-only staging. This is deliberately NOT the final service ACL:
// normal users and the service cannot read this staged database. The final
// exact audit DB/WAL/SHM effective permission design remains a separate gate.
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
}
