using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Audit;

// Candidate final per-file ACL. Structural proof only, never a grant or an
// effective-access assertion. Service has data read/write, not delete,
// ownership change, ACL change or parent creation rights.
[SupportedOSPlatform("windows")]
public sealed class AuditStorageFilePolicy
{
    private static readonly SecurityIdentifier Admin=new(WellKnownSidType.BuiltinAdministratorsSid,null);
    private static readonly SecurityIdentifier SystemAccount=new(WellKnownSidType.LocalSystemSid,null);
    private readonly SecurityIdentifier service;
    public const FileSystemRights ServiceRights=FileSystemRights.Read|FileSystemRights.Write|FileSystemRights.Synchronize;

    public AuditStorageFilePolicy(string serviceSid)
    {
        service=new SecurityIdentifier(serviceSid);
        if(!service.IsAccountSid()||service.Value!=serviceSid)
            throw new ArgumentException("AUDIT_STORAGE_SID_INVALID");
    }

    public FileSecurity BuildSecurity()
    {
        var sd=new FileSecurity();
        sd.SetOwner(Admin);sd.SetAccessRuleProtection(true,false);
        sd.AddAccessRule(new FileSystemAccessRule(Admin,FileSystemRights.FullControl,AccessControlType.Allow));
        sd.AddAccessRule(new FileSystemAccessRule(SystemAccount,FileSystemRights.FullControl,AccessControlType.Allow));
        sd.AddAccessRule(new FileSystemAccessRule(service,ServiceRights,AccessControlType.Allow));
        return sd;
    }

    public bool Matches(RawSecurityDescriptor sd)
    {
        if(sd.Owner is null||(!sd.Owner.Equals(Admin)&&!sd.Owner.Equals(SystemAccount))||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            sd.DiscretionaryAcl is not RawAcl acl||acl.Count!=3)return false;
        var expected=new Dictionary<SecurityIdentifier,int>
        {
            [Admin]=(int)FileSystemRights.FullControl,[SystemAccount]=(int)FileSystemRights.FullControl,
            [service]=(int)ServiceRights
        };
        foreach(GenericAce item in acl)
            if(item is not CommonAce ace||ace.IsCallback||ace.AceFlags!=AceFlags.None||
                ace.AceQualifier!=AceQualifier.AccessAllowed||
                !expected.Remove(ace.SecurityIdentifier,out int mask)||ace.AccessMask!=mask)return false;
        return expected.Count==0;
    }

    public static IReadOnlyList<string> RequiredFiles(InstallLayoutPlan layout)
    {
        ArgumentNullException.ThrowIfNull(layout);
        return Array.AsReadOnly(new[]{layout.AuditDatabase,layout.AuditDatabase+"-wal",layout.AuditDatabase+"-shm"});
    }

    // Require pre-existing protected files; never create, adopt, change or
    // delete them. Missing sidecars fail closed, including on a fresh admin-only DB.
    public bool VerifyExisting(InstallLayoutPlan layout)
    {
        try
        {
            if(!new InstallDirectoryAcl(service.Value).VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead))
                return false;
            if(File.Exists(layout.AuditDatabase+"-journal")||System.IO.Directory.Exists(layout.AuditDatabase+"-journal"))
                return false;
            foreach(string path in RequiredFiles(layout))
            {
                if(!string.Equals(Path.GetDirectoryName(path),layout.DataRoot,StringComparison.OrdinalIgnoreCase)||
                    (File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
                    return false;
                var file=new FileInfo(path);
                if(!file.Exists||(path==layout.AuditDatabase&&file.Length==0))return false;
                var sd=file.GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
                if(!Matches(new RawSecurityDescriptor(sd.GetSecurityDescriptorBinaryForm(),0)))return false;
            }
            return true;
        }
        catch{return false;}
    }
}
