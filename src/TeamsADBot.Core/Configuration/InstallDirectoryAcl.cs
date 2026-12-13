using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Configuration;

// Structural policy for installer-created directory roots, not proof of
// effective token access or ACLs of future service-created files.
[SupportedOSPlatform("windows")]
public sealed class InstallDirectoryAcl
{
    private static readonly SecurityIdentifier SystemSid=new(WellKnownSidType.LocalSystemSid,null);
    private static readonly SecurityIdentifier AdminSid=new(WellKnownSidType.BuiltinAdministratorsSid,null);
    private readonly SecurityIdentifier service;
    private const FileSystemRights Read=FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize;
    private const FileSystemRights Modify=FileSystemRights.Modify|FileSystemRights.Synchronize;
    private const InheritanceFlags Children=InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit;
    private const AceFlags ChildFlags=AceFlags.ContainerInherit|AceFlags.ObjectInherit;

    public InstallDirectoryAcl(string serviceSid)
    {
        service=new SecurityIdentifier(serviceSid);
        if(!service.IsAccountSid()||service.Equals(SystemSid)||service.Equals(AdminSid)||
            service.IsWellKnown(WellKnownSidType.LocalServiceSid)||service.IsWellKnown(WellKnownSidType.NetworkServiceSid))
            throw new ArgumentException("INSTALL_SERVICE_SID_INVALID");
    }
    private static FileSystemRights ServiceRights(InstallDirectoryAccess access)=>access switch
    {
        InstallDirectoryAccess.ServiceRead=>Read,
        InstallDirectoryAccess.ServiceModify=>Modify,
        InstallDirectoryAccess.AdministratorsOnly=>0,
        _=>throw new ArgumentOutOfRangeException(nameof(access))
    };
    public DirectorySecurity Build(InstallDirectoryAccess access)
    {
        var sd=new DirectorySecurity();
        sd.SetAccessRuleProtection(true,false);
        sd.SetOwner(AdminSid);
        sd.AddAccessRule(new FileSystemAccessRule(SystemSid,FileSystemRights.FullControl,Children,PropagationFlags.None,AccessControlType.Allow));
        sd.AddAccessRule(new FileSystemAccessRule(AdminSid,FileSystemRights.FullControl,Children,PropagationFlags.None,AccessControlType.Allow));
        var rights=ServiceRights(access);
        if(rights!=0)sd.AddAccessRule(new FileSystemAccessRule(service,rights,Children,PropagationFlags.None,AccessControlType.Allow));
        return sd;
    }
    public bool Matches(RawSecurityDescriptor descriptor,InstallDirectoryAccess access)
    {
        var rights=ServiceRights(access);
        if(descriptor.Owner is null||(!descriptor.Owner.Equals(AdminSid)&&!descriptor.Owner.Equals(SystemSid))||
            (descriptor.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||
            (descriptor.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            descriptor.DiscretionaryAcl is not RawAcl acl||acl.Count!=(rights==0?2:3))return false;
        var seen=new HashSet<SecurityIdentifier>();
        foreach(GenericAce raw in acl)
        {
            if(raw is not CommonAce ace||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||
                ace.AceFlags!=ChildFlags||!seen.Add(ace.SecurityIdentifier))return false;
            var expected=ace.SecurityIdentifier.Equals(AdminSid)||ace.SecurityIdentifier.Equals(SystemSid)
                ?FileSystemRights.FullControl:ace.SecurityIdentifier.Equals(service)?rights:0;
            if(expected==0||ace.AccessMask!=(int)expected)return false;
        }
        return seen.Contains(AdminSid)&&seen.Contains(SystemSid)&&(rights==0||seen.Contains(service));
    }
    public bool VerifyDirectory(string path,InstallDirectoryAccess access)
    {
        try
        {
            if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal)||
                new DriveInfo(Path.GetPathRoot(path)!).DriveFormat!="NTFS")return false;
            for(DirectoryInfo? d=new(path);d is not null;d=d.Parent)
                if((d.Attributes&FileAttributes.ReparsePoint)!=0||!d.Exists)return false;
            var sd=new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
            return Matches(new RawSecurityDescriptor(sd.GetSecurityDescriptorBinaryForm(),0),access);
        }
        catch{return false;}
    }
}
