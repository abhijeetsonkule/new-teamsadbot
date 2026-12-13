using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Configuration;

// Conservative structural DACL validation for the CONFIGURATION subtree only.
// It is not an installer, a general audit-directory ACL policy, or an effective
// token access check. Host administrators must independently verify parent path,
// service account/group memberships, privileges and exclusive manager ownership.
[SupportedOSPlatform("windows")]
public sealed class WindowsConfigPathVerifier : IProtectedPathVerifier
{
    private static readonly SecurityIdentifier SystemSid=new(WellKnownSidType.LocalSystemSid,null);
    private static readonly SecurityIdentifier AdminSid=new(WellKnownSidType.BuiltinAdministratorsSid,null);
    private readonly string root;
    private readonly SecurityIdentifier service;
    private const int Full=(int)FileSystemRights.FullControl;
    private const int Read=(int)(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize);

    public WindowsConfigPathVerifier(string approvedRoot,string serviceSid)
    {
        if(!Path.IsPathFullyQualified(approvedRoot)||approvedRoot.StartsWith(@"\\",StringComparison.Ordinal))
            throw new ArgumentException("CONFIG_PATH_INVALID");
        root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(approvedRoot));
        if(root==Path.GetPathRoot(root))throw new ArgumentException("CONFIG_PATH_INVALID");
        service=new SecurityIdentifier(serviceSid);
        if(service.IsWellKnown(WellKnownSidType.LocalSystemSid)||
            service.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)||
            service.IsWellKnown(WellKnownSidType.LocalServiceSid)||
            service.IsWellKnown(WellKnownSidType.NetworkServiceSid)||
            !service.IsAccountSid())throw new ArgumentException("CONFIG_SERVICE_SID_INVALID");
    }

    public bool IsApproved(string absolutePath,bool directory)
    {
        try
        {
            if(!Path.IsPathFullyQualified(absolutePath))return false;
            string path=Path.TrimEndingDirectorySeparator(Path.GetFullPath(absolutePath));
            if(directory?!string.Equals(path,root,StringComparison.OrdinalIgnoreCase):
                !string.Equals(Path.GetDirectoryName(path),root,StringComparison.OrdinalIgnoreCase))return false;
            if(new DriveInfo(Path.GetPathRoot(root)!).DriveFormat!="NTFS")return false;
            for(DirectoryInfo? parent=new(root);parent is not null;parent=parent.Parent)
                if((parent.Attributes&FileAttributes.ReparsePoint)!=0)return false;
            var attributes=File.GetAttributes(path);
            if((attributes&FileAttributes.ReparsePoint)!=0||
                ((attributes&FileAttributes.Directory)!=0)!=directory)return false;
            FileSystemSecurity descriptor=directory
                ?new DirectoryInfo(path).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access)
                :new FileInfo(path).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
            return IsApprovedDescriptor(new RawSecurityDescriptor(descriptor.GetSecurityDescriptorBinaryForm(),0),directory);
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or ArgumentException or
            InvalidOperationException or System.Security.SecurityException or NotSupportedException)
        {return false;}
    }

    // Evaluates raw ACEs, rejects callback/object/deny/unknown ACEs rather than
    // attempting to calculate potentially misleading effective access.
    public bool IsApprovedDescriptor(RawSecurityDescriptor descriptor,bool directory)
    {
        if(descriptor.Owner is null||(!descriptor.Owner.Equals(SystemSid)&&!descriptor.Owner.Equals(AdminSid))||
            (descriptor.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            (directory&&(descriptor.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0)||
            descriptor.DiscretionaryAcl is not RawAcl dacl)return false;

        int system=0,admin=0,read=0;
        int inheritedSystem=0,inheritedAdmin=0,inheritedRead=0;
        const AceFlags propagation=AceFlags.ContainerInherit|AceFlags.ObjectInherit;
        foreach(GenericAce raw in dacl)
        {
            if(raw is not CommonAce ace||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||
                (ace.AceFlags&~(propagation|AceFlags.Inherited))!=0||
                (directory&&(ace.AceFlags&AceFlags.Inherited)!=0)||
                (!directory&&(ace.AceFlags&propagation)!=0))
                return false;
            int mask=ace.AccessMask;
            if(ace.SecurityIdentifier.Equals(SystemSid))
            {
                if((mask&~Full)!=0)return false;
                system|=mask;
                if((ace.AceFlags&propagation)==propagation)inheritedSystem|=mask;
            }
            else if(ace.SecurityIdentifier.Equals(AdminSid))
            {
                if((mask&~Full)!=0)return false;
                admin|=mask;
                if((ace.AceFlags&propagation)==propagation)inheritedAdmin|=mask;
            }
            else if(ace.SecurityIdentifier.Equals(service))
            {
                if((mask&~Read)!=0)return false;
                read|=mask;
                if((ace.AceFlags&propagation)==propagation)inheritedRead|=mask;
            }
            else return false;
        }
        return system==Full&&admin==Full&&(read&(int)FileSystemRights.ReadAndExecute)==(int)FileSystemRights.ReadAndExecute&&
            (!directory||(inheritedSystem==Full&&inheritedAdmin==Full&&
             (inheritedRead&(int)FileSystemRights.ReadAndExecute)==(int)FileSystemRights.ReadAndExecute));
    }
}
