using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Configuration;

// Separate optional OIDC key ring. Never broaden config/root permissions.
// Service-created files may be owned by the dedicated account, but must
// inherit exactly the three permitted principals. Structural proof only:
// effective parent and service token rights need independent review.
[SupportedOSPlatform("windows")]
public sealed class BrowserKeyRingFilePolicy
{
    private static readonly SecurityIdentifier Admin=new(WellKnownSidType.BuiltinAdministratorsSid,null);
    private static readonly SecurityIdentifier SystemAccount=new(WellKnownSidType.LocalSystemSid,null);
    private readonly SecurityIdentifier service;
    private const FileSystemRights Modify=FileSystemRights.Modify|FileSystemRights.Synchronize;
    public BrowserKeyRingFilePolicy(string serviceSid)
    {
        service=new SecurityIdentifier(serviceSid);
        _=new InstallDirectoryAcl(serviceSid);
        if(service.Value!=serviceSid)throw new ArgumentException("BROWSER_KEY_RING_SID");
    }
    public bool Matches(RawSecurityDescriptor sd)
    {
        if(sd.Owner is null||(!sd.Owner.Equals(Admin)&&!sd.Owner.Equals(SystemAccount)&&!sd.Owner.Equals(service))||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0||
            sd.DiscretionaryAcl is not RawAcl acl||acl.Count!=3)return false;
        var expected=new Dictionary<SecurityIdentifier,int>
        {
            [Admin]=(int)FileSystemRights.FullControl,[SystemAccount]=(int)FileSystemRights.FullControl,[service]=(int)Modify
        };
        foreach(GenericAce raw in acl)
            if(raw is not CommonAce ace||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||
                ace.AceFlags!=AceFlags.Inherited||!expected.Remove(ace.SecurityIdentifier,out int mask)||ace.AccessMask!=mask)
                return false;
        return expected.Count==0;
    }
    public static bool KeyFileName(string name)
    {
        if(name.Length is <9 or >100||!name.EndsWith(".xml",StringComparison.Ordinal)||
            !name[..^4].All(c=>char.IsAsciiLetterOrDigit(c)||c=='-'))return false;
        return name.StartsWith("key-",StringComparison.Ordinal)&&Guid.TryParseExact(name[4..^4],"D",out var id)&&id!=Guid.Empty||
            name.StartsWith("revocation-",StringComparison.Ordinal)&&name.Length>15;
    }
    public bool VerifyExisting(InstallLayoutPlan layout)
    {
        try
        {
            var acl=new InstallDirectoryAcl(service.Value);
            if(!acl.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead)||
                !acl.VerifyDirectory(layout.BrowserKeyRing,InstallDirectoryAccess.ServiceModify))return false;
            int count=0;
            foreach(var entry in new DirectoryInfo(layout.BrowserKeyRing).EnumerateFileSystemInfos())
            {
                if(++count>512||entry is not FileInfo file||!KeyFileName(file.Name)||
                    (file.Attributes&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0||file.Length is <1 or >128*1024)return false;
                var sd=file.GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access);
                if(!Matches(new RawSecurityDescriptor(sd.GetSecurityDescriptorBinaryForm(),0)))return false;
            }
            return acl.VerifyDirectory(layout.BrowserKeyRing,InstallDirectoryAccess.ServiceModify);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
