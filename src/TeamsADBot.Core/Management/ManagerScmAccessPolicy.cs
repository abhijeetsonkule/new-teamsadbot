using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Management;

// Local SCM object only. No user is granted query-config, process access,
// file access, start/stop/change-config, or WRITE_DAC. Service SID (not the
// account SID) gets just query-config/status for the installed self-proof.
[SupportedOSPlatform("windows")]
public static class ManagerScmAccessPolicy
{
    public const int Control=0xF01FF,ServiceQuery=5,ViewerQuery=4;
    private static Dictionary<string,int> Masks(string? serviceSid,IEnumerable<string> approved)
    {
        var map=new Dictionary<string,int>(StringComparer.Ordinal){{"S-1-5-18",Control},{"S-1-5-32-544",Control}};
        if(serviceSid is not null)
        {
            var sid=new SecurityIdentifier(serviceSid);
            if(sid.Value!=serviceSid||!serviceSid.StartsWith("S-1-5-80-",StringComparison.Ordinal))
                throw new ArgumentException("SCM_SERVICE_SID");
            map.Add(serviceSid,ServiceQuery);
        }
        foreach(string sid in approved)
        {
            if(serviceSid is null||map.Count>=35||!map.TryAdd(LocalManagerPipePolicy.Account(sid).Value,ViewerQuery))
                throw new ArgumentException("SCM_MANAGER_SID");
        }
        return map;
    }
    public static RawSecurityDescriptor Build(string? serviceSid,IEnumerable<string> approved)
    {
        var masks=Masks(serviceSid,approved);
        var acl=new RawAcl(2,masks.Count);
        foreach(var item in masks)
            acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,item.Value,new SecurityIdentifier(item.Key),false,null));
        return new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent|ControlFlags.DiscretionaryAclProtected,null,null,null,acl);
    }
    public static bool Matches(RawSecurityDescriptor descriptor,string? serviceSid,IEnumerable<string> approved)
    {
        var masks=Masks(serviceSid,approved);
        if((descriptor.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||descriptor.DiscretionaryAcl is not RawAcl acl||acl.Count!=masks.Count)return false;
        foreach(GenericAce raw in acl)
            if(raw is not CommonAce ace||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||ace.AceFlags!=AceFlags.None||
                !masks.Remove(ace.SecurityIdentifier.Value,out int mask)||ace.AccessMask!=mask)return false;
        return masks.Count==0;
    }
    public static string Digest(RawSecurityDescriptor descriptor)
    {
        var acl=descriptor.DiscretionaryAcl??throw new ArgumentException("SCM_ACL_MISSING");
        byte[] bytes=new byte[acl.BinaryLength];acl.GetBinaryForm(bytes,0);
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));
    }
}
