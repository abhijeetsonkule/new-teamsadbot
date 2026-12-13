using System.Collections.ObjectModel;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Management;

public sealed record LocalManagerGrant(string Sid,LocalManagerRole Role);

// An independently approved immutable SID snapshot; not a role store, and
// never built from a pipe request. Current policy is rechecked separately.
[SupportedOSPlatform("windows")]
public sealed class LocalManagerPipePolicy
{
    public const string PipeName="TeamsADBot.Manager.v1";
    public const int ClientAccess=0x0012019B; // read/write individual rights, NO create-instance (0x4)
    public const int ServerAccess=0x001F019F;
    public const uint OpenMode=0x40080003; // OVERLAPPED | FIRST_PIPE_INSTANCE | DUPLEX
    public const uint PipeMode=0x00000008; // BYTE | WAIT | REJECT_REMOTE_CLIENTS
    public string ServiceSid {get;}
    private readonly IReadOnlyDictionary<string,LocalManagerRole> grants;
    public IReadOnlyDictionary<string,LocalManagerRole> Grants=>grants;

    internal static SecurityIdentifier Account(string sid)
    {
        if(string.IsNullOrEmpty(sid)||sid.Length>184||!sid.StartsWith("S-1-5-21-",StringComparison.Ordinal))
            throw new ArgumentException("LOCAL_MANAGER_SID_INVALID");
        var segments=sid.Split('-');
        if(segments.Length!=8||segments.Skip(4).Any(x=>!uint.TryParse(x,NumberStyles.None,CultureInfo.InvariantCulture,out var n)||
            n.ToString(CultureInfo.InvariantCulture)!=x))
            throw new ArgumentException("LOCAL_MANAGER_SID_INVALID");
        var parsed=new SecurityIdentifier(sid);
        if(!parsed.IsAccountSid()||parsed.Value!=sid)throw new ArgumentException("LOCAL_MANAGER_SID_INVALID");
        return parsed;
    }

    public LocalManagerPipePolicy(string serviceSid,IEnumerable<LocalManagerGrant> approved)
    {
        ArgumentNullException.ThrowIfNull(approved);
        ServiceSid=Account(serviceSid).Value;
        var map=new Dictionary<string,LocalManagerRole>(StringComparer.Ordinal);
        foreach(var grant in approved)
        {
            if(grant is null||grant.Sid==ServiceSid||grant.Role is not (LocalManagerRole.Viewer or LocalManagerRole.Administrator)||
                map.Count>=32||!map.TryAdd(Account(grant.Sid).Value,grant.Role))
                throw new ArgumentException("LOCAL_MANAGER_GRANT_INVALID");
        }
        if(map.Count==0)throw new ArgumentException("LOCAL_MANAGER_GRANT_EMPTY");
        grants=new ReadOnlyDictionary<string,LocalManagerRole>(map);
    }
    public LocalManagerRole? RoleFor(string sid)=>grants.TryGetValue(sid,out var role)?role:null;

    private Dictionary<string,int> ExpectedMasks()
    {
        var masks=new Dictionary<string,int>(StringComparer.Ordinal)
        {
            [ServiceSid]=ServerAccess,
            [new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null).Value]=ServerAccess
        };
        foreach(var grant in grants)masks.Add(grant.Key,ClientAccess);
        return masks;
    }

    public RawSecurityDescriptor BuildDescriptor()
    {
        var masks=ExpectedMasks();
        var dacl=new RawAcl(2,masks.Count);
        foreach(var entry in masks)
            dacl.InsertAce(dacl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,entry.Value,
                new SecurityIdentifier(entry.Key),false,null));
        return new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent|ControlFlags.DiscretionaryAclProtected,
            new SecurityIdentifier(ServiceSid),null,null,dacl);
    }

    public bool Matches(RawSecurityDescriptor descriptor)
    {
        var expected=ExpectedMasks();
        if(descriptor.Owner?.Value!=ServiceSid||
            (descriptor.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            (descriptor.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||
            descriptor.DiscretionaryAcl is not RawAcl acl||acl.Count!=expected.Count)return false;
        foreach(GenericAce item in acl)
            if(item is not CommonAce ace||ace.IsCallback||ace.AceFlags!=AceFlags.None||
                ace.AceQualifier!=AceQualifier.AccessAllowed||
                !expected.Remove(ace.SecurityIdentifier.Value,out int mask)||ace.AccessMask!=mask)return false;
        return expected.Count==0;
    }
}
