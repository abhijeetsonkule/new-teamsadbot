using System.Collections.ObjectModel;
using System.Runtime.Versioning;

namespace TeamsADBot.Core.Management;

// This snapshot is a typed contract, not a persistent authority. Only a trusted
// protected record reader may supply the current approved snapshot to callers.
[SupportedOSPlatform("windows")]
public sealed class LocalManagerRoleSnapshot
{
    public string ServiceSid {get;}
    public long Revision {get;}
    public IReadOnlyDictionary<string,LocalManagerRole> Grants {get;}

    public LocalManagerRoleSnapshot(string serviceSid,long revision,IEnumerable<LocalManagerGrant> grants)
    {
        ArgumentNullException.ThrowIfNull(grants);
        if(revision<1)throw new ArgumentException("LOCAL_ROLE_REVISION_INVALID");
        ServiceSid=LocalManagerPipePolicy.Account(serviceSid).Value;
        Revision=revision;
        var map=new Dictionary<string,LocalManagerRole>(StringComparer.Ordinal);
        foreach(var grant in grants)
        {
            if(grant is null||grant.Sid==ServiceSid||grant.Role is not (LocalManagerRole.Viewer or LocalManagerRole.Administrator)||
                map.Count>=32||!map.TryAdd(LocalManagerPipePolicy.Account(grant.Sid).Value,grant.Role))
                throw new ArgumentException("LOCAL_ROLE_GRANT_INVALID");
        }
        // Empty is a valid revoked/disabled state, not an open pipe policy.
        Grants=new ReadOnlyDictionary<string,LocalManagerRole>(map);
    }
    public LocalManagerRole? RoleFor(string sid)=>Grants.TryGetValue(sid,out var role)?role:null;
    public bool SameAs(LocalManagerRoleSnapshot? other)=>other is not null&&
        Revision==other.Revision&&ServiceSid==other.ServiceSid&&Grants.Count==other.Grants.Count&&
        Grants.All(g=>other.RoleFor(g.Key)==g.Value);

    public LocalManagerPipePolicy CreatePipePolicy()=>new(ServiceSid,Grants.Select(g=>new LocalManagerGrant(g.Key,g.Value)));

    // Any policy revision/content change invalidates the existing ACL/session
    // snapshot. A new connection must use the newly verified policy.
    public LocalManagerRole? ResolveCurrent(string sid,Func<LocalManagerRoleSnapshot?> readCurrent)
    {
        ArgumentNullException.ThrowIfNull(readCurrent);
        try{return SameAs(readCurrent())?RoleFor(sid):null;}
        catch{return null;}
    }
}

public enum LocalRoleChangeReason { Onboarding=1, RoleReview=2, Revocation=3, IncidentResponse=4 }
public sealed record LocalRoleChangeRequest(long ExpectedRevision,string TargetSid,LocalManagerRole? NewRole,
    LocalRoleChangeReason Reason,Guid ApprovalReference);
public sealed record LocalRoleChangeDetails(Guid ApprovalReference,string ActorSid,string TargetSid,long OldRevision,
    long ProposedRevision,LocalManagerRole? OldRole,LocalManagerRole? NewRole,LocalRoleChangeReason Reason);
[SupportedOSPlatform("windows")]
public sealed record LocalRoleChangeProposal(LocalRoleChangeDetails Details,LocalManagerRoleSnapshot ProposedSnapshot);

[SupportedOSPlatform("windows")]
public static class LocalManagerRoleChanges
{
    // This API prepares a candidate; it cannot change a live role. Approval
    // callback must independently match the entire typed change and be current.
    public static LocalRoleChangeProposal Propose(LocalRoleChangeRequest request,
        Func<LocalManagerRoleSnapshot?> readCurrent,Func<LocalManagerPeer?> currentPeer,
        Func<LocalRoleChangeDetails,bool> approvedChange)
    {
        ArgumentNullException.ThrowIfNull(request);ArgumentNullException.ThrowIfNull(readCurrent);
        ArgumentNullException.ThrowIfNull(currentPeer);ArgumentNullException.ThrowIfNull(approvedChange);
        var snapshot=readCurrent()??throw new UnauthorizedAccessException("LOCAL_ROLE_POLICY_UNAVAILABLE");
        var actor=currentPeer();
        if(actor is null||!actor.Elevated||snapshot.RoleFor(actor.Sid)!=LocalManagerRole.Administrator)
            throw new UnauthorizedAccessException("LOCAL_ROLE_ADMIN_REQUIRED");
        if(request.ExpectedRevision!=snapshot.Revision||snapshot.Revision==long.MaxValue||
            request.ApprovalReference==Guid.Empty||!Enum.IsDefined(request.Reason)||
            request.NewRole is not (null or LocalManagerRole.Viewer or LocalManagerRole.Administrator))
            throw new ArgumentException("LOCAL_ROLE_CHANGE_INVALID");
        string target=LocalManagerPipePolicy.Account(request.TargetSid).Value;
        var old=snapshot.RoleFor(target);
        if(target==snapshot.ServiceSid||old==request.NewRole)
            throw new ArgumentException("LOCAL_ROLE_CHANGE_INVALID");
        var details=new LocalRoleChangeDetails(request.ApprovalReference,actor.Sid,target,snapshot.Revision,
            snapshot.Revision+1,old,request.NewRole,request.Reason);
        var next=snapshot.Grants.Where(g=>g.Key!=target).Select(g=>new LocalManagerGrant(g.Key,g.Value)).ToList();
        if(request.NewRole is { } role)next.Add(new(target,role));
        var candidate=new LocalManagerRoleSnapshot(snapshot.ServiceSid,details.ProposedRevision,next);
        if(!approvedChange(details)||!snapshot.SameAs(readCurrent())||currentPeer()!=actor)
            throw new UnauthorizedAccessException("LOCAL_ROLE_CHANGE_APPROVAL_REQUIRED");
        return new(details,candidate);
    }
}
