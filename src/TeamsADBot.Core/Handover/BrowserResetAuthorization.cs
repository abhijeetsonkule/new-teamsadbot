using TeamsADBot.Core.Teams;

namespace TeamsADBot.Core.Handover;

// Server-created from the separate authenticated browser scheme only.
// Never construct from submitted fields or from a channel service JWT.
public sealed record BrowserIdentity(bool Authenticated,Guid TenantId,Guid ActorOid,DateTimeOffset ExpiresUtc);
public sealed record BrowserResetApproval(bool Enabled,bool ProviderApproved,bool DelegationApproved,
    bool AutoUnlockApproved,bool ForceChangeApproved,bool AtomicBatchProven);

public static class BrowserResetAuthorization
{
    public static bool Allows(BrowserIdentity identity,Guid expectedTenant,long revision,
        IEnumerable<EngineerRecord> inventory,BrowserResetApproval approval,DateTimeOffset now)
    {
        if(!identity.Authenticated||identity.TenantId==Guid.Empty||identity.TenantId!=expectedTenant||
            identity.ActorOid==Guid.Empty||identity.ExpiresUtc<=now||revision<1||
            !approval.Enabled||!approval.ProviderApproved||!approval.DelegationApproved)return false;
        var matches=inventory.Where(e=>e.TenantId==expectedTenant&&e.ActorOid==identity.ActorOid).Take(2).ToArray();
        return matches.Length==1&&matches[0].ConfigurationRevision==revision&&
            EngineerAuthorization.Allows(matches[0],CommandKind.Reset);
    }
}
