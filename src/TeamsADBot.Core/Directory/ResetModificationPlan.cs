using TeamsADBot.Core.Audit;

namespace TeamsADBot.Core.Directory;

// Trusted server-side evidence; never deserialize from a Teams card or HTTP body.
// P3 must construct it from current OIDC identity, POST claim and protected approvals.
public sealed record ResetDispatchEvidence(string OperationId,Guid TenantId,Guid ActorId,
    long ConfigRevision,bool BrowserPostClaimed,bool HandoverReady,bool ResetDelegationApproved,
    bool AutoUnlockApproved,bool ForceChangeApproved,bool AtomicBatchProven)
{
    public bool Matches(string id,OperationBinding b)=>
        b.Action==MutationKind.ResetPassword&&OperationId==id&&TenantId==b.TenantId&&
        ActorId==b.ActorId&&ConfigRevision==b.ConfigRevision&&BrowserPostClaimed&&
        HandoverReady&&ResetDelegationApproved;
}

public sealed record ResetModificationPlan(bool WriteUnlock,bool WriteForceChange)
{
    public static ResetModificationPlan? Create(string id,OperationBinding binding,
        DirectoryAccount before,ResetDispatchEvidence evidence,EffectivePasswordPolicy? policy,
        int passwordLength,DateTimeOffset now)
    {
        if(!evidence.Matches(id,binding)||before.ObjectId!=binding.TargetId||
            !string.Equals(before.Sid,binding.TargetSid,StringComparison.OrdinalIgnoreCase)||
            !string.Equals(before.DcFqdn,binding.DcFqdn,StringComparison.OrdinalIgnoreCase)||
            !before.ClassificationComplete||!before.ApprovedEmployeeOu||before.ProtectedMembership||
            policy is null||!policy.AllowsLength(passwordLength))return null;
        var state=AccountStatus.From(before,now);
        if(!state.Complete||state.Disabled!=false||state.Expired!=false||
            (binding.AutoUnlock&&!evidence.AutoUnlockApproved)||
            (binding.ForceChange&&!evidence.ForceChangeApproved))return null;
        bool unlock=binding.AutoUnlock&&state.Locked==true;
        if((unlock||binding.ForceChange)&&!evidence.AtomicBatchProven)return null;
        return new(unlock,binding.ForceChange);
    }

    // Verification is evidence of metadata only, not a login or password test.
    public bool IsVerified(DirectoryAccount before,DirectoryAccount? after,DateTimeOffset now)
    {
        if(after is null||after.ObjectId!=before.ObjectId||
            !string.Equals(after.Sid,before.Sid,StringComparison.OrdinalIgnoreCase)||
            !string.Equals(after.DcFqdn,before.DcFqdn,StringComparison.OrdinalIgnoreCase))return false;
        var state=AccountStatus.From(after,now);
        if(!state.Complete||state.Disabled!=false||state.Expired!=false)return false;
        bool password=WriteForceChange?after.PasswordLastSet==0&&state.ForceChange==true:
            before.PasswordLastSet is >=0&&after.PasswordLastSet is >0&&
            after.PasswordLastSet>before.PasswordLastSet&&state.LastPasswordSetUtc is not null;
        return password&&(!WriteUnlock||(after.LockoutTime==0&&state.Locked==false));
    }
}
