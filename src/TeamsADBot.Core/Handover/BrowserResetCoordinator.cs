using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.Core.Handover;

// Synthetic/approved adapter boundary; no live session factory registered.
// A native implementation must keep the same DC and claim native dispatch
// exactly once immediately before its single LDAP send.
public interface IBrowserResetSession : IDisposable
{
    DirectoryAccount? ReadById(Guid id);
    EffectivePasswordPolicy? ReadPolicy(DirectoryAccount target);
    DispatchResult Reset(DirectoryAccount target,ReadOnlySpan<char> password,
        ResetModificationPlan plan,Func<ResetDispatchEvidence> currentEvidence);
}

public sealed record BrowserRuntimePolicy(Guid TenantId,long Revision,IReadOnlyList<EngineerRecord> Engineers,
    BrowserResetApproval Approval,TargetPolicy TargetPolicy,Func<EngineerRecord,OperatorIdentity> ResolveOperator,
    int PasswordLength);

public sealed record BrowserResetPreview(string Username,DateTimeOffset ExpiresUtc,bool AutoUnlockAllowed,bool ForceChangeAllowed);

public enum BrowserResetResult { Denied, Blocked, Failed, Unverified, Unknown, VerifiedResponseSent, VerifiedDeliveryUnknown }

// Response sink is supplied by trusted HTTP handler, never by submitted input.
// It may consume the buffer during this call only. No retrieval API or
// credential-bearing result. No production registration in this checkpoint.
public sealed class BrowserResetCoordinator(OperationLedger ledger,Func<BrowserRuntimePolicy> current,
    Func<string,OperationBinding,IBrowserResetSession> open,TimeProvider clock)
{
    private bool Authorize(BrowserIdentity identity,long revision,out BrowserRuntimePolicy policy,out OperatorIdentity? actor)
    {
        policy=current();actor=null;
        if(policy.Revision!=revision||!BrowserResetAuthorization.Allows(identity,policy.TenantId,revision,
            policy.Engineers,policy.Approval,clock.GetUtcNow()))return false;
        var e=policy.Engineers.Single(x=>x.TenantId==identity.TenantId&&x.ActorOid==identity.ActorOid);
        actor=policy.ResolveOperator(e);return actor.Authorized;
    }

    private static bool SameTarget(DirectoryAccount? a,OperationBinding b)=>a is not null&&a.ObjectId==b.TargetId&&
        string.Equals(a.Sid,b.TargetSid,StringComparison.OrdinalIgnoreCase)&&
        string.Equals(a.DcFqdn,b.DcFqdn,StringComparison.OrdinalIgnoreCase);

    // Read-only GET preview. No claim, generated password or mutation.
    public BrowserResetPreview? Preview(string id,BrowserIdentity identity)
    {
        try
        {
            long revision=current().Revision;
            if(!Authorize(identity,revision,out var policy,out var actor)||actor is null)return null;
            var owned=ledger.ReadBrowserReset(id,identity,revision,clock.GetUtcNow());
            if(owned is null||owned.State!="AWAITING_CONFIRMATION"||owned.ExpiresUtc<=clock.GetUtcNow()||owned.Initial is null)return null;
            using var session=open(id,owned.Binding);
            var target=session.ReadById(owned.Binding.TargetId);
            if(!SameTarget(target,owned.Binding)||target is null||
                !TargetGuard.Allows(target,actor,policy.TargetPolicy,DirectoryAction.Reset,clock.GetUtcNow()))return null;
            var observed=AuditStatusSnapshot.From(target,clock.GetUtcNow());
            if((owned.Initial with{ObservedUtc=observed.ObservedUtc})!=observed||
                session.ReadPolicy(target)?.AllowsLength(policy.PasswordLength)!=true)return null;
            return new(target.SamAccountName,owned.ExpiresUtc,policy.Approval.AutoUnlockApproved&&policy.Approval.AtomicBatchProven,
                policy.Approval.ForceChangeApproved&&policy.Approval.AtomicBatchProven);
        }
        catch{return null;}
    }

    public async Task<BrowserResetResult> ExecuteAsync(string id,BrowserIdentity identity,bool antiforgeryValidated,
        bool autoUnlock,bool forceChange,Func<ReadOnlyMemory<char>,CancellationToken,Task> sendOnce,
        CancellationToken cancellationToken=default)
    {
        OperationBinding? binding=null;
        bool executing=false,terminal=false;
        char[]? password=null;
        try
        {
            if(!antiforgeryValidated||cancellationToken.IsCancellationRequested)return BrowserResetResult.Denied;
            long revision=current().Revision;
            if(!Authorize(identity,revision,out var policy,out var actor))return BrowserResetResult.Denied;
            var owned=ledger.ReadBrowserReset(id,identity,revision,clock.GetUtcNow());
            if(owned is null||owned.State!="AWAITING_CONFIRMATION"||owned.ExpiresUtc<=clock.GetUtcNow()||owned.Initial is null)
                return BrowserResetResult.Denied;
            binding=ledger.ClaimBrowserReset(id,owned.Binding,identity,policy.Approval,true,autoUnlock,forceChange,clock.GetUtcNow());
            if(binding is null)return BrowserResetResult.Denied;
            var b=binding;
            ResetDispatchEvidence Evidence()
            {
                bool approved=Authorize(identity,revision,out var p,out _)&&!cancellationToken.IsCancellationRequested;
                return new(id,b.TenantId,b.ActorId,revision,true,approved&&p.Approval.ProviderApproved,
                    approved&&p.Approval.DelegationApproved,p.Approval.AutoUnlockApproved,
                    p.Approval.ForceChangeApproved,p.Approval.AtomicBatchProven);
            }
            BrowserResetResult BlockBeforeIntent()
            {
                if(ledger.FinishWithoutDispatch(id,b,false,clock.GetUtcNow()))
                    ledger.RecordHandover(id,b,HandoverDisposition.Failed,clock.GetUtcNow());
                return BrowserResetResult.Blocked;
            }
            using var session=open(id,b);
            var before=session.ReadById(b.TargetId);
            if(!SameTarget(before,b)||before is null||actor is null||
                !TargetGuard.Allows(before,actor,policy.TargetPolicy,DirectoryAction.Reset,clock.GetUtcNow()))
                return BlockBeforeIntent();
            var initial=AuditStatusSnapshot.From(before,clock.GetUtcNow());
            if((owned.Initial with{ObservedUtc=initial.ObservedUtc})!=initial)return BlockBeforeIntent();
            var effective=session.ReadPolicy(before);
            var plan=ResetModificationPlan.Create(id,b,before,Evidence(),effective,policy.PasswordLength,clock.GetUtcNow());
            if(plan is null||effective is null||cancellationToken.IsCancellationRequested)return BlockBeforeIntent();
            if(!ledger.BeginExecution(id,b,clock.GetUtcNow(),initial))return BlockBeforeIntent();
            executing=true;
            // Recheck current policy, target and effective password policy after
            // committed intent; no automatic replay even if this process exits.
            var fresh=session.ReadById(b.TargetId);
            if(!Authorize(identity,revision,out var latest,out var latestActor)||latestActor is null||
                !SameTarget(fresh,b)||fresh is null||fresh!=before||
                !TargetGuard.Allows(fresh,latestActor,latest.TargetPolicy,DirectoryAction.Reset,clock.GetUtcNow())||
                latest.PasswordLength!=policy.PasswordLength||cancellationToken.IsCancellationRequested)
            {
                terminal=ledger.Complete(id,MutationOutcome.Blocked,clock.GetUtcNow());
                if(terminal)ledger.RecordHandover(id,b,HandoverDisposition.Failed,clock.GetUtcNow());
                return BrowserResetResult.Blocked;
            }
            var latestPolicy=session.ReadPolicy(fresh);
            var finalPlan=ResetModificationPlan.Create(id,b,fresh,Evidence(),latestPolicy,latest.PasswordLength,clock.GetUtcNow());
            if(finalPlan is null||latestPolicy is null||finalPlan!=plan||!ledger.HasExecutingIntent(id,b,clock.GetUtcNow()))
            {
                terminal=ledger.Complete(id,MutationOutcome.Blocked,clock.GetUtcNow());
                if(terminal)ledger.RecordHandover(id,b,HandoverDisposition.Failed,clock.GetUtcNow());
                return BrowserResetResult.Blocked;
            }
            password=PasswordGenerator.Generate(latest.PasswordLength,latestPolicy.MinimumLength,fresh.SamAccountName);
            if(cancellationToken.IsCancellationRequested||!Evidence().Matches(id,b))
            {
                terminal=ledger.Complete(id,MutationOutcome.Blocked,clock.GetUtcNow());
                if(terminal)ledger.RecordHandover(id,b,HandoverDisposition.Failed,clock.GetUtcNow());
                return BrowserResetResult.Blocked;
            }
            DispatchResult dispatch;
            try{dispatch=session.Reset(fresh,password,finalPlan,Evidence);}
            catch{dispatch=DispatchResult.Unknown;}
            // After dispatch, cancellation cannot skip durable outcome recording.
            MutationOutcome outcome;
            AuditStatusSnapshot? post=null;
            if(dispatch==DispatchResult.Accepted)
            {
                DirectoryAccount? after=null;
                try{after=session.ReadById(b.TargetId);}catch{/* readback unavailable */}
                if(SameTarget(after,b))post=AuditStatusSnapshot.From(after!,clock.GetUtcNow());
                outcome=finalPlan.IsVerified(fresh,after,clock.GetUtcNow())?MutationOutcome.SuccessVerified:MutationOutcome.SuccessUnverified;
            }
            else outcome=dispatch==DispatchResult.Rejected?MutationOutcome.Failed:MutationOutcome.OutcomeUnknown;
            terminal=ledger.Complete(id,outcome,clock.GetUtcNow(),post);
            if(!terminal)return BrowserResetResult.Unknown;
            if(outcome!=MutationOutcome.SuccessVerified)
            {
                ledger.RecordHandover(id,b,outcome==MutationOutcome.Failed?HandoverDisposition.Failed:HandoverDisposition.Unknown,clock.GetUtcNow());
                return outcome switch{MutationOutcome.Failed=>BrowserResetResult.Failed,
                    MutationOutcome.SuccessUnverified=>BrowserResetResult.Unverified,_=>BrowserResetResult.Unknown};
            }
            // Exactly one response in the original execution, only after the
            // verified outcome was committed and current authorization rechecked.
            if(cancellationToken.IsCancellationRequested||!Authorize(identity,revision,out _,out _))
            {
                ledger.RecordHandover(id,b,HandoverDisposition.Expired,clock.GetUtcNow());
                return BrowserResetResult.VerifiedDeliveryUnknown;
            }
            try
            {
                await sendOnce(password.AsMemory(),cancellationToken).ConfigureAwait(false);
                return ledger.RecordHandover(id,b,HandoverDisposition.ResponseSent,clock.GetUtcNow())
                    ?BrowserResetResult.VerifiedResponseSent:BrowserResetResult.VerifiedDeliveryUnknown;
            }
            catch
            {
                try{ledger.RecordHandover(id,b,HandoverDisposition.Unknown,clock.GetUtcNow());}catch{/* startup reconciliation */}
                return BrowserResetResult.VerifiedDeliveryUnknown;
            }
        }
        catch
        {
            // Fail closed. If audit itself is unavailable, preserve durable
            // EXECUTING for startup reconciliation. Never retry a mutation.
            if(binding is not null)
            {
                try
                {
                    if(executing&&!terminal)ledger.Complete(id,MutationOutcome.OutcomeUnknown,clock.GetUtcNow());
                    else if(!executing)ledger.FinishWithoutDispatch(id,binding,false,clock.GetUtcNow());
                    ledger.RecordHandover(id,binding,HandoverDisposition.Unknown,clock.GetUtcNow());
                }
                catch{/* audit unavailable */}
            }
            return executing?BrowserResetResult.Unknown:BrowserResetResult.Blocked;
        }
        finally{if(password is not null)Array.Clear(password);}
    }
}
