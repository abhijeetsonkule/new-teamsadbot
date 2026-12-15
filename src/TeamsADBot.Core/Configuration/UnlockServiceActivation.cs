using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.Core.Configuration;

public enum UnlockServiceState { Disabled,AwaitingAdministrator,Active,Revoked,RecoveryRequired }
public sealed record UnlockServiceChallenge(Guid ChallengeId,UnlockActivationBinding Binding,DateTimeOffset ExpiresUtc);

// One instance per running service process. No persistence or restoration of
// the instance/challenge. Only a trusted local administrator IPC handler may
// issue/acknowledge the challenge; public HTTP must never call these methods.
// No write authority without explicit acknowledgement and continuous proof.
public sealed class UnlockServiceActivation
{
    private readonly object sync=new();
    private readonly Guid serviceInstance=Guid.NewGuid();
    private readonly OperationLedger ledger;
    private readonly UnlockActivationMarker marker;
    private readonly TimeProvider clock;
    private readonly Func<UnlockPilotPolicy,bool> currentScope;
    private UnlockServiceState state=UnlockServiceState.Disabled;
    private UnlockServiceChallenge? challenge;
    private UnlockPilotPolicy? policy;
    private string? appliedReceipt;
    public UnlockServiceActivation(OperationLedger ledger,UnlockActivationMarker marker,
        TimeProvider clock,Func<UnlockPilotPolicy,bool> currentScope)
    {
        this.ledger=ledger;this.marker=marker;this.clock=clock;this.currentScope=currentScope;
        // No auto-recovery/adoption of a released, missing, or corrupt marker.
        // Only separately authorized local STOP maintenance can repair this;
        // this process never enables even if the marker later changes.
        if(!marker.ConfirmStopped())state=UnlockServiceState.RecoveryRequired;
    }
    public UnlockServiceState State {get {lock(sync)return state;}}
    private bool Scope(UnlockPilotPolicy p)
    {
        var now=clock.GetUtcNow();
        return now>=p.IssuedUtc&&now<p.ExpiresUtc&&currentScope(p);
    }
    public UnlockServiceChallenge? TryIssue(UnlockPilotPolicy approved,Func<bool> currentLocalAdministrator)
    {
        lock(sync)
        {
            if(state!=UnlockServiceState.Disabled)return null;
            try
            {
                if(!currentLocalAdministrator())return null;
                if(!marker.ConfirmStopped()){state=UnlockServiceState.RecoveryRequired;return null;}
                if(!Scope(approved)||!currentLocalAdministrator())return null;
                var deadline=clock.GetUtcNow().AddMinutes(2);
                if(deadline>approved.ExpiresUtc)deadline=approved.ExpiresUtc;
                challenge=new(Guid.NewGuid(),approved.BindActivation(serviceInstance),deadline);
                policy=approved;state=UnlockServiceState.AwaitingAdministrator;return challenge;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=UnlockServiceState.Revoked;return null;}
        }
    }
    // A manager response is not authority. Verify the exact service-generated
    // challenge, exact applied receipt and protected marker after the admin
    // transaction. An invalid authenticated attempt consumes the challenge.
    public bool Acknowledge(UnlockServiceChallenge response,string receipt,Func<bool> currentLocalAdministrator)
    {
        lock(sync)
        {
            if(state!=UnlockServiceState.AwaitingAdministrator)return false;
            try
            {
                if(!currentLocalAdministrator())return false;
                if(!Guid.TryParseExact(receipt,"N",out var receiptId)||receiptId==Guid.Empty||
                    response!=challenge||policy is null||clock.GetUtcNow()>=response.ExpiresUtc||
                    !Scope(policy)||!marker.ConfirmReleased()||
                    !ledger.IsCurrentUnlockActivation(response.Binding,clock.GetUtcNow(),receipt)||
                    !currentLocalAdministrator()||!Scope(policy)||!marker.ConfirmReleased())
                {state=UnlockServiceState.Revoked;return false;}
                appliedReceipt=receipt;state=UnlockServiceState.Active;return true;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=UnlockServiceState.Revoked;return false;}
        }
    }
    // Never read a released marker as an acknowledgement. Poll while waiting
    // to enforce the deadline; do not latch the expected STOP during prepare.
    // A failure after activation is sticky for the lifetime of this process.
    public TeamsRuntimePolicy? Current()
    {
        lock(sync)
        {
            try
            {
                if(state==UnlockServiceState.AwaitingAdministrator)
                {
                    if(challenge is null||policy is null||clock.GetUtcNow()>=challenge.ExpiresUtc||!Scope(policy))
                        state=UnlockServiceState.Revoked;
                    return null;
                }
                if(state!=UnlockServiceState.Active||policy is null||challenge is null||appliedReceipt is null)return null;
                if(!Scope(policy)||!marker.ConfirmReleased()||
                    !ledger.IsCurrentUnlockActivation(challenge.Binding,clock.GetUtcNow(),appliedReceipt)||
                    !Scope(policy)||!marker.ConfirmReleased())
                {state=UnlockServiceState.Revoked;return null;}
                var binding=challenge.Binding;
                var runtime=policy.Compose(new(binding.ApprovalSha256,binding.RuntimePackageSha256,binding.TunnelApprovalSha256,
                    binding.Revision,true,true,false),clock.GetUtcNow());
                if(runtime is null)state=UnlockServiceState.Revoked;
                return runtime;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=UnlockServiceState.Revoked;return null;}
        }
    }
    // Service-side deny only; the administrator-owned STOP marker is never
    // modified by this service object. No in-process reset/rearm API.
    public void Revoke(){lock(sync)state=UnlockServiceState.Revoked;}
}
