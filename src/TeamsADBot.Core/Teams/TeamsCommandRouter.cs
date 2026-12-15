using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.Core.Teams;

public enum TeamsReplyKind { Denied, Invalid, Busy, Help, Status, UnlockConfirmation, ResetInitiated, Outcome }
public sealed record TeamsReply(TeamsReplyKind Kind,string? Reference=null,string? Username=null,
    AccountStatus? Status=null,string? Outcome=null,DateTimeOffset? ObservedUtc=null,DateTimeOffset? ExpiresUtc=null,
    EngineerPermissions Permissions=EngineerPermissions.None,Uri? ResetOrigin=null,string? HandoverStatus=null);

// Fixture-stage router. Only trusted local inventory, mapping, policy and
// synthetic directory sessions are supplied. No production host registration.
public sealed record TeamsRuntimePolicy(Guid TenantId,long Revision,IReadOnlyList<EngineerRecord> Engineers,
    TargetPolicy TargetPolicy,Func<EngineerRecord,OperatorIdentity> ResolveOperator,
    bool StatusEnabled,bool ResetInitiationEnabled,Uri? ApprovedResetOrigin=null);

public sealed class TeamsCommandRouter(OperationLedger ledger,IDirectoryReader reader,
    IDirectoryMutationSession session,Func<TeamsRuntimePolicy> current,TimeProvider clock,
    Func<string,OperationBinding,Func<(OperatorIdentity Actor,TargetPolicy Policy,bool Approved)>,IUnlockMutationSession>? unlockSessionFactory=null)
{
    private static TeamsReply Denied()=>new(TeamsReplyKind.Denied);
    private static TeamsReply Busy()=>new(TeamsReplyKind.Busy);
    private static DirectoryAction DirectoryKind(CommandKind kind)=>kind switch
    {CommandKind.Status=>DirectoryAction.Status,CommandKind.Unlock=>DirectoryAction.Unlock,_=>DirectoryAction.Reset};

    public async Task<TeamsReply> HandleAsync(AuthenticatedTeamsContext context,string? text,bool attachments=false,
        CancellationToken ct=default)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            var p=current();var engineer=EngineerAuthorization.Resolve(context,p.TenantId,p.Engineers,p.Revision);
            if(engineer is null)return Denied();
            var command=TeamsCommandParser.Parse(text,attachments);
            if(command is null)return new(TeamsReplyKind.Invalid);
            if(!EngineerAuthorization.Allows(engineer,command.Kind))return Denied();
            var now=clock.GetUtcNow();
            if(command.Kind==CommandKind.Help||command.Kind==CommandKind.Status)
            {
                if(command.Kind==CommandKind.Status&&!p.StatusEnabled)return Denied();
                string? id=ledger.BeginTeamsRead(context.TenantId,context.ActorOid,context.ConversationId,
                    context.ActivityId,p.Revision,command.Kind==CommandKind.Help,now);
                if(id is null)return Busy();
                if(command.Kind==CommandKind.Help)
                {
                    ledger.FinishTeamsRead(id,true,now);
                    return new(TeamsReplyKind.Help,id,Permissions:engineer.Permissions);
                }
                var a=await reader.FindExactAsync(command.Target!,ct).ConfigureAwait(false);
                var latest=current();
                var refreshed=EngineerAuthorization.Resolve(context,latest.TenantId,latest.Engineers,latest.Revision);
                bool allowed=a is not null&&latest.Revision==p.Revision&&latest.StatusEnabled&&refreshed is not null&&
                    EngineerAuthorization.Allows(refreshed,CommandKind.Status)&&TargetGuard.Allows(a,latest.ResolveOperator(refreshed),
                        latest.TargetPolicy,DirectoryAction.Status,clock.GetUtcNow());
                ledger.FinishTeamsRead(id,allowed,clock.GetUtcNow(),allowed?AuditStatusSnapshot.From(a!,clock.GetUtcNow()):null);
                return allowed?new(TeamsReplyKind.Status,id,a!.SamAccountName,AccountStatus.From(a,clock.GetUtcNow()),ObservedUtc:clock.GetUtcNow()):Denied();
            }
            if(command.Kind==CommandKind.Reset&&(!p.ResetInitiationEnabled||!TeamsReplyRenderer.IsApprovedOrigin(p.ApprovedResetOrigin)))return Denied();
            var target=await reader.FindExactAsync(command.Target!,ct).ConfigureAwait(false);
            if(target is null||!TargetGuard.Allows(target,p.ResolveOperator(engineer),p.TargetPolicy,DirectoryKind(command.Kind),clock.GetUtcNow()))return Denied();
            // Authorization may have changed while the directory lookup was in flight.
            var latestMutation=current();var verifiedMutation=EngineerAuthorization.Resolve(context,latestMutation.TenantId,latestMutation.Engineers,latestMutation.Revision);
            if(latestMutation.Revision!=p.Revision||verifiedMutation is null||!EngineerAuthorization.Allows(verifiedMutation,command.Kind)||
                !TargetGuard.Allows(target,latestMutation.ResolveOperator(verifiedMutation),latestMutation.TargetPolicy,DirectoryKind(command.Kind),clock.GetUtcNow())||
                (command.Kind==CommandKind.Reset&&(!latestMutation.ResetInitiationEnabled||latestMutation.ApprovedResetOrigin!=p.ApprovedResetOrigin)))return Denied();
            // No mutation during initiation. Flags stay default until browser workflow.
            var binding=new OperationBinding(context.TenantId,context.ActorOid,context.ConversationId,target.ObjectId,target.Sid,target.DcFqdn,
                p.Revision,command.Kind==CommandKind.Unlock?MutationKind.Unlock:MutationKind.ResetPassword);
            var op=ledger.CreateConfirmation(binding,context.ActivityId,clock.GetUtcNow(),AuditStatusSnapshot.From(target,clock.GetUtcNow()));
            if(op is null)return Busy();
            var owned=ledger.ReadOwnedConfirmation(op,context.TenantId,context.ActorOid,context.ConversationId,p.Revision);
            if(owned is null)return Denied();
            if(owned.State!="AWAITING_CONFIRMATION")return new(TeamsReplyKind.Outcome,op,Outcome:owned.State,HandoverStatus:owned.HandoverStatus);
            if(owned.ExpiresUtc<=clock.GetUtcNow())return new(TeamsReplyKind.Outcome,op,Outcome:"EXPIRED");
            return new(command.Kind==CommandKind.Unlock?TeamsReplyKind.UnlockConfirmation:TeamsReplyKind.ResetInitiated,
                op,target.SamAccountName,AccountStatus.From(target,clock.GetUtcNow()),ObservedUtc:clock.GetUtcNow(),ExpiresUtc:owned.ExpiresUtc,ResetOrigin:command.Kind==CommandKind.Reset?p.ApprovedResetOrigin:null);
        }
        catch(OperationCanceledException){return Busy();}
        catch{return Busy();} // never expose exception text, input, LDAP or secret details
    }

    public TeamsReply HandleSubmit(AuthenticatedTeamsContext context,TeamsCardAction action,CancellationToken ct=default)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            var p=current();var e=EngineerAuthorization.Resolve(context,p.TenantId,p.Engineers,p.Revision);
            if(e is null)return Denied();
            var owned=ledger.ReadOwnedConfirmation(action.OperationId,context.TenantId,context.ActorOid,context.ConversationId,p.Revision);
            if(owned is null)return Denied();
            var b=owned.Binding;
            var kind=b.Action==MutationKind.Unlock?CommandKind.Unlock:CommandKind.Reset;
            if(!EngineerAuthorization.Allows(e,kind)||
                (action.Kind==CardActionKind.ConfirmUnlock&&b.Action!=MutationKind.Unlock))return Denied();
            if(owned.State!="AWAITING_CONFIRMATION")return new(TeamsReplyKind.Outcome,action.OperationId,Outcome:owned.State,HandoverStatus:owned.HandoverStatus);
            var now=clock.GetUtcNow();
            if(owned.ExpiresUtc<=now){ledger.ExpireConfirmations(now);return new(TeamsReplyKind.Outcome,action.OperationId,Outcome:"EXPIRED");}
            if(action.Kind==CardActionKind.Cancel)
                return ledger.CancelConfirmation(action.OperationId,b,now)?new(TeamsReplyKind.Outcome,action.OperationId,Outcome:"CANCELLED"):Busy();
            if(action.Kind!=CardActionKind.ConfirmUnlock)return Denied();
            var actor=p.ResolveOperator(e);
            (OperatorIdentity Actor,TargetPolicy Policy,bool Approved) CurrentUnlock()
            {
                try
                {
                    var latest=current();
                    var fresh=EngineerAuthorization.Resolve(context,latest.TenantId,latest.Engineers,latest.Revision);
                    if(ct.IsCancellationRequested||latest.Revision!=b.ConfigRevision||
                        fresh is null||!EngineerAuthorization.Allows(fresh,CommandKind.Unlock)||!latest.TargetPolicy.UnlockEnabled)
                        return (actor,p.TargetPolicy,false);
                    var identity=latest.ResolveOperator(fresh);
                    return (identity,latest.TargetPolicy,identity.Authorized&&identity==actor);
                }
                catch{return (actor,p.TargetPolicy,false);}
            }
            bool CurrentTarget(DirectoryAccount account)
            {
                var approval=CurrentUnlock();
                return approval.Approved&&TargetGuard.Allows(account,approval.Actor,approval.Policy,DirectoryAction.Unlock,clock.GetUtcNow());
            }
            if(!CurrentUnlock().Approved)return Denied();
            // Only an owned, unexpired unlock confirmation can open a scoped
            // session. Legacy fixture session remains caller-owned; production
            // will supply a per-operation factory, not a shared native session.
            using var scoped=unlockSessionFactory?.Invoke(action.OperationId,b,CurrentUnlock);
            if(unlockSessionFactory is not null&&scoped is null)return Denied();
            IDirectoryMutationSession selected=scoped is null?session:scoped;
            var target=selected.ReadById(b.TargetId);
            if(target is null||owned.Initial is null||!CurrentTarget(target)||
                target.ObjectId!=b.TargetId||target.Sid!=b.TargetSid||
                !string.Equals(target.DcFqdn,b.DcFqdn,StringComparison.OrdinalIgnoreCase))return Denied();
            var observed=AuditStatusSnapshot.From(target,now);
            // A changed lockout-to-unlocked is handled by the existing no-op branch.
            // Any other status change invalidates the original confirmation.
            var original=owned.Initial with{ObservedUtc=observed.ObservedUtc};
            if(original!=observed&&!(original.Locked==true&&observed.Locked==false&&
                (original with{Locked=false})==observed))
            {
                ledger.CancelConfirmation(action.OperationId,b,now);
                return new(TeamsReplyKind.Outcome,action.OperationId,Outcome:"RECONFIRM_REQUIRED");
            }
            var result=new MutationCoordinator(ledger,selected,clock).Execute(action.OperationId,b,actor,p.TargetPolicy,false,cancellationToken:ct,currentTargetAuthorization:CurrentTarget);
            var final=ledger.ReadOwnedConfirmation(action.OperationId,context.TenantId,context.ActorOid,context.ConversationId,p.Revision);
            return new(TeamsReplyKind.Outcome,action.OperationId,Outcome:final?.State??result.ToString(),HandoverStatus:final?.HandoverStatus);
        }
        catch{return Busy();}
    }
}
