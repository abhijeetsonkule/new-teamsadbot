using TeamsADBot.Core.Audit;

namespace TeamsADBot.Core.Directory;

public enum DispatchResult { Accepted, Rejected, Unknown }

// Internal application wiring must supply a trusted, same-DC implementation.
// No native mutation adapter is registered yet. Only synthetic tests exercise dispatch.
public interface IDirectoryMutationSession
{
    DirectoryAccount? ReadById(Guid objectId);
    DispatchResult Unlock(DirectoryAccount current);
    DispatchResult ResetPassword(DirectoryAccount current, ReadOnlySpan<char> password);
}

// A native unlock factory must give each confirmation its own disposable session.
public interface IUnlockMutationSession : IDirectoryMutationSession, IDisposable { }

public enum CoreExecutionResult { Blocked, DuplicateOrExpired, NoOp, Verified, Unverified, Failed, Unknown }

// Fixture-stage coordinator: default reset only, no auto-unlock/force-change options.
// Does not return a password or implement browser handover. Never register for live writes
// until production classification, current authorization, handover and approval gates exist.
public sealed class MutationCoordinator(OperationLedger ledger, IDirectoryMutationSession session,
    TimeProvider clock)
{
    public CoreExecutionResult Execute(string operationId, OperationBinding binding,
        OperatorIdentity actor, TargetPolicy policy, bool fixtureHandoverReady,
        int? effectiveMinimum = null, int passwordLength = 16, CancellationToken cancellationToken = default,
        Func<DirectoryAccount,bool>? currentTargetAuthorization = null)
    {
        if (!actor.Authorized || cancellationToken.IsCancellationRequested)
            return CoreExecutionResult.Blocked;
        if (!ledger.ClaimConfirmation(operationId, binding, clock.GetUtcNow()))
            return CoreExecutionResult.DuplicateOrExpired;

        var action = binding.Action == MutationKind.Unlock ? DirectoryAction.Unlock : DirectoryAction.Reset;
        bool Current(DirectoryAccount a)
        {
            try{return currentTargetAuthorization?.Invoke(a)??true;}
            catch{return false;}
        }
        bool Eligible(DirectoryAccount? a) => a is not null &&
            a.ObjectId == binding.TargetId && a.Sid.Equals(binding.TargetSid, StringComparison.OrdinalIgnoreCase) &&
            a.DcFqdn.Equals(binding.DcFqdn, StringComparison.OrdinalIgnoreCase) &&
            TargetGuard.Allows(a, actor, policy, action, clock.GetUtcNow()) && Current(a);
        AuditStatusSnapshot? preSnapshot = null;
        CoreExecutionResult Block(bool noOp = false)
        {
            if (!ledger.FinishWithoutDispatch(operationId, binding, noOp, clock.GetUtcNow(),preSnapshot))
                return CoreExecutionResult.DuplicateOrExpired;
            return noOp ? CoreExecutionResult.NoOp : CoreExecutionResult.Blocked;
        }

        DirectoryAccount? before;
        try { before = session.ReadById(binding.TargetId); }
        catch { return Block(); }
        if (!Eligible(before) || before is null || cancellationToken.IsCancellationRequested)
            return Block();
        preSnapshot=AuditStatusSnapshot.From(before,clock.GetUtcNow());
        if (action == DirectoryAction.Unlock && AccountStatus.From(before, clock.GetUtcNow()).Locked == false)
            return Block(true);
        if (action == DirectoryAction.Reset && (!fixtureHandoverReady || binding.AutoUnlock || binding.ForceChange || effectiveMinimum is null ||
            effectiveMinimum < 1 || passwordLength < 16 || passwordLength > 64 || passwordLength < effectiveMinimum))
            return Block();

        // The ledger commits WRITE_INTENT and the audit outbox before dispatch.
        // A database exception propagates; no call to the mutation session follows.
        if (!ledger.BeginExecution(operationId, binding, clock.GetUtcNow(),preSnapshot))
            return CoreExecutionResult.DuplicateOrExpired;

        CoreExecutionResult result;
        AuditStatusSnapshot? postSnapshot = null;
        char[]? password = null;
        try
        {
            DirectoryAccount? fresh = null;
            try { fresh = session.ReadById(binding.TargetId); }
            catch { /* no write yet */ }
            if (!Eligible(fresh) || fresh is null || fresh != before || cancellationToken.IsCancellationRequested)
                result = CoreExecutionResult.Blocked;
            else
            {
                if (action == DirectoryAction.Reset)
                    password = PasswordGenerator.Generate(passwordLength, effectiveMinimum!.Value, fresh.SamAccountName);
                if (cancellationToken.IsCancellationRequested || !Current(fresh))
                    result = CoreExecutionResult.Blocked;
                else
                {
                    DispatchResult dispatch;
                    try
                    {
                        dispatch = action == DirectoryAction.Unlock
                            ? session.Unlock(fresh) : session.ResetPassword(fresh, password!);
                    }
                    catch { dispatch = DispatchResult.Unknown; }

                    result = dispatch switch
                    {
                        DispatchResult.Rejected => CoreExecutionResult.Failed,
                        DispatchResult.Accepted => Verify(fresh, binding, action, out postSnapshot),
                        _ => CoreExecutionResult.Unknown
                    };
                }
            }
        }
        catch { result = CoreExecutionResult.Unknown; }
        finally { if (password is not null) Array.Clear(password); }

        var outcome = result switch
        {
            CoreExecutionResult.Verified => MutationOutcome.SuccessVerified,
            CoreExecutionResult.Unverified => MutationOutcome.SuccessUnverified,
            CoreExecutionResult.Failed => MutationOutcome.Failed,
            CoreExecutionResult.Blocked => MutationOutcome.Blocked,
            _ => MutationOutcome.OutcomeUnknown
        };
        // If this fails, EXECUTING remains durable and startup reconciliation blocks retries.
        if (!ledger.Complete(operationId, outcome, clock.GetUtcNow(),postSnapshot))
            throw new InvalidOperationException("AUDIT_OUTCOME_NOT_COMMITTED");
        return result;
    }

    private CoreExecutionResult Verify(DirectoryAccount before, OperationBinding binding, DirectoryAction action, out AuditStatusSnapshot? snapshot)
    {
        snapshot=null;
        DirectoryAccount? after;
        try { after = session.ReadById(binding.TargetId); }
        catch { return CoreExecutionResult.Unverified; }
        if (after is null || after.ObjectId != before.ObjectId ||
            !after.Sid.Equals(before.Sid, StringComparison.OrdinalIgnoreCase) ||
            !after.DcFqdn.Equals(before.DcFqdn, StringComparison.OrdinalIgnoreCase))
            return CoreExecutionResult.Unverified;
        snapshot=AuditStatusSnapshot.From(after,clock.GetUtcNow());
        var state = AccountStatus.From(after, clock.GetUtcNow());
        bool verified = action == DirectoryAction.Unlock
            ? after.LockoutTime == 0 && state.Locked == false
            : before.PasswordLastSet is > 0 && after.PasswordLastSet is > 0 &&
              after.PasswordLastSet > before.PasswordLastSet && state.LastPasswordSetUtc is not null;
        return verified ? CoreExecutionResult.Verified : CoreExecutionResult.Unverified;
    }
}
