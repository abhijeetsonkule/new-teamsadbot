using System.Runtime.Versioning;
using TeamsADBot.Core.Audit;

namespace TeamsADBot.Core.Management;

// Synchronous one-attempt sequence, for a trusted maintenance caller holding
// exclusive ownership. Stage, intent and promotion are distinct durable steps.
// A partial failure requires explicit reconciliation; never auto-retry.
[SupportedOSPlatform("windows")]
public static class InitialRoleBootstrapTransaction
{
    public static PreparedLocalRoleBootstrap Run(LocalManagerRoleRecord record,Func<bool> current,
        Func<bool> noRoleHistory,Func<string> stage,Func<string,bool> stagedVerified,
        Func<string,PreparedLocalRoleBootstrap> prepare,Action<PreparedLocalRoleBootstrap> promote,
        Func<PreparedLocalRoleBootstrap,bool> appliedVerified)
    {
        ArgumentNullException.ThrowIfNull(record);ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(noRoleHistory);ArgumentNullException.ThrowIfNull(stage);
        ArgumentNullException.ThrowIfNull(stagedVerified);ArgumentNullException.ThrowIfNull(prepare);
        ArgumentNullException.ThrowIfNull(promote);ArgumentNullException.ThrowIfNull(appliedVerified);
        void Check()
        {
            if(!current())throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_REVOKED");
        }
        if(record.Snapshot.Revision!=1||!record.Snapshot.Grants.Values.Contains(LocalManagerRole.Administrator))
            throw new ArgumentException("LOCAL_ROLE_BOOTSTRAP_BINDING_INVALID");
        Check();
        if(!noRoleHistory())throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECONCILE");
        Check();
        string digest=stage();
        Check();
        if(digest is null||digest.Length!=64||!digest.All(x=>x is >= '0' and <= '9' or >= 'A' and <= 'F')||
            !stagedVerified(digest)||!noRoleHistory())throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECONCILE");
        Check();
        var receipt=prepare(digest);
        if(receipt is null||receipt.PendingSha256!=digest||receipt.ReceiptId!=record.ApprovalReference.ToString("N")||
            !record.SameAs(receipt.Record))throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECONCILE");
        Check();
        if(!stagedVerified(digest))throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECONCILE");
        Check();promote(receipt);Check();
        if(!appliedVerified(receipt))throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECONCILE");
        Check();
        return receipt; // historical completion, not role authorization
    }
}
