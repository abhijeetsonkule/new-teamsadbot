using System.Runtime.Versioning;
using System.Security.Cryptography;
using TeamsADBot.Core.Management;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // Initial revision only. Role-change activation/reconciliation is not
    // implemented. Any conflicting bootstrap or change event closes access.
    // Callers must pin a protected final file and prove actual host identity,
    // current independent policy approval and absence of a pending file.
    [SupportedOSPlatform("windows")]
    public LocalManagerRoleSnapshot? ResolveInitialLocalRolePolicy(ReadOnlySpan<byte> envelope,string expectedServiceSid,
        Func<bool> currentProtectedState,Func<LocalManagerRoleRecord,string,bool> currentApproval)
    {
        ArgumentNullException.ThrowIfNull(currentProtectedState);
        ArgumentNullException.ThrowIfNull(currentApproval);
        try
        {
            if(envelope.IsEmpty||envelope.Length>LocalManagerRoleRecord.MaximumEnvelope||!currentProtectedState())return null;
            var record=LocalManagerRoleRecord.Decode(envelope,expectedServiceSid);
            if(record.Snapshot.Revision!=1||!record.Snapshot.Grants.Values.Contains(LocalManagerRole.Administrator))return null;
            string digest=Convert.ToHexString(SHA256.HashData(envelope));
            var receipt=new PreparedLocalRoleBootstrap(record,digest,record.ApprovalReference.ToString("N"));
            if(!currentApproval(record,digest)||!currentProtectedState()||
                !CheckAppliedLocalRoleBootstrap(receipt,true)||
                !currentApproval(record,digest)||!currentProtectedState())return null;
            return record.Snapshot;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
    }
}
