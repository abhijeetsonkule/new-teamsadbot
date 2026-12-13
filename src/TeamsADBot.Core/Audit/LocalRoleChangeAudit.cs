using System.Globalization;
using System.Runtime.Versioning;
using System.Text.Json;
using TeamsADBot.Core.Management;

namespace TeamsADBot.Core.Audit;

[SupportedOSPlatform("windows")]
public sealed record PreparedLocalRoleChange(LocalRoleChangeProposal Proposal,string ReceiptId);

public sealed partial class OperationLedger
{
    // Durable intent only. The approval reference is unique in the ledger.
    // No actual policy replacement, elevation, IPC method or role activation.
    // Exclusive protected policy ownership and atomic activation are still required.
    [SupportedOSPlatform("windows")]
    public PreparedLocalRoleChange PrepareLocalRoleChange(LocalRoleChangeRequest request,
        Func<LocalManagerRoleSnapshot?> readCurrent,Func<LocalManagerPeer?> currentPeer,
        Func<LocalRoleChangeDetails,bool> approvedChange,Func<bool> exclusiveMaintenance,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(exclusiveMaintenance);
        if(!exclusiveMaintenance())throw new UnauthorizedAccessException("LOCAL_ROLE_MAINTENANCE_REQUIRED");
        var prior=readCurrent()??throw new UnauthorizedAccessException("LOCAL_ROLE_POLICY_UNAVAILABLE");
        var proposal=LocalManagerRoleChanges.Propose(request,()=>prior.SameAs(readCurrent())?prior:null,currentPeer,approvedChange);
        var details=proposal.Details;
        void Recheck()
        {
            if(!exclusiveMaintenance()||!prior.SameAs(readCurrent())||
                currentPeer()!=new LocalManagerPeer(details.ActorSid,true)||!approvedChange(details))
                throw new UnauthorizedAccessException("LOCAL_ROLE_CHANGE_REVOKED");
        }
        Recheck();
        string receipt=details.ApprovalReference.ToString("N");
        string json=JsonSerializer.Serialize(new{targetSid=details.TargetSid,oldRevision=details.OldRevision,
            proposedRevision=details.ProposedRevision,oldRole=details.OldRole?.ToString(),newRole=details.NewRole?.ToString(),
            reason=details.Reason.ToString()});
        using var db=Open();using var tx=db.BeginTransaction();
        using(var evt=Command(db,tx,"""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$id,$now,$local,'LOCAL_ROLE_CHANGE',$actor,'PREPARED',$details,$version);
""",("$id",receipt),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
            ("$actor",details.ActorSid),("$details",json),("$version",Version)))
            if(evt.ExecuteNonQuery()!=1)throw new InvalidOperationException("LOCAL_ROLE_CHANGE_RECEIPT_FAILED");
        using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",
            ("$id",receipt),("$now",Utc(now))))
            if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("LOCAL_ROLE_CHANGE_RECEIPT_FAILED");
        Recheck();tx.Commit();Recheck();
        return new(proposal,receipt);
    }
}
