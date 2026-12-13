using TeamsADBot.Core.Handover;

namespace TeamsADBot.Core.Audit;

public enum HandoverDisposition { ResponseSent, Failed, Expired, Unknown }

public sealed partial class OperationLedger
{
    // Browser has no Teams conversation field. Recover it from the original
    // server-owned intent only after authenticating the same tenant and OID.
    // This is a read-only operation; GET and previews cannot claim or dispatch.
    public OwnedConfirmation? ReadBrowserReset(string id,BrowserIdentity identity,long revision,DateTimeOffset now)
    {
        if(!identity.Authenticated||identity.TenantId==Guid.Empty||identity.ActorOid==Guid.Empty||
            identity.ExpiresUtc<=now||revision<1||id.Length!=32||!id.All(Uri.IsHexDigit))return null;
        string? conversation;
        using(var db=Open())
        using(var tx=db.BeginTransaction())
        using(var cmd=Command(db,tx,"SELECT conversation_key FROM operations WHERE operation_id=$id AND actor_tenant_id=$tenant AND actor_oid=$actor AND config_revision=$rev AND action_type='RESET_PASSWORD';",
            ("$id",id),("$tenant",identity.TenantId.ToString("D")),("$actor",identity.ActorOid.ToString("D")),("$rev",revision)))
            conversation=cmd.ExecuteScalar() as string;
        return conversation is null?null:ReadOwnedConfirmation(id,identity.TenantId,identity.ActorOid,conversation,revision);
    }

    // The HTTP boundary must verify antiforgery and current authorization before
    // calling. Both original intent and final browser-selected flags are bound
    // in a single transaction. No operation can be re-claimed after a crash.
    public OperationBinding? ClaimBrowserReset(string id,OperationBinding original,BrowserIdentity identity,
        BrowserResetApproval approval,bool antiforgeryValidated,bool autoUnlock,bool forceChange,DateTimeOffset now)
    {
        Validate(original);
        if(!antiforgeryValidated||!identity.Authenticated||identity.ExpiresUtc<=now||
            identity.TenantId!=original.TenantId||identity.ActorOid!=original.ActorId||
            original.Action!=MutationKind.ResetPassword||!approval.Enabled||!approval.ProviderApproved||
            !approval.DelegationApproved||(autoUnlock&&!approval.AutoUnlockApproved)||
            (forceChange&&!approval.ForceChangeApproved)||
            ((autoUnlock||forceChange)&&!approval.AtomicBatchProven))return null;
        var selected=original with{AutoUnlock=autoUnlock,ForceChange=forceChange};
        using var db=Open();using var tx=db.BeginTransaction();
        using var cmd=Command(db,tx,"UPDATE operations SET state='CONFIRMED',updated_utc=$now,requested_flags_json=$selected,handover_status='PENDING',handover_recipient_oid=$actor WHERE operation_id=$id AND state='AWAITING_CONFIRMATION' AND expires_utc>$now AND "+Match,
            [..Binding(original),("$id",id),("$now",Utc(now)),("$selected",Flags(selected))]);
        if(cmd.ExecuteNonQuery()!=1){tx.Commit();return null;}
        Append(db,tx,id,"BROWSER_RESET_CLAIMED","CONFIRMED",now);
        tx.Commit();return selected;
    }

    // A response-sent receipt is not proof of human receipt. Only the original
    // actor's verified reset can be marked sent. No credential is accepted here.
    public bool RecordHandover(string id,OperationBinding binding,HandoverDisposition disposition,DateTimeOffset now)
    {
        Validate(binding);
        if(binding.Action!=MutationKind.ResetPassword)return false;
        string value=disposition switch
        {
            HandoverDisposition.ResponseSent=>"RESPONSE_SENT",HandoverDisposition.Failed=>"FAILED",
            HandoverDisposition.Expired=>"EXPIRED",HandoverDisposition.Unknown=>"UNKNOWN",
            _=>throw new ArgumentOutOfRangeException(nameof(disposition))
        };
        using var db=Open();using var tx=db.BeginTransaction();
        string condition=disposition==HandoverDisposition.ResponseSent?"state='SUCCESS_VERIFIED'":
            "state IN ('SUCCESS_VERIFIED','SUCCESS_UNVERIFIED','PARTIAL_SUCCESS','OUTCOME_UNKNOWN','FAILED','BLOCKED','EXPIRED','CANCELLED')";
        using var cmd=Command(db,tx,"UPDATE operations SET handover_status=$handover,updated_utc=$now WHERE operation_id=$id AND handover_status='PENDING' AND handover_recipient_oid=$actor AND "+condition+" AND "+Match,
            [..Binding(binding),("$id",id),("$now",Utc(now)),("$handover",value)]);
        if(cmd.ExecuteNonQuery()!=1){tx.Commit();return false;}
        Append(db,tx,id,"HANDOVER_RESULT",value,now);tx.Commit();return true;
    }
}
