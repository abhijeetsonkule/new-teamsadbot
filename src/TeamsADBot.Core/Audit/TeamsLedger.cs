using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

public sealed record OwnedConfirmation(OperationBinding Binding,string State,DateTimeOffset ExpiresUtc,AuditStatusSnapshot? Initial,string? HandoverStatus=null);

public sealed partial class OperationLedger
{
    // Only trusted channel context reaches this boundary. The caller must recheck
    // current allowlist and action permission before using the returned binding.
    public OwnedConfirmation? ReadOwnedConfirmation(string id,Guid tenant,Guid actor,string conversation,long revision)
    {
        if(id.Length!=32||!id.All(Uri.IsHexDigit)||tenant==Guid.Empty||actor==Guid.Empty||revision<1)return null;
        using var db=Open();using var tx=db.BeginTransaction();
        using var cmd=Command(db,tx,"""
SELECT target_guid,target_sid,dc_fqdn,action_type,state,expires_utc,requested_flags_json,pre_status_json,handover_status
FROM operations WHERE operation_id=$id AND actor_tenant_id=$tenant AND actor_oid=$actor
AND conversation_key=$conversation AND config_revision=$revision AND action_type IN ('UNLOCK','RESET_PASSWORD');
""",("$id",id),("$tenant",tenant.ToString("D")),("$actor",actor.ToString("D")),("$conversation",conversation),("$revision",revision));
        using var r=cmd.ExecuteReader();
        if(!r.Read())return null;
        bool unlock=false,force=false;
        if(!r.IsDBNull(6))
        {
            using var flags=JsonDocument.Parse(r.GetString(6));
            unlock=flags.RootElement.GetProperty("autoUnlock").GetBoolean();
            force=flags.RootElement.GetProperty("forceChange").GetBoolean();
        }
        var binding=new OperationBinding(tenant,actor,conversation,Guid.Parse(r.GetString(0)),r.GetString(1),r.GetString(2),revision,
            r.GetString(3)=="UNLOCK"?MutationKind.Unlock:MutationKind.ResetPassword,unlock,force);
        Validate(binding);
        return new(binding,r.GetString(4),DateTimeOffset.Parse(r.GetString(5),CultureInfo.InvariantCulture),
            r.IsDBNull(7)?null:JsonSerializer.Deserialize<AuditStatusSnapshot>(r.GetString(7)),r.IsDBNull(8)?null:r.GetString(8));
    }

    // Durable receipt for a non-mutating command. Do not retain raw command text.
    // Duplicate activities return null, avoiding a second directory query.
    public string? BeginTeamsRead(Guid tenant,Guid actor,string conversation,string activity,long revision,bool help,DateTimeOffset now)
    {
        if(tenant==Guid.Empty||actor==Guid.Empty||revision<1||string.IsNullOrWhiteSpace(conversation)||
            conversation.Length>256||conversation.Any(char.IsControl)||string.IsNullOrWhiteSpace(activity)||
            activity.Length>512||activity.Any(char.IsControl))return null;
        string key=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
            new[]{tenant.ToString("D"),"msteams",conversation,activity}))));
        string id=Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        using var db=Open();using var tx=db.BeginTransaction();
        if(Count(db,tx,"SELECT count(*) FROM activity_receipts WHERE activity_key=$key;",("$key",key))>0||
            Count(db,tx,"SELECT count(*) FROM operations WHERE actor_tenant_id=$tenant AND actor_oid=$actor AND action_type IN ('CHECK_STATUS','HELP') AND created_utc>$since;",
                ("$tenant",tenant.ToString("D")),("$actor",actor.ToString("D")),("$since",Utc(now.AddMinutes(-1))))>=30)
        {tx.Commit();return null;}
        using var insert=Command(db,tx,"""
INSERT INTO operations(operation_id,correlation_id,provider_activity_key,created_utc,updated_utc,
 actor_tenant_id,actor_oid,conversation_key,action_type,state,config_revision,app_version)
VALUES($id,$id,$key,$now,$now,$tenant,$actor,$conversation,$action,'REQUESTED',$rev,$version);
""",("$id",id),("$key",key),("$now",Utc(now)),("$tenant",tenant.ToString("D")),("$actor",actor.ToString("D")),
            ("$conversation",conversation),("$action",help?"HELP":"CHECK_STATUS"),("$rev",revision),("$version",Version));
        insert.ExecuteNonQuery();
        using var receipt=Command(db,tx,"INSERT INTO activity_receipts VALUES($key,$id,$now,'ACCEPTED');",("$key",key),("$id",id),("$now",Utc(now)));
        receipt.ExecuteNonQuery();Append(db,tx,id,"TEAMS_READ_REQUEST","REQUESTED",now);tx.Commit();return id;
    }

    public void FinishTeamsRead(string id,bool accepted,DateTimeOffset now,AuditStatusSnapshot? snapshot=null)
    {
        using var db=Open();using var tx=db.BeginTransaction();
        string state=accepted?"NO_OP":"BLOCKED";
        using var cmd=Command(db,tx,"UPDATE operations SET state=$state,updated_utc=$now,completed_utc=$now,post_status_json=$post WHERE operation_id=$id AND state='REQUESTED' AND action_type IN ('CHECK_STATUS','HELP');",
            ("$state",state),("$now",Utc(now)),("$id",id),("$post",snapshot is null?DBNull.Value:(object)JsonSerializer.Serialize(snapshot)));
        if(cmd.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_READ_RESULT_FAILED");
        Append(db,tx,id,"TEAMS_READ_RESULT",state,now);tx.Commit();
    }
}
