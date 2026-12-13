using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace TeamsADBot.Core.Audit;

public enum MutationKind { Unlock, ResetPassword }
public enum MutationOutcome { SuccessVerified, SuccessUnverified, PartialSuccess, OutcomeUnknown, Failed, Blocked, NoOp }

public sealed record OperationBinding(Guid TenantId, Guid ActorId, string ConversationKey,
    Guid TargetId, string TargetSid, string DcFqdn, long ConfigRevision, MutationKind Action, bool AutoUnlock = false, bool ForceChange = false);

// Local ledger foundation. The service must establish the protected path/ACL,
// authenticated actor and current authorization before using it. No live dispatch
// is connected to this ledger, and no password fields exist in its API.
public sealed partial class OperationLedger
{
    private const string Version = "0.1.0";
    private readonly string path;
    private readonly Func<bool>? retainedStorageApproved;
    public OperationLedger(string databasePath)
    {
        if (!Path.IsPathFullyQualified(databasePath))
            throw new ArgumentException("Absolute database path required.", nameof(databasePath));
        path = databasePath;
    }

    private const string Schema = """
CREATE TABLE operations (
  operation_id TEXT PRIMARY KEY,
  correlation_id TEXT NOT NULL,
  provider_activity_key TEXT UNIQUE,
  created_utc TEXT NOT NULL,
  updated_utc TEXT NOT NULL,
  expires_utc TEXT,
  actor_tenant_id TEXT,
  actor_oid TEXT,
  actor_upn TEXT,
  conversation_key TEXT,
  actor_windows_sid TEXT,
  target_guid TEXT,
  target_sid TEXT,
  target_username TEXT,
  target_dn TEXT,
  dc_fqdn TEXT,
  action_type TEXT NOT NULL CHECK(action_type IN ('CHECK_STATUS','UNLOCK','RESET_PASSWORD','HELP','UNAUTHORIZED_ACCESS','CONFIG_CHANGE','SYSTEM')),
  state TEXT NOT NULL CHECK(state IN ('REQUESTED','AWAITING_CONFIRMATION','CONFIRMED','EXECUTING','SUCCESS_VERIFIED','SUCCESS_UNVERIFIED','PARTIAL_SUCCESS','OUTCOME_UNKNOWN','FAILED','BLOCKED','NO_OP','EXPIRED','CANCELLED')),
  config_revision INTEGER NOT NULL,
  requested_flags_json TEXT,
  pre_status_json TEXT,
  post_status_json TEXT,
  ticket_reference TEXT,
  reason_code TEXT,
  started_utc TEXT,
  completed_utc TEXT,
  verification_status TEXT,
  response_delivery_status TEXT,
  handover_status TEXT,
  handover_recipient_oid TEXT,
  error_code TEXT,
  error_message TEXT,
  app_version TEXT NOT NULL
);
CREATE TABLE activity_receipts (
  activity_key TEXT PRIMARY KEY,
  operation_id TEXT REFERENCES operations(operation_id),
  received_utc TEXT NOT NULL,
  disposition TEXT NOT NULL
);
CREATE TABLE audit_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_guid TEXT NOT NULL UNIQUE,
  operation_id TEXT REFERENCES operations(operation_id),
  correlation_id TEXT NOT NULL,
  timestamp_utc TEXT NOT NULL,
  timestamp_local TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_tenant_id TEXT,
  actor_oid TEXT,
  actor_windows_sid TEXT,
  target_guid TEXT,
  outcome TEXT NOT NULL,
  details_json TEXT NOT NULL,
  app_version TEXT NOT NULL
);
CREATE TABLE audit_export_outbox (
  event_guid TEXT PRIMARY KEY REFERENCES audit_events(event_guid),
  created_utc TEXT NOT NULL,
  exported_utc TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  last_error_code TEXT
);
CREATE INDEX idx_operations_target ON operations(target_guid,created_utc);
CREATE INDEX idx_operations_actor ON operations(actor_oid,created_utc);
CREATE INDEX idx_operations_state ON operations(state,updated_utc);
CREATE INDEX idx_audit_time ON audit_events(timestamp_utc);
CREATE INDEX idx_audit_operation ON audit_events(operation_id,event_id);
CREATE INDEX idx_outbox_pending ON audit_export_outbox(exported_utc,created_utc);
""";

    private SqliteConnection Open(bool create = false,bool retainOnClose = false)
    {
        bool operationalRetention=retainedStorageApproved is not null;
        if(operationalRetention)
        {
            if(create||retainOnClose)throw new InvalidOperationException("AUDIT_RETAINED_INITIALIZATION_DENIED");
            RequireOperationalRetainedStorage();
        }
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = create ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadWrite,
            Pooling = false, ForeignKeys = true, DefaultTimeout = 5
        }.ToString());
        try
        {
            connection.Open();
            if(retainOnClose||operationalRetention)ConfigureRetainedWal(connection);
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "PRAGMA synchronous=FULL;";
            cmd.ExecuteNonQuery();
            if(operationalRetention)
            {
                ConfigureOperationalRetainedConnection(connection);
                RequireOperationalRetainedStorage();
            }
            return connection;
        }
        catch { connection.Dispose(); throw; }
    }

    public void Initialize()=>InitializeSchema(true);

    private void InitializeSchema(bool allowCreate)
    {
        using var db = Open(allowCreate);
        using (var journal = db.CreateCommand())
        {
            journal.CommandText = "PRAGMA journal_mode=WAL;";
            if (!string.Equals(journal.ExecuteScalar() as string, "wal", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("AUDIT_WAL_UNAVAILABLE");
        }
        using var tx = db.BeginTransaction();
        using var version = Command(db, tx, "PRAGMA user_version;");
        long current = Convert.ToInt64(version.ExecuteScalar(), CultureInfo.InvariantCulture);
        if (current == 0)
        {
            using var schema = Command(db, tx, Schema + "\nPRAGMA user_version=1;");
            schema.ExecuteNonQuery();
        }
        else if (!allowCreate || current != 1) throw new InvalidOperationException("AUDIT_SCHEMA_UNSUPPORTED");
        tx.Commit();
    }

    private static string Utc(DateTimeOffset now) => now.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
    private static SqliteCommand Command(SqliteConnection db, SqliteTransaction tx, string sql,
        params (string Key, object Value)[] values)
    {
        var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        foreach (var (key, value) in values) cmd.Parameters.AddWithValue(key, value);
        return cmd;
    }

    private static string Action(MutationKind kind) => kind switch
    {
        MutationKind.Unlock => "UNLOCK",
        MutationKind.ResetPassword => "RESET_PASSWORD",
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    private static void Validate(OperationBinding b)
    {
        if (b.TenantId == Guid.Empty || b.ActorId == Guid.Empty || b.TargetId == Guid.Empty ||
            b.ConfigRevision < 1 || !Enum.IsDefined(b.Action) ||
            (b.Action == MutationKind.Unlock && (b.AutoUnlock || b.ForceChange)) ||
            string.IsNullOrWhiteSpace(b.ConversationKey) || b.ConversationKey.Length > 256 ||
            b.ConversationKey.Any(char.IsControl) || string.IsNullOrWhiteSpace(b.TargetSid) ||
            b.TargetSid.Length > 184 || !b.TargetSid.StartsWith("S-1-5-21-", StringComparison.Ordinal) ||
            b.TargetSid.Any(c => c != 'S' && c != '-' && !char.IsAsciiDigit(c)) ||
            string.IsNullOrWhiteSpace(b.DcFqdn) || b.DcFqdn.Length > 253 ||
            Uri.CheckHostName(b.DcFqdn) != UriHostNameType.Dns || !b.DcFqdn.Contains('.'))
            throw new ArgumentException("Invalid operation binding.");
    }

    private static (string Key, object Value)[] Binding(OperationBinding b) =>
    [
        ("$tenant", b.TenantId.ToString("D")), ("$actor", b.ActorId.ToString("D")),
        ("$conversation", b.ConversationKey), ("$target", b.TargetId.ToString("D")),
        ("$sid", b.TargetSid), ("$dc", b.DcFqdn.ToLowerInvariant()),
        ("$revision", b.ConfigRevision), ("$action", Action(b.Action)), ("$flags", Flags(b))
    ];

    private static string Flags(OperationBinding b) => JsonSerializer.Serialize(new { autoUnlock=b.AutoUnlock, forceChange=b.ForceChange });

    private const string Match = """
actor_tenant_id=$tenant AND actor_oid=$actor AND conversation_key=$conversation
AND target_guid=$target AND target_sid=$sid AND dc_fqdn=$dc AND config_revision=$revision AND action_type=$action
AND coalesce(requested_flags_json,'{"autoUnlock":false,"forceChange":false}')=$flags
""";

    // Unique provider key is scoped by authenticated tenant/channel/conversation/activity.
    // Only the hash is stored; no raw message body, token, password, or full activity ID.
    public string? CreateConfirmation(OperationBinding binding, string activityId, DateTimeOffset now, AuditStatusSnapshot? initial = null)
    {
        Validate(binding);
        if (string.IsNullOrWhiteSpace(activityId) || activityId.Length > 512 || activityId.Any(char.IsControl))
            throw new ArgumentException("Invalid activity ID.", nameof(activityId));
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
            new[] { binding.TenantId.ToString("D"), "msteams", binding.ConversationKey, activityId }))));
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        using var db = Open();
        using var tx = db.BeginTransaction();
        using (var existing = Command(db,tx,"SELECT count(*) FROM operations WHERE provider_activity_key=$key;",("$key",key)))
        {
            if (Convert.ToInt64(existing.ExecuteScalar(),CultureInfo.InvariantCulture)>0)
            {
                using var exact=Command(db,tx,"SELECT operation_id FROM operations WHERE provider_activity_key=$key AND "+Match,
                    [..Binding(binding),("$key",key)]);
                var existingId=exact.ExecuteScalar() as string;
                tx.Commit(); return existingId;
            }
        }
        if (Count(db,tx,"SELECT count(*) FROM operations WHERE actor_tenant_id=$tenant AND actor_oid=$actor AND created_utc>$since;",
            ("$tenant",binding.TenantId.ToString("D")),("$actor",binding.ActorId.ToString("D")),("$since",Utc(now.AddMinutes(-1))))>=5)
        {tx.Commit();return null;}
        using var insert = Command(db, tx, """
INSERT INTO operations(operation_id,correlation_id,provider_activity_key,created_utc,updated_utc,expires_utc,
 actor_tenant_id,actor_oid,conversation_key,target_guid,target_sid,dc_fqdn,action_type,state,config_revision,app_version,requested_flags_json,pre_status_json)
VALUES($id,$id,$key,$now,$now,$expiry,$tenant,$actor,$conversation,$target,$sid,$dc,$action,'AWAITING_CONFIRMATION',$revision,$version,$flags,$initial)
ON CONFLICT(provider_activity_key) DO NOTHING;
""", [.. Binding(binding), ("$id",id),("$key",key),("$now",Utc(now)),("$expiry",Utc(now.AddMinutes(5))),("$version",Version),("$initial",initial is null?DBNull.Value:(object)JsonSerializer.Serialize(initial))]);
        if (insert.ExecuteNonQuery() == 0)
        {
            using var existing = Command(db, tx, "SELECT operation_id FROM operations WHERE provider_activity_key=$key AND " + Match,
                [.. Binding(binding), ("$key", key)]);
            var existingId = existing.ExecuteScalar() as string;
            tx.Commit();
            return existingId;
        }
        using var receipt = Command(db, tx, "INSERT INTO activity_receipts VALUES($key,$id,$now,'ACCEPTED');",
            ("$key",key),("$id",id),("$now",Utc(now)));
        receipt.ExecuteNonQuery();
        Append(db, tx, id, "CONFIRMATION_CREATED", "AWAITING_CONFIRMATION", now);
        tx.Commit();
        return id;
    }

    public bool ClaimConfirmation(string id, OperationBinding binding, DateTimeOffset now) =>
        Transition(id, binding, now, "AWAITING_CONFIRMATION", "CONFIRMED", "CONFIRMATION_CLAIMED", false);

    // Must only be called after fresh target guard and live feature checks; a true
    // result means intent AND audit outbox committed, not that AD was changed.
    public bool BeginExecution(string id, OperationBinding binding, DateTimeOffset now, AuditStatusSnapshot? pre = null) =>
        Transition(id, binding, now, "CONFIRMED", "EXECUTING", "WRITE_INTENT", true, pre);

    private bool Transition(string id, OperationBinding binding, DateTimeOffset now, string from,
        string to, string eventType, bool dispatch, AuditStatusSnapshot? pre = null)
    {
        Validate(binding);
        using var db = Open();
        using var tx = db.BeginTransaction();
        if (dispatch && !CanDispatch(db,tx,binding,now)) { tx.Commit(); return false; }
        var sql = "UPDATE operations SET state=$to,updated_utc=$now" +
            (pre is not null ? ",pre_status_json=$pre" : "") +
            (dispatch ? ",started_utc=$now" : to is "NO_OP" or "BLOCKED" or "CANCELLED" ? ",completed_utc=$now" : "") +
            " WHERE operation_id=$id AND state=$from AND expires_utc>$now AND " + Match +
            (dispatch ? " AND NOT EXISTS (SELECT 1 FROM operations AS active WHERE active.target_guid=$target AND active.state IN ('EXECUTING','OUTCOME_UNKNOWN'))" : "");
        using var cmd = Command(db, tx, sql, [.. Binding(binding),("$to",to),("$now",Utc(now)),("$id",id),("$from",from)]);
        if(pre is not null) cmd.Parameters.AddWithValue("$pre",JsonSerializer.Serialize(pre));
        if (cmd.ExecuteNonQuery() != 1) { tx.Commit(); return false; }
        Append(db, tx, id, eventType, to, now);
        tx.Commit();
        return true;
    }

    public bool CancelConfirmation(string id,OperationBinding binding,DateTimeOffset now) =>
        Transition(id,binding,now,"AWAITING_CONFIRMATION","CANCELLED","CONFIRMATION_CANCELLED",false);

    public int ExpireConfirmations(DateTimeOffset now)
    {
        using var db=Open();using var tx=db.BeginTransaction();
        var ids=new List<string>();
        using(var select=Command(db,tx,"SELECT operation_id FROM operations WHERE state IN ('AWAITING_CONFIRMATION','CONFIRMED') AND expires_utc<=$now;",("$now",Utc(now))))
        using(var reader=select.ExecuteReader())
            while(reader.Read())ids.Add(reader.GetString(0));
        foreach(var id in ids)
        {
            using var cmd=Command(db,tx,"UPDATE operations SET state='EXPIRED',updated_utc=$now,completed_utc=$now WHERE operation_id=$id AND state IN ('AWAITING_CONFIRMATION','CONFIRMED');",("$now",Utc(now)),("$id",id));
            if(cmd.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_EXPIRY_CONFLICT");
            Append(db,tx,id,"CONFIRMATION_EXPIRED","EXPIRED",now);
        }
        tx.Commit();return ids.Count;
    }

    private static long Count(SqliteConnection db,SqliteTransaction tx,string sql,params (string Key,object Value)[] values)
    {
        using var cmd=Command(db,tx,sql,values);
        return Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture);
    }

    // Durable limits count failed and uncertain dispatch intents conservatively.
    private static bool CanDispatch(SqliteConnection db,SqliteTransaction tx,OperationBinding b,DateTimeOffset now)
    {
        if(Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL;")>=10000)return false;
        if(Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL;")>0)return false;
        if(Count(db,tx,"SELECT count(*) FROM operations WHERE state='EXECUTING';")>=4)return false;
        if(Count(db,tx,"SELECT count(*) FROM operations WHERE started_utc>$since;",("$since",Utc(now.AddHours(-1))))>=30)return false;
        if(b.Action==MutationKind.ResetPassword &&
            Count(db,tx,"SELECT count(*) FROM operations WHERE action_type='RESET_PASSWORD' AND actor_tenant_id=$tenant AND actor_oid=$actor AND started_utc>$since;",
            ("$tenant",b.TenantId.ToString("D")),("$actor",b.ActorId.ToString("D")),("$since",Utc(now.AddHours(-1))))>=10)return false;
        return true;
    }

    // A durable dispatch receipt prevents a second session from sending the
    // same mutation. If the process dies after this claim, do not retry.
    public bool ClaimNativeDispatch(string id,OperationBinding binding,DateTimeOffset now)
    {
        Validate(binding);
        using var db=Open();using var tx=db.BeginTransaction();
        if(Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL;")>0){tx.Commit();return false;}
        using var cmd=Command(db,tx,"SELECT count(*) FROM operations WHERE operation_id=$id AND state='EXECUTING' AND expires_utc>$now AND "+Match+
            " AND EXISTS (SELECT 1 FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid WHERE e.operation_id=$id AND e.event_type='WRITE_INTENT')"+
            " AND NOT EXISTS (SELECT 1 FROM audit_events WHERE operation_id=$id AND event_type='NATIVE_DISPATCH_CLAIMED');",
            [..Binding(binding),("$id",id),("$now",Utc(now))]);
        if(Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture)!=1){tx.Commit();return false;}
        Append(db,tx,id,"NATIVE_DISPATCH_CLAIMED","EXECUTING",now);
        tx.Commit();return true;
    }

    // Read-only proof of committed intent, bound to the complete server-owned operation.
    public bool HasExecutingIntent(string id, OperationBinding binding, DateTimeOffset now)
    {
        Validate(binding);
        using var db = Open();
        using var tx = db.BeginTransaction();
        using var cmd = Command(db,tx,"SELECT count(*) FROM operations WHERE operation_id=$id AND state='EXECUTING' AND expires_utc>$now AND " + Match +
            " AND EXISTS (SELECT 1 FROM audit_events e JOIN audit_export_outbox o ON o.event_guid=e.event_guid WHERE e.operation_id=$id AND e.event_type='WRITE_INTENT');",
            [.. Binding(binding),("$id",id),("$now",Utc(now))]);
        bool result=Convert.ToInt64(cmd.ExecuteScalar(),CultureInfo.InvariantCulture)==1;
        tx.Commit();
        return result;
    }

    // No dispatch occurred; consume an already claimed confirmation with a durable result.
    public bool FinishWithoutDispatch(string id, OperationBinding binding, bool noOp, DateTimeOffset now, AuditStatusSnapshot? pre = null) =>
        Transition(id, binding, now, "CONFIRMED", noOp ? "NO_OP" : "BLOCKED",
            noOp ? "NO_ACTION_ALREADY_UNLOCKED" : "GUARD_BLOCKED", false, pre);

    public bool Complete(string id, MutationOutcome outcome, DateTimeOffset now, AuditStatusSnapshot? post = null)
    {
        string state = outcome switch
        {
            MutationOutcome.SuccessVerified => "SUCCESS_VERIFIED",
            MutationOutcome.SuccessUnverified => "SUCCESS_UNVERIFIED",
            MutationOutcome.PartialSuccess => "PARTIAL_SUCCESS",
            MutationOutcome.OutcomeUnknown => "OUTCOME_UNKNOWN",
            MutationOutcome.Failed => "FAILED",
            MutationOutcome.Blocked => "BLOCKED",
            MutationOutcome.NoOp => "NO_OP",
            _ => throw new ArgumentOutOfRangeException(nameof(outcome))
        };
        using var db = Open();
        using var tx = db.BeginTransaction();
        using var cmd = Command(db, tx, """
UPDATE operations SET state=$state,updated_utc=$now,completed_utc=$now,post_status_json=$post,verification_status=$verification
WHERE operation_id=$id AND state='EXECUTING';
""",("$state",state),("$now",Utc(now)),("$id",id),
            ("$post",post is null?DBNull.Value:(object)JsonSerializer.Serialize(post)),
            ("$verification",outcome==MutationOutcome.SuccessVerified?"VERIFIED":outcome==MutationOutcome.SuccessUnverified?"UNVERIFIED":"NOT_ESTABLISHED"));
        if (cmd.ExecuteNonQuery() != 1) { tx.Commit(); return false; }
        Append(db,tx,id,"WRITE_RESULT",state,now);
        tx.Commit();
        return true;
    }

    // Invoke once under exclusive service startup ownership, never during live dispatch.
    public int RecoverInterrupted(DateTimeOffset now)
    {
        using var db = Open();
        using var tx = db.BeginTransaction();
        var ids = new List<string>();
        using (var select = Command(db,tx,"SELECT operation_id FROM operations WHERE state='EXECUTING';"))
        using (var reader = select.ExecuteReader())
            while (reader.Read()) ids.Add(reader.GetString(0));
        foreach (var id in ids)
        {
            using var cmd = Command(db,tx,"UPDATE operations SET state='OUTCOME_UNKNOWN',updated_utc=$now,completed_utc=$now WHERE operation_id=$id AND state='EXECUTING';",
                ("$now",Utc(now)),("$id",id));
            if (cmd.ExecuteNonQuery() != 1) throw new InvalidOperationException("AUDIT_RECOVERY_CONFLICT");
            Append(db,tx,id,"RECONCILIATION","OUTCOME_UNKNOWN",now);
        }
        // Pending confirmations from a previous service process are not resumed,
        // even when their original TTL has not elapsed.
        var stale=new List<string>();
        using(var select=Command(db,tx,"SELECT operation_id FROM operations WHERE state IN ('AWAITING_CONFIRMATION','CONFIRMED');"))
        using(var reader=select.ExecuteReader())while(reader.Read())stale.Add(reader.GetString(0));
        foreach(var id in stale)
        {
            using var cmd=Command(db,tx,"UPDATE operations SET state='EXPIRED',updated_utc=$now,completed_utc=$now WHERE operation_id=$id AND state IN ('AWAITING_CONFIRMATION','CONFIRMED');",("$now",Utc(now)),("$id",id));
            if(cmd.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_RECOVERY_CONFLICT");
            Append(db,tx,id,"CONFIRMATION_EXPIRED_ON_RESTART","EXPIRED",now);
        }
        // A crash may happen after verified AD success but before the response
        // receipt. No password survives, and no later reveal is possible.
        var pending=new List<(string Id,string State)>();
        using(var select=Command(db,tx,"SELECT operation_id,state FROM operations WHERE action_type='RESET_PASSWORD' AND handover_status='PENDING';"))
        using(var reader=select.ExecuteReader())while(reader.Read())pending.Add((reader.GetString(0),reader.GetString(1)));
        foreach(var item in pending)
        {
            string disposition=item.State=="EXPIRED"?"EXPIRED":"UNKNOWN";
            using var cmd=Command(db,tx,"UPDATE operations SET handover_status=$handover,updated_utc=$now WHERE operation_id=$id AND handover_status='PENDING';",("$handover",disposition),("$now",Utc(now)),("$id",item.Id));
            if(cmd.ExecuteNonQuery()!=1)throw new InvalidOperationException("AUDIT_RECOVERY_CONFLICT");
            Append(db,tx,item.Id,"HANDOVER_RECOVERY",disposition,now);
        }
        tx.Commit();
        return ids.Count;
    }

    private static void Append(SqliteConnection db, SqliteTransaction tx, string id, string type, string outcome, DateTimeOffset now)
    {
        var eventId = Guid.NewGuid().ToString("N");
        using var evt = Command(db,tx,"""
INSERT INTO audit_events(event_guid,operation_id,correlation_id,timestamp_utc,timestamp_local,event_type,
 actor_tenant_id,actor_oid,target_guid,outcome,details_json,app_version)
SELECT $event,operation_id,correlation_id,$now,$local,$type,actor_tenant_id,actor_oid,target_guid,$outcome,'{}',app_version
FROM operations WHERE operation_id=$id;
""",("$event",eventId),("$now",Utc(now)),("$local",now.ToLocalTime().ToString("O",CultureInfo.InvariantCulture)),
            ("$type",type),("$outcome",outcome),("$id",id));
        if (evt.ExecuteNonQuery() != 1) throw new InvalidOperationException("AUDIT_EVENT_FAILED");
        using var outbox = Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($event,$now);",
            ("$event",eventId),("$now",Utc(now)));
        outbox.ExecuteNonQuery();
    }
}
