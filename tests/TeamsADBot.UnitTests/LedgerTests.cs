using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LedgerTests : IDisposable
{
    private readonly string folder = Path.Combine(Path.GetTempPath(), "teamsadbot-test-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(folder, "audit.db");
    private OperationLedger NewLedger()
    {
        System.IO.Directory.CreateDirectory(folder);
        var ledger = new OperationLedger(DbPath);
        ledger.Initialize();
        return ledger;
    }
    private static readonly DateTimeOffset Now = new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static OperationBinding Binding() => new(Guid.NewGuid(), Guid.NewGuid(),"fixture-conversation",
        Guid.NewGuid(),"S-1-5-21-1-2-3-1001","dc.example.invalid",1,MutationKind.Unlock);

    [Fact]
    public void ConfirmAndExecuteOnlyOnceAndPersistAudit()
    {
        var ledger = NewLedger();
        var b = Binding();
        var id = Assert.IsType<string>(ledger.CreateConfirmation(b,"activity",Now));
        Assert.Equal(id,ledger.CreateConfirmation(b,"activity",Now));
        Assert.Null(ledger.CreateConfirmation(b with {ActorId=Guid.NewGuid()},"activity",Now));
        Assert.False(ledger.BeginExecution(id,b,Now));
        Assert.False(ledger.ClaimConfirmation(id,b with {ConfigRevision=2},Now));
        Assert.True(ledger.ClaimConfirmation(id,b,Now));
        Assert.False(ledger.ClaimConfirmation(id,b,Now));
        Assert.True(ledger.BeginExecution(id,b,Now));
        Assert.False(ledger.BeginExecution(id,b,Now));
        Assert.True(ledger.Complete(id,MutationOutcome.SuccessVerified,Now));
        Assert.False(ledger.Complete(id,MutationOutcome.Failed,Now));
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder {DataSource=DbPath,Pooling=false}.ToString());
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText="SELECT count(*) FROM audit_events;";
        Assert.Equal(4L,Convert.ToInt64(cmd.ExecuteScalar()));
        cmd.CommandText="SELECT count(*) FROM audit_export_outbox;";
        Assert.Equal(4L,Convert.ToInt64(cmd.ExecuteScalar()));
        cmd.CommandText="SELECT state FROM operations;";
        Assert.Equal("SUCCESS_VERIFIED",cmd.ExecuteScalar());
    }

    [Fact]
    public void ExpiredOrMismatchedBindingDoesNotClaim()
    {
        var ledger=NewLedger(); var b=Binding();
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"activity",Now));
        Assert.False(ledger.ClaimConfirmation(id,b with {TenantId=Guid.NewGuid()},Now));
        Assert.False(ledger.ClaimConfirmation(id,b with {ConversationKey="other"},Now));
        Assert.False(ledger.ClaimConfirmation(id,b with {TargetId=Guid.NewGuid()},Now));
        Assert.False(ledger.ClaimConfirmation(id,b,Now.AddMinutes(5)));
    }

    [Fact]
    public void InterruptedExecutionBlocksAnotherWriteForSameTarget()
    {
        var ledger=NewLedger(); var b=Binding();
        var first=Assert.IsType<string>(ledger.CreateConfirmation(b,"first",Now));
        var second=Assert.IsType<string>(ledger.CreateConfirmation(b,"second",Now));
        Assert.True(ledger.ClaimConfirmation(first,b,Now));
        Assert.True(ledger.ClaimConfirmation(second,b,Now));
        Assert.True(ledger.BeginExecution(first,b,Now));
        Assert.False(ledger.BeginExecution(second,b,Now));
        var restarted=NewLedger();
        Assert.Equal(1,restarted.RecoverInterrupted(Now.AddSeconds(1)));
        Assert.Equal(0,restarted.RecoverInterrupted(Now.AddSeconds(2)));
        Assert.False(restarted.BeginExecution(second,b,Now.AddSeconds(2)));
        Assert.False(restarted.Complete(first,MutationOutcome.SuccessVerified,Now));
    }

    [Fact]
    public void AuditFailureRollsBackExecutionClaim()
    {
        var ledger=NewLedger(); var b=Binding();
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"activity",Now));
        Assert.True(ledger.ClaimConfirmation(id,b,Now));
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder {DataSource=DbPath,Pooling=false}.ToString());
        db.Open();
        using var cmd=db.CreateCommand();
        cmd.CommandText="CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fixture failure'); END;";
        cmd.ExecuteNonQuery();
        Assert.Throws<SqliteException>(()=>ledger.BeginExecution(id,b,Now));
        cmd.CommandText="SELECT state FROM operations;";
        Assert.Equal("CONFIRMED",cmd.ExecuteScalar());
    }

    [Fact]
    public void ExactLdapFilterEscapesMetacharacters()
    {
        Assert.Equal(@"(&(objectCategory=person)(objectClass=user)(sAMAccountName=\2a\29\28\5c))",
            ExactLdapFilter.ForSamAccountName("*)(\\"));
        Assert.Throws<ArgumentException>(()=>ExactLdapFilter.ForUpn("a\0b"));
        Assert.Contains(@"\c3\a9",ExactLdapFilter.ForUpn("é@example.invalid"));
    }

    public void Dispose()
    {
        if (System.IO.Directory.Exists(folder)) System.IO.Directory.Delete(folder,true);
    }
}
