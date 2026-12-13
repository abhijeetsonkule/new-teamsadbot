using System.Text.Json;
using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class AuditLifecycleTests : IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-audit-"+Guid.NewGuid().ToString("N"));
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private string Db=>Path.Combine(folder,"ledger.db");
    private OperationLedger Open()
    {
        System.IO.Directory.CreateDirectory(folder);
        var ledger=new OperationLedger(Db);ledger.Initialize();return ledger;
    }
    private static OperationBinding Bind()=>new(Guid.NewGuid(),Guid.NewGuid(),"fixture",Guid.NewGuid(),
        "S-1-5-21-1-2-3-1001","dc.example.invalid",1,MutationKind.Unlock);
    private long Count(string sql)
    {
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());
        db.Open();using var cmd=db.CreateCommand();cmd.CommandText=sql;return Convert.ToInt64(cmd.ExecuteScalar());
    }
    [Fact]
    public void CancellationAndExpiryConsumeConfirmation()
    {
        var ledger=Open();var b=Bind();
        var cancel=Assert.IsType<string>(ledger.CreateConfirmation(b,"cancel",Now));
        Assert.False(ledger.CancelConfirmation(cancel,b with{ActorId=Guid.NewGuid()},Now));
        Assert.True(ledger.CancelConfirmation(cancel,b,Now));
        Assert.False(ledger.ClaimConfirmation(cancel,b,Now));
        var expire=Assert.IsType<string>(ledger.CreateConfirmation(b,"expire",Now));
        Assert.Equal(1,ledger.ExpireConfirmations(Now.AddMinutes(5)));
        Assert.Equal(0,ledger.ExpireConfirmations(Now.AddMinutes(6)));
        Assert.False(ledger.ClaimConfirmation(expire,b,Now.AddMinutes(6)));
        Assert.Equal(2L,Count("SELECT count(*) FROM operations WHERE state IN ('CANCELLED','EXPIRED')"));
    }
    [Fact]
    public void ConfirmationRatePersistsAndRedeliveryDoesNotConsumeSlot()
    {
        var ledger=Open();var b=Bind();
        var first=Assert.IsType<string>(ledger.CreateConfirmation(b,"first",Now));
        for(int i=0;i<4;i++)Assert.NotNull(ledger.CreateConfirmation(b,"other"+i,Now));
        ledger=Open();
        Assert.Null(ledger.CreateConfirmation(b,"sixth",Now));
        Assert.Equal(first,ledger.CreateConfirmation(b,"first",Now));
        Assert.Null(ledger.CreateConfirmation(b with{ActorId=Guid.NewGuid()},"first",Now));
        Assert.NotNull(ledger.CreateConfirmation(b,"later",Now.AddMinutes(1)));
    }
    [Fact]
    public void ConcurrentIntentsBoundedToFour()
    {
        var ledger=Open();
        for(int i=0;i<5;i++)
        {
            var b=Bind();
            var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"activity",Now));
            Assert.True(ledger.ClaimConfirmation(id,b,Now));
            Assert.Equal(i<4,ledger.BeginExecution(id,b,Now));
        }
        Assert.Equal(4L,Count("SELECT count(*) FROM operations WHERE state='EXECUTING'"));
    }
    [Fact]
    public void ResetHourlyLimitPersistsAcrossRestart()
    {
        var ledger=Open();var b=Bind() with{Action=MutationKind.ResetPassword};
        for(int i=0;i<11;i++)
        {
            var time=Now.AddMinutes(i);
            var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"reset"+i,time));
            Assert.True(ledger.ClaimConfirmation(id,b,time));
            Assert.Equal(i<10,ledger.BeginExecution(id,b,time));
            if(i<10)Assert.True(ledger.Complete(id,MutationOutcome.Failed,time));
            ledger=Open();
        }
        Assert.Equal(10L,Count("SELECT count(*) FROM operations WHERE started_utc IS NOT NULL"));
    }
    [Fact]
    public void JsonlFlushAndAcknowledgeIsRestartSafe()
    {
        var ledger=Open();var b=Bind();
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture-private-activity",Now));
        Assert.True(ledger.CancelConfirmation(id,b,Now));
        var result=ledger.ExportPending(folder,Now);
        Assert.Equal(2,result.Exported);Assert.False(result.Blocked);
        Assert.Equal(0,Open().ExportPending(folder,Now).Exported);
        var lines=File.ReadAllLines(Path.Combine(folder,"audit-2026-01-01.jsonl"));
        Assert.Equal(2,lines.Length);
        foreach(var line in lines)
        {
            using var json=JsonDocument.Parse(line);
            Assert.True(json.RootElement.TryGetProperty("EventGuid",out _));
            Assert.DoesNotContain("fixture-private-activity",line);
        }
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL"));
    }
    [Fact]
    public void TruncatedTailPreservedAndOutboxRetained()
    {
        var ledger=Open();var b=Bind();
        Assert.NotNull(ledger.CreateConfirmation(b,"fixture",Now));
        var file=Path.Combine(folder,"audit-2026-01-01.jsonl");
        File.WriteAllText(file,"partial");
        var result=ledger.ExportPending(folder,Now);
        Assert.True(result.Blocked);Assert.Equal("AUDIT_TRUNCATED_TAIL",result.ErrorCode);
        Assert.Equal("partial",File.ReadAllText(file));
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL AND attempt_count=1"));
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
