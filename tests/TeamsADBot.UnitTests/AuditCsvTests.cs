using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class AuditCsvTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-csv-"+Guid.NewGuid().ToString("N"));
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string Sid="S-1-5-21-1-2-3-1101";
    private string Db=>Path.Combine(folder,"ledger.db");
    private OperationLedger Open()
    {System.IO.Directory.CreateDirectory(folder);var ledger=new OperationLedger(Db);ledger.Initialize();return ledger;}
    private static OperationBinding Bind()=>new(Guid.NewGuid(),Guid.NewGuid(),"fixture",Guid.NewGuid(),
        "S-1-5-21-1-2-3-1001","dc.example.invalid",1,MutationKind.Unlock);
    private static AuditCsvFilter Filter()=>new(Now,Now.AddDays(1));
    private long Count(string sql)
    {using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());db.Open();
     using var cmd=db.CreateCommand();cmd.CommandText=sql;return Convert.ToInt64(cmd.ExecuteScalar());}
    [Fact]
    public void FilteredExportHasSafeFieldsIstAndDurableReceipt()
    {
        var ledger=Open();var b=Bind();var other=Bind();
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"private-activity",Now));
        Assert.NotNull(ledger.CreateConfirmation(other,"other-activity",Now));
        var result=ledger.PrepareAuditCsv(Filter() with{ActorOid=b.ActorId,TargetGuid=b.TargetId,OperationId=id,Outcome="AWAITING_CONFIRMATION"},()=>Sid,Now);
        Assert.Equal(1,result.Rows);Assert.Contains(id,result.Csv);Assert.Contains("+05:30",result.Csv);
        Assert.DoesNotContain("private-activity",result.Csv);Assert.DoesNotContain(b.DcFqdn,result.Csv);
        Assert.DoesNotContain(other.ActorId.ToString("D"),result.Csv);
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_events WHERE event_type='AUDIT_EXPORT' AND outcome='PREPARED'"));
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_export_outbox o JOIN audit_events e ON o.event_guid=e.event_guid WHERE e.event_type='AUDIT_EXPORT'"));
    }
    [Fact]
    public void UnauthorizedOrRevokedExportDoesNotReturnData()
    {
        var ledger=Open();Assert.NotNull(ledger.CreateConfirmation(Bind(),"fixture",Now));
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareAuditCsv(Filter(),()=>null,Now));
        int calls=0;
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareAuditCsv(Filter(),()=>++calls==1?Sid:null,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events WHERE event_type='AUDIT_EXPORT'"));
    }
    [Fact]
    public void RevocationAfterCommitWithholdsDataButKeepsPreparationReceipt()
    {
        var ledger=Open();int calls=0;
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareAuditCsv(Filter(),()=>++calls<=2?Sid:null,Now));
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_events WHERE event_type='AUDIT_EXPORT'"));
    }
    [Fact]
    public void OverflowRequiresNarrowerFilterRatherThanSilentTruncation()
    {
        var ledger=Open();Assert.NotNull(ledger.CreateConfirmation(Bind(),"one",Now));Assert.NotNull(ledger.CreateConfirmation(Bind(),"two",Now));
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareAuditCsv(Filter() with{MaximumRows=1},()=>Sid,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events WHERE event_type='AUDIT_EXPORT'"));
    }
    [Fact]
    public void InvalidFiltersRejected()
    {
        var ledger=Open();
        Assert.Throws<ArgumentException>(()=>ledger.PrepareAuditCsv(Filter() with{UntilUtc=Now.AddDays(91)},()=>Sid,Now));
        Assert.Throws<ArgumentException>(()=>ledger.PrepareAuditCsv(Filter() with{Outcome="x' OR 1=1"},()=>Sid,Now));
        Assert.Throws<ArgumentException>(()=>ledger.PrepareAuditCsv(Filter() with{OperationId="bad"},()=>Sid,Now));
    }
    [Fact]
    public void CorruptTypedRowIsRejectedWithoutDisclosure()
    {
        var ledger=Open();Assert.NotNull(ledger.CreateConfirmation(Bind(),"one",Now));
        using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString()))
        {db.Open();using var cmd=db.CreateCommand();cmd.CommandText="UPDATE audit_events SET event_type='=fixture'";cmd.ExecuteNonQuery();}
        Assert.Throws<InvalidDataException>(()=>ledger.PrepareAuditCsv(Filter(),()=>Sid,Now));
    }
    [Fact]
    public void MissingLedgerBlocksExportWithoutCreatingDatabase()
    {
        System.IO.Directory.CreateDirectory(folder);
        Assert.Throws<SqliteException>(()=>new OperationLedger(Db).PrepareAuditCsv(Filter(),()=>Sid,Now));
        Assert.False(File.Exists(Db));
    }
    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-21-1-2-3")]
    [InlineData("S-1-5-21-1-2-3-4294967296")]
    [InlineData("S-1-5-21-1-2-3-+1101")]
    [InlineData("S-1-5-21-1-2-3-1101-99")]
    public void MalformedOrBuiltinAdministratorSidRejected(string sid)
    {
        var ledger=Open();
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareAuditCsv(Filter(),()=>sid,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events WHERE event_type='AUDIT_EXPORT'"));
    }
    [Fact]
    public void CanonicalUtcAndHalfOpenIntervalArePreserved()
    {
        var ledger=Open();
        var start=Assert.IsType<string>(ledger.CreateConfirmation(Bind(),"start",Now));
        var end=Assert.IsType<string>(ledger.CreateConfirmation(Bind(),"end",Now.AddDays(1)));
        var result=ledger.PrepareAuditCsv(Filter(),()=>Sid,Now.AddDays(2));
        Assert.Equal(1,result.Rows);
        Assert.Contains(start,result.Csv);Assert.DoesNotContain(end,result.Csv);
        Assert.Contains("2026-01-01T00:00:00.0000000Z",result.Csv);
        Assert.Contains("2026-01-01T05:30:00.0000000+05:30",result.Csv);
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
