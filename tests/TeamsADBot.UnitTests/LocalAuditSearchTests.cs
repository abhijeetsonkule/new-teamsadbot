using System.Text;
using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LocalAuditSearchTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-audit-search-"+Guid.NewGuid().ToString("N"));
    private const string Sid="S-1-5-21-1-2-3-1001";
    private static readonly DateTimeOffset Now=new(2026,1,1,12,0,0,TimeSpan.Zero);
    private string Db=>Path.Combine(folder,"audit.db");
    private OperationLedger Open(){Directory.CreateDirectory(folder);var ledger=new OperationLedger(Db);ledger.Initialize();return ledger;}
    private AuditSearchQuery Query(int limit=500)=>new(Now.AddDays(-1),Now.AddDays(1),Limit:limit);
    private string Seed(string type="WRITE_INTENT",string outcome="SUCCESS_VERIFIED",string? actor=null,string? target=null)
    {
        string id=Guid.NewGuid().ToString("N");
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());db.Open();
        using var cmd=db.CreateCommand();cmd.CommandText="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_oid,actor_windows_sid,target_guid,outcome,details_json,app_version)
VALUES($id,$id,$now,$now,$type,$actor,$sid,$target,$outcome,'SECRET_CANARY_NEVER_EXPORT','fixture');
""";
        cmd.Parameters.AddWithValue("$id",id);cmd.Parameters.AddWithValue("$now",Now.UtcDateTime.ToString("O"));
        cmd.Parameters.AddWithValue("$type",type);cmd.Parameters.AddWithValue("$outcome",outcome);
        cmd.Parameters.AddWithValue("$actor",(object?)actor??DBNull.Value);cmd.Parameters.AddWithValue("$sid",Sid);
        cmd.Parameters.AddWithValue("$target",(object?)target??DBNull.Value);cmd.ExecuteNonQuery();return id;
    }
    [Fact]
    public void ExactRequestActorTargetOutcomeAndDateFilters()
    {
        var ledger=Open();string actor=Guid.NewGuid().ToString("D"),target=Guid.NewGuid().ToString("D");
        string id=Seed(actor:actor,target:target);Seed();
        var result=ledger.SearchLocalAudit(Query() with{RequestId=id,ActorId=actor,TargetId=target,Outcome="SUCCESS_VERIFIED"},()=>Sid,()=>true,Now);
        var row=Assert.Single(result.Rows);Assert.Equal(id,row.EventId);Assert.Equal(actor.Replace("-",""),row.ActorOid);
        Assert.False(result.Truncated);Assert.NotNull(result.ReceiptId);
        Assert.Empty(ledger.SearchLocalAudit(new(Now.AddDays(1),Now.AddDays(2)),()=>Sid,()=>true,Now).Rows);
    }
    [Fact]
    public void RedactsRawDetailsAndUnknownEventOrOutcome()
    {
        var ledger=Open();Seed("SECRET_EVENT_CANARY","SECRET_OUTCOME_CANARY");
        var result=ledger.SearchLocalAudit(Query(),()=>Sid,()=>true,Now);
        var row=Assert.Single(result.Rows);Assert.Equal("OTHER",row.EventType);Assert.Equal("OTHER",row.Outcome);
        string json=Encoding.UTF8.GetString(ledger.PrepareLocalAuditJsonl(result));
        Assert.DoesNotContain("SECRET",json);Assert.EndsWith("\n",json);
        Assert.Throws<InvalidDataException>(()=>ledger.PrepareLocalAuditJsonl(result with{Rows=new[]{row with{EventType="SECRET"}}}));
    }
    [Fact]
    public void TruncatedResultsCannotBeExported()
    {
        var ledger=Open();Seed();Seed();
        var result=ledger.SearchLocalAudit(Query(1),()=>Sid,()=>true,Now);
        Assert.Single(result.Rows);Assert.True(result.Truncated);
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareLocalAuditJsonl(result));
    }
    [Fact]
    public void InvalidFiltersAndUnauthorizedSearchFailClosed()
    {
        var ledger=Open();Seed();
        Assert.Throws<ArgumentException>(()=>ledger.SearchLocalAudit(Query() with{RequestId="' OR 1=1"},()=>Sid,()=>true,Now));
        Assert.Throws<ArgumentException>(()=>ledger.SearchLocalAudit(Query() with{FromUtc=Now.AddDays(-40)},()=>Sid,()=>true,Now));
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.SearchLocalAudit(Query(),()=>null,()=>true,Now));
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.SearchLocalAudit(Query(),()=>Sid,()=>false,Now));
    }
    [Fact]
    public void RevocationBeforeReceiptPreventsRelease()
    {
        var ledger=Open();Seed();int calls=0;
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.SearchLocalAudit(Query(),()=>++calls==1?Sid:null,()=>true,Now));
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());db.Open();
        using var cmd=db.CreateCommand();cmd.CommandText="SELECT count(*) FROM audit_events WHERE event_type='AUDIT_SEARCH';";
        Assert.Equal(0L,Convert.ToInt64(cmd.ExecuteScalar()));
    }
    public void Dispose()=>Directory.Delete(folder,true);

    [Fact]
    public void CsvUsesTypedColumnsCrLfAndNoSecretDetails()
    {
        var ledger=Open();string id=Seed();
        var result=ledger.SearchLocalAudit(Query(),()=>Sid,()=>true,Now);
        string csv=Encoding.UTF8.GetString(ledger.PrepareLocalAuditCsv(result));
        Assert.StartsWith("EventId,RequestId,CorrelationId,Utc,Ist,EventType,Outcome,ActorOid,ActorSid,TargetId\r\n",csv);
        Assert.Contains("\""+id+"\"",csv);
        Assert.Contains("\"SUCCESS_VERIFIED\"",csv);
        Assert.DoesNotContain("SECRET",csv);
        Assert.Equal(2,csv.Split("\r\n",StringSplitOptions.RemoveEmptyEntries).Length);
    }
    [Theory]
    [InlineData("=1+1")]
    [InlineData("+1")]
    [InlineData("-1")]
    [InlineData("@SUM(1)")]
    [InlineData("\t=1")]
    public void CsvRejectsFormulaLikeOrControlFields(string value)
    {
        var ledger=Open();Seed();
        var result=ledger.SearchLocalAudit(Query(),()=>Sid,()=>true,Now);
        Assert.Throws<InvalidDataException>(()=>ledger.PrepareLocalAuditCsv(result with{Rows=new[]{result.Rows[0] with{Outcome=value}}}));
    }
    [Fact]
    public void BothFormatsRejectIncompleteResults()
    {
        var ledger=Open();Seed();Seed();
        var result=ledger.SearchLocalAudit(Query(1),()=>Sid,()=>true,Now);
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareLocalAuditCsv(result));
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareLocalAuditJsonl(result with{Rows=Array.Empty<AuditSearchRow>(),Truncated=false}));
    }
    [Fact]
    public void ExportReceiptBindsFormatHashSearchAndRejectsReplay()
    {
        var ledger=Open();Seed();
        var result=ledger.SearchLocalAudit(Query(),()=>Sid,()=>true,Now);
        var prepared=ledger.PrepareAuditReviewExport(result,AuditReviewFormat.Csv,()=>Sid,()=>true,Now);
        Assert.Equal(result.ReceiptId,prepared.Receipt.SearchReceiptId);
        Assert.EndsWith(".csv",prepared.Receipt.FileName);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(prepared.Payload)),prepared.Receipt.Sha256);
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.CompleteAuditReviewExport(prepared.Receipt,()=>Sid,()=>true,()=>false,Now));
        Assert.Throws<InvalidOperationException>(()=>ledger.CompleteAuditReviewExport(prepared.Receipt with{Format=AuditReviewFormat.Jsonl},()=>Sid,()=>true,()=>true,Now));
        string completed=ledger.CompleteAuditReviewExport(prepared.Receipt,()=>Sid,()=>true,()=>true,Now);
        Assert.NotEmpty(completed);
        Assert.Throws<InvalidOperationException>(()=>ledger.CompleteAuditReviewExport(prepared.Receipt,()=>Sid,()=>true,()=>true,Now));
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());db.Open();
        using var cmd=db.CreateCommand();cmd.CommandText="SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid WHERE e.event_type='AUDIT_EXPORT';";
        Assert.Equal(2L,Convert.ToInt64(cmd.ExecuteScalar()));
    }
    [Fact]
    public void MissingSearchReceiptOrWrongActorCannotPrepareExport()
    {
        var ledger=Open();Seed();
        var result=ledger.SearchLocalAudit(Query(),()=>Sid,()=>true,Now);
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareAuditReviewExport(result with{ReceiptId=Guid.NewGuid().ToString("N")},AuditReviewFormat.Jsonl,()=>Sid,()=>true,Now));
        Assert.Throws<InvalidOperationException>(()=>ledger.PrepareAuditReviewExport(result,AuditReviewFormat.Jsonl,()=>"S-1-5-21-1-2-3-1002",()=>true,Now));
    }
}
