using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;
using Microsoft.Data.Sqlite;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class EmergencyDisableTransactionTests:IDisposable
{
    private sealed class Paths:IProtectedPathVerifier
    {public bool IsApproved(string path,bool directory)=>true;}
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-emergency-tx-"+Guid.NewGuid().ToString("N"));
    private string Marker=>Path.Combine(folder,"emergency-write-stop");
    private EmergencyWriteLatch Latch()=>new(folder,new Paths());
    public EmergencyDisableTransactionTests()=>Directory.CreateDirectory(folder);
    [Fact]
    public void StopPrecedesAuditAndPersistsAcrossInstances()
    {
        File.WriteAllBytes(Marker,[0]);string id=Guid.NewGuid().ToString("N");
        var result=EmergencyDisableTransaction.Execute(Latch(),()=>true,()=>{Assert.True(Latch().ConfirmPersistedStop());return id;});
        Assert.True(result.PersistedStop);Assert.Equal(id,result.AuditReceiptId);Assert.True(Latch().IsStopped());
    }
    [Fact]
    public void AuditFailureNeverClearsPersistedStop()
    {
        File.WriteAllBytes(Marker,[0]);
        var result=EmergencyDisableTransaction.Execute(Latch(),()=>true,()=>throw new IOException("fixture"));
        Assert.True(result.PersistedStop);Assert.Null(result.AuditReceiptId);Assert.Equal(new byte[]{1},File.ReadAllBytes(Marker));
    }
    [Fact]
    public void RevokedAuthorizationBeforeWriteDoesNotPersistOrAudit()
    {
        File.WriteAllBytes(Marker,[0]);int calls=0;bool audited=false;
        Assert.Throws<UnauthorizedAccessException>(()=>EmergencyDisableTransaction.Execute(Latch(),()=>++calls<3,
            ()=>{audited=true;return Guid.NewGuid().ToString("N");}));
        Assert.Equal(new byte[]{0},File.ReadAllBytes(Marker));Assert.False(audited);
    }
    [Fact]
    public void FailClosedMissingMarkerIsNotPersistedProof()
    {
        var latch=Latch();Assert.True(latch.IsStopped());Assert.False(latch.ConfirmPersistedStop());
        File.WriteAllBytes(Marker,[2]);Assert.False(latch.ConfirmPersistedStop());
    }
    [Fact]
    public void ReceiptAndOutboxRecordActualStopObservationOnly()
    {
        string dbPath=Path.Combine(folder,"audit.db");
        var ledger=new OperationLedger(dbPath);ledger.Initialize();
        const string actor="S-1-5-21-1-2-3-1001";
        var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordEmergencyDisable(()=>actor,()=>true,()=>false,now));
        File.WriteAllBytes(Marker,[0]);var latch=Latch();
        var result=EmergencyDisableTransaction.Execute(latch,()=>true,
            ()=>ledger.RecordEmergencyDisable(()=>actor,()=>true,latch.ConfirmPersistedStop,now));
        Assert.True(result.PersistedStop);Assert.NotNull(result.AuditReceiptId);
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=dbPath,Pooling=false}.ToString());db.Open();
        using var cmd=db.CreateCommand();cmd.CommandText="SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid WHERE e.event_type='EMERGENCY_DISABLE' AND e.outcome='MARKER_PERSISTED' AND e.actor_windows_sid=$sid AND e.event_guid=$id;";
        cmd.Parameters.AddWithValue("$sid",actor);cmd.Parameters.AddWithValue("$id",result.AuditReceiptId!);
        Assert.Equal(1L,Convert.ToInt64(cmd.ExecuteScalar()));
    }
    public void Dispose()=>Directory.Delete(folder,true);
}
