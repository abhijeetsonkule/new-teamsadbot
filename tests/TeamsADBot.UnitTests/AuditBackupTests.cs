using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class AuditBackupTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-backup-"+Guid.NewGuid().ToString("N"));
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string Sid="S-1-5-21-1-2-3-1101";
    private string Db=>Path.Combine(folder,"ledger.db");
    private OperationLedger Open()
    {System.IO.Directory.CreateDirectory(folder);var ledger=new OperationLedger(Db);ledger.Initialize();return ledger;}
    private static OperationBinding Bind()=>new(Guid.NewGuid(),Guid.NewGuid(),"fixture",Guid.NewGuid(),
        "S-1-5-21-1-2-3-1001","dc.example.invalid",1,MutationKind.Unlock);
    private long Count(string sql)
    {using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());db.Open();
     using var cmd=db.CreateCommand();cmd.CommandText=sql;return Convert.ToInt64(cmd.ExecuteScalar());}
    [Fact]
    public void EncryptedSnapshotRehearsesWithoutOverwritingNewerLedger()
    {
        var ledger=Open();Assert.NotNull(ledger.CreateConfirmation(Bind(),"one",Now));
        var backup=ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now);
        Assert.Equal(new AuditBackupSummary(1,1,1),backup.Summary);
        Assert.False(backup.EncryptedImage.AsSpan().StartsWith("SQLite format 3"u8));
        Assert.NotNull(ledger.CreateConfirmation(Bind(),"two",Now.AddMinutes(1)));
        var rehearsal=ledger.RehearseEncryptedAuditBackup(backup.EncryptedImage,()=>Sid,()=>true,Now.AddMinutes(2));
        Assert.Equal(backup.Summary,rehearsal.Summary);
        Assert.Equal(2L,Count("SELECT count(*) FROM operations"));
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_events WHERE event_type='BACKUP' AND outcome='PREPARED'"));
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_events WHERE event_type='RESTORE' AND outcome='REHEARSED'"));
        Assert.Equal(2L,Count("SELECT count(*) FROM audit_export_outbox o JOIN audit_events e ON e.event_guid=o.event_guid WHERE e.event_type IN ('BACKUP','RESTORE')"));
        Assert.Single(System.IO.Directory.GetFiles(folder),x=>!x.EndsWith("-wal")&&!x.EndsWith("-shm"));
    }
    [Fact]
    public void WrongAdminOrMaintenanceDeniesBeforeBackup()
    {
        var ledger=Open();
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareEncryptedAuditBackup(()=>null,()=>true,Now));
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>false,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events"));
    }
    [Fact]
    public void CorruptEncryptedImageDeniedWithoutReceipt()
    {
        var ledger=Open();
        var backup=ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now);
        backup.EncryptedImage[backup.EncryptedImage.Length/2]^=0x80;
        Assert.ThrowsAny<CryptographicException>(()=>ledger.RehearseEncryptedAuditBackup(backup.EncryptedImage,()=>Sid,()=>true,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events WHERE event_type='RESTORE'"));
    }
    [Fact]
    public void UnknownSchemaRejected()
    {
        var ledger=Open();
        using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString()))
        {db.Open();using var cmd=db.CreateCommand();cmd.CommandText="PRAGMA user_version=99";cmd.ExecuteNonQuery();}
        Assert.Throws<InvalidDataException>(()=>ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events"));
    }
    [Fact]
    public void RevocationBeforeReceiptBlocksBackup()
    {
        var ledger=Open();int calls=0;
        Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareEncryptedAuditBackup(()=>++calls==1?Sid:null,()=>true,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events"));
    }
    [Fact]
    public void MissingLedgerIsNotCreated()
    {
        System.IO.Directory.CreateDirectory(folder);
        Assert.Throws<SqliteException>(()=>new OperationLedger(Db).PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now));
        Assert.False(File.Exists(Db));
    }
    [Fact]
    public void BackupIncludesCommittedWalPagesWithoutChangingSourceJournalMode()
    {
        var ledger=Open();
        using var keeper=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());
        keeper.Open();
        using var pragma=keeper.CreateCommand();
        pragma.CommandText="PRAGMA journal_mode;";
        Assert.Equal("wal",pragma.ExecuteScalar() as string);
        Assert.NotNull(ledger.CreateConfirmation(Bind(),"one",Now));
        Assert.NotNull(ledger.CreateConfirmation(Bind(),"two",Now));
        Assert.True(File.Exists(Db+"-wal"));
        Assert.True(new FileInfo(Db+"-wal").Length>32);
        var backup=ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now);
        Assert.Equal(new AuditBackupSummary(2,2,2),backup.Summary);
        Assert.Equal(backup.Summary,ledger.RehearseEncryptedAuditBackup(backup.EncryptedImage,()=>Sid,()=>true,Now).Summary);
        Assert.Equal("wal",pragma.ExecuteScalar() as string);
        Assert.Equal(2L,Count("SELECT count(*) FROM operations"));
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}

    private PersistedAuditBackup PersistFixture(PreparedAuditBackup backup)
    {
        string id=Guid.NewGuid().ToString("N"),hash=Convert.ToHexString(SHA256.HashData(backup.EncryptedImage));
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());db.Open();
        using var cmd=db.CreateCommand();cmd.CommandText="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
VALUES($id,$prepared,$now,$now,'BACKUP',$sid,'PERSISTED',$details,'fixture');
INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);
""";
        cmd.Parameters.AddWithValue("$id",id);cmd.Parameters.AddWithValue("$prepared",backup.ReceiptId);
        cmd.Parameters.AddWithValue("$now",Now.ToString("O"));cmd.Parameters.AddWithValue("$sid",Sid);
        cmd.Parameters.AddWithValue("$details",System.Text.Json.JsonSerializer.Serialize(new{preparedReceiptId=backup.ReceiptId,sha256=hash,bytes=backup.EncryptedImage.Length}));
        cmd.ExecuteNonQuery();
        return new(BackupFilePolicy.Name(backup.ReceiptId,false),hash,backup.Summary,backup.ReceiptId,id);
    }
    [Fact]
    public void BoundRehearsalVerifiesPersistedReceiptAndPreservesNewerOperations()
    {
        var ledger=Open();Assert.NotNull(ledger.CreateConfirmation(Bind(),"one",Now));
        var backup=ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now);
        var persisted=PersistFixture(backup);
        Assert.NotNull(ledger.CreateConfirmation(Bind(),"two",Now.AddMinutes(1)));
        var rehearsal=ledger.RehearseBoundAuditBackup(backup.EncryptedImage,persisted,()=>Sid,()=>true,Now.AddMinutes(2));
        Assert.Equal(backup.Summary,rehearsal.Summary);Assert.Equal(2L,Count("SELECT count(*) FROM operations"));
        Assert.Equal(1L,Count("SELECT count(*) FROM audit_events WHERE event_type='RESTORE' AND outcome='REHEARSED'"));
    }
    [Fact]
    public void BoundRehearsalRejectsMissingReceiptAndTamperedCiphertext()
    {
        var ledger=Open();var backup=ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now);
        var persisted=PersistFixture(backup);
        Assert.Throws<InvalidDataException>(()=>ledger.RehearseBoundAuditBackup(backup.EncryptedImage,
            persisted with{PersistedReceiptId=Guid.NewGuid().ToString("N")},()=>Sid,()=>true,Now));
        backup.EncryptedImage[0]^=1;
        Assert.Throws<InvalidDataException>(()=>ledger.RehearseBoundAuditBackup(backup.EncryptedImage,persisted,()=>Sid,()=>true,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events WHERE event_type='RESTORE'"));
    }
    [Fact]
    public void BoundRehearsalRejectsWrongActorOrSnapshotSummary()
    {
        var ledger=Open();var backup=ledger.PrepareEncryptedAuditBackup(()=>Sid,()=>true,Now);
        var persisted=PersistFixture(backup);
        Assert.Throws<InvalidDataException>(()=>ledger.RehearseBoundAuditBackup(backup.EncryptedImage,persisted,()=>"S-1-5-21-1-2-3-1102",()=>true,Now));
        Assert.Throws<InvalidDataException>(()=>ledger.RehearseBoundAuditBackup(backup.EncryptedImage,
            persisted with{Summary=new AuditBackupSummary(999,999,999)},()=>Sid,()=>true,Now));
        Assert.Equal(0L,Count("SELECT count(*) FROM audit_events WHERE event_type='RESTORE'"));
    }
}
