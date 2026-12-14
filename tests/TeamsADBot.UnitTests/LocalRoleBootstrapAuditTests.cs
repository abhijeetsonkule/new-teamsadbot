using System.Runtime.Versioning;
using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class LocalRoleBootstrapAuditTests
{
    private const string Service="S-1-5-21-1-2-3-1001";
    private const string Admin="S-1-5-21-1-2-3-1002";
    private const string Viewer="S-1-5-21-1-2-3-1003";
    private static readonly string Digest=new('A',64);
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static LocalManagerRoleRecord Record(long revision=1,bool mappedAdmin=true,Guid? approval=null)=>
        new(new LocalManagerRoleSnapshot(Service,revision,[new(Admin,mappedAdmin?LocalManagerRole.Administrator:LocalManagerRole.Viewer)]),
            Admin,approval??Guid.NewGuid());
    private static LocalManagerPeer Actor()=>new(Admin,true);
    private static void WithLedger(Action<OperationLedger,string> action)
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-role-bootstrap-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);string path=Path.Combine(folder,"audit.db");
        try{var ledger=new OperationLedger(path);ledger.Initialize();action(ledger,path);}
        finally{Directory.Delete(folder,true);}
    }
    private static long Count(string path)
    {
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString());db.Open();
        using var cmd=db.CreateCommand();cmd.CommandText="SELECT count(*) FROM audit_events";
        return Convert.ToInt64(cmd.ExecuteScalar());
    }
    [Fact]
    public void ExactPendingRecordAndDigestHaveOneDurableReceipt()
    {
        WithLedger((ledger,path)=>{
            var record=Record();
            var receipt=ledger.PrepareLocalRoleBootstrap(record,Digest,Actor,(r,d)=>record.SameAs(r)&&d==Digest,()=>true,Now);
            Assert.Equal(record.ApprovalReference.ToString("N"),receipt.ReceiptId);
            Assert.True(ledger.HasPreparedLocalRoleBootstrap(receipt));
            Assert.False(ledger.HasPreparedLocalRoleBootstrap(receipt with{PendingSha256=new string('B',64)}));
            var altered=new LocalManagerRoleRecord(new LocalManagerRoleSnapshot(Service,1,
                [new(Admin,LocalManagerRole.Administrator),new(Viewer,LocalManagerRole.Viewer)]),Admin,record.ApprovalReference);
            Assert.False(ledger.HasPreparedLocalRoleBootstrap(receipt with{Record=altered}));
            Assert.False(ledger.HasPreparedLocalRoleBootstrap(receipt with{ReceiptId=Guid.NewGuid().ToString("N")}));
            Assert.Throws<SqliteException>(()=>ledger.PrepareLocalRoleBootstrap(record,Digest,Actor,(_,_)=>true,()=>true,Now));
            Assert.Equal(1L,Count(path));
        });
    }
    [Fact]
    public void MissingOutboxIsNotAValidIntent()
    {
        WithLedger((ledger,path)=>{
            var receipt=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString()))
            {
                db.Open();using var cmd=db.CreateCommand();cmd.CommandText="DELETE FROM audit_export_outbox";
                Assert.Equal(1,cmd.ExecuteNonQuery());
            }
            Assert.False(ledger.HasPreparedLocalRoleBootstrap(receipt));
        });
    }
    [Fact]
    public void RevokedApprovalBeforeCommitRollsBackIntent()
    {
        WithLedger((ledger,path)=>{
            int approvals=0;
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,
                (_,_)=>++approvals==1,()=>true,Now));
            Assert.Equal(0L,Count(path));
        });
    }
    [Fact]
    public void DeniesWrongActorMissingElevationAndMissingOwnership()
    {
        WithLedger((ledger,path)=>{
            var record=Record();
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareLocalRoleBootstrap(record,Digest,()=>new(Viewer,true),(_,_)=>true,()=>true,Now));
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareLocalRoleBootstrap(record,Digest,()=>new(Admin,false),(_,_)=>true,()=>true,Now));
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareLocalRoleBootstrap(record,Digest,Actor,(_,_)=>true,()=>false,Now));
            Assert.Equal(0L,Count(path));
        });
    }
    [Fact]
    public void RejectsNoninitialEmptyAdminAndMalformedDigestBindings()
    {
        WithLedger((ledger,path)=>{
            Assert.Throws<ArgumentException>(()=>ledger.PrepareLocalRoleBootstrap(Record(2),Digest,Actor,(_,_)=>true,()=>true,Now));
            Assert.Throws<ArgumentException>(()=>ledger.PrepareLocalRoleBootstrap(Record(mappedAdmin:false),Digest,Actor,(_,_)=>true,()=>true,Now));
            Assert.Throws<ArgumentException>(()=>ledger.PrepareLocalRoleBootstrap(Record(),"not-a-digest",Actor,(_,_)=>true,()=>true,Now));
            Assert.Equal(0L,Count(path));
        });
    }
    [Fact]
    public void RevocationAfterCommitLeavesHistoricalIntentNotActivation()
    {
        WithLedger((ledger,path)=>{
            var record=Record();int approvals=0;
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareLocalRoleBootstrap(record,Digest,Actor,
                (_,_)=>++approvals<=2,()=>true,Now));
            Assert.Equal(1L,Count(path));
            Assert.True(ledger.HasPreparedLocalRoleBootstrap(new(record,Digest,record.ApprovalReference.ToString("N"))));
        });
    }

    [Fact]
    public void AppliedReceiptRequiresExactIntentAndFinalFileProof()
    {
        WithLedger((ledger,path)=>{
            var receipt=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            Assert.False(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>true,()=>false,Now));
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAppliedLocalRoleBootstrap(
                receipt with{PendingSha256=new string('B',64)},Actor,(_,_)=>true,()=>true,()=>true,Now));
            Assert.Equal(1L,Count(path));
            ledger.RecordAppliedLocalRoleBootstrap(receipt,Actor,(_,_)=>true,()=>true,()=>true,Now.AddSeconds(1));
            Assert.True(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.False(ledger.HasAppliedLocalRoleBootstrap(receipt with{PendingSha256=new string('B',64)}));
            Assert.Equal(2L,Count(path));
        });
    }
    [Fact]
    public void MissingIntentAndBackdatedApplyAreRejected()
    {
        WithLedger((ledger,path)=>{
            var record=Record();
            var receipt=new PreparedLocalRoleBootstrap(record,Digest,record.ApprovalReference.ToString("N"));
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>true,()=>true,Now));
            ledger.PrepareLocalRoleBootstrap(record,Digest,Actor,(_,_)=>true,()=>true,Now);
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>true,()=>true,Now.AddSeconds(-1)));
            Assert.False(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.Equal(1L,Count(path));
        });
    }
    [Fact]
    public void OnlyOneInitialBootstrapMayBeAppliedEvenWithDifferentApproval()
    {
        WithLedger((ledger,path)=>{
            var first=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            var second=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            ledger.RecordAppliedLocalRoleBootstrap(first,Actor,(_,_)=>true,()=>true,()=>true,Now);
            foreach(var receipt in new[]{first,second})
                Assert.Throws<InvalidOperationException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                    Actor,(_,_)=>true,()=>true,()=>true,Now));
            Assert.True(ledger.HasAppliedLocalRoleBootstrap(first));
            Assert.False(ledger.HasAppliedLocalRoleBootstrap(second));
            Assert.Equal(3L,Count(path));
        });
    }
    [Fact]
    public void RevocationBeforeAppliedCommitLeavesOnlyIntent()
    {
        WithLedger((ledger,path)=>{
            var receipt=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            int approvals=0;
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>++approvals==1,()=>true,()=>true,Now));
            Assert.False(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.Equal(1L,Count(path));
        });
    }
    [Fact]
    public void AppliedOutboxLossDeniesHistoricalProofAndReapply()
    {
        WithLedger((ledger,path)=>{
            var receipt=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            ledger.RecordAppliedLocalRoleBootstrap(receipt,Actor,(_,_)=>true,()=>true,()=>true,Now);
            using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString()))
            {
                db.Open();using var cmd=db.CreateCommand();
                cmd.CommandText="DELETE FROM audit_export_outbox WHERE event_guid IN (SELECT event_guid FROM audit_events WHERE outcome='APPLIED');";
                Assert.Equal(1,cmd.ExecuteNonQuery());
            }
            Assert.False(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>true,()=>true,Now));
            Assert.Equal(2L,Count(path));
        });
    }
    [Fact]
    public void WrongActorAndLostMaintenanceDenyAppliedReceipt()
    {
        WithLedger((ledger,path)=>{
            var receipt=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                ()=>new(Viewer,true),(_,_)=>true,()=>true,()=>true,Now));
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>false,()=>true,Now));
            Assert.Equal(1L,Count(path));
        });
    }
    [Fact]
    public void PostCommitRevocationRequiresReconciliationNotReapply()
    {
        WithLedger((ledger,path)=>{
            var receipt=ledger.PrepareLocalRoleBootstrap(Record(),Digest,Actor,(_,_)=>true,()=>true,Now);
            int checks=0;
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>true,()=>++checks<=2,Now));
            Assert.True(ledger.HasAppliedLocalRoleBootstrap(receipt)); // Historical evidence, not current authorization.
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAppliedLocalRoleBootstrap(receipt,
                Actor,(_,_)=>true,()=>true,()=>true,Now));
            Assert.Equal(2L,Count(path));
        });
    }
}
