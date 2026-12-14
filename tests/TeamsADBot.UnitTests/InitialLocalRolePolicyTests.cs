using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class InitialLocalRolePolicyTests
{
    private const string Service="S-1-5-21-1-2-3-1001";
    private const string Admin="S-1-5-21-1-2-3-1002";
    private const string Viewer="S-1-5-21-1-2-3-1003";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static LocalManagerRoleRecord Record(long revision=1)=>new(
        new LocalManagerRoleSnapshot(Service,revision,[new(Admin,LocalManagerRole.Administrator),new(Viewer,LocalManagerRole.Viewer)]),
        Admin,Guid.NewGuid());
    private static LocalManagerPeer Actor()=>new(Admin,true);
    private static void WithLedger(Action<OperationLedger,string> action)
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-current-role-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);string path=Path.Combine(folder,"audit.db");
        try{var ledger=new OperationLedger(path);ledger.Initialize();action(ledger,path);}
        finally{Directory.Delete(folder,true);}
    }
    private static PreparedLocalRoleBootstrap Prepare(OperationLedger ledger,LocalManagerRoleRecord record,byte[] envelope)=>
        ledger.PrepareLocalRoleBootstrap(record,Convert.ToHexString(SHA256.HashData(envelope)),Actor,(_,_)=>true,()=>true,Now);
    private static void Apply(OperationLedger ledger,PreparedLocalRoleBootstrap receipt)=>
        ledger.RecordAppliedLocalRoleBootstrap(receipt,Actor,(_,_)=>true,()=>true,()=>true,Now);
    private static LocalManagerRoleSnapshot? Read(OperationLedger ledger,byte[] envelope)=>
        ledger.ResolveInitialLocalRolePolicy(envelope,Service,()=>true,(_,_)=>true);

    [Fact]
    public void ExactAppliedEnvelopeAndCurrentApprovalReturnOnlyExplicitRoles()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();
            Apply(ledger,Prepare(ledger,record,bytes));
            var snapshot=Assert.IsType<LocalManagerRoleSnapshot>(Read(ledger,bytes));
            Assert.True(record.Snapshot.SameAs(snapshot));
            Assert.Equal(LocalManagerRole.Viewer,snapshot.RoleFor(Viewer));
            Assert.Null(snapshot.RoleFor(Service));
            Assert.Null(snapshot.RoleFor("S-1-5-21-1-2-3-1004"));
        });
    }
    [Fact]
    public void MissingOrPreparedOnlyReceiptDoesNotAuthorize()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();
            Assert.Null(Read(ledger,bytes));
            Prepare(ledger,record,bytes);
            Assert.Null(Read(ledger,bytes));
        });
    }
    [Fact]
    public void ReencryptedOrCorruptedRecordAndWrongServiceDeny()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();
            Apply(ledger,Prepare(ledger,record,bytes));
            Assert.Null(Read(ledger,record.Encode()));
            Assert.Null(Read(ledger,Record(2).Encode()));
            Assert.Null(ledger.ResolveInitialLocalRolePolicy(bytes,Viewer,()=>true,(_,_)=>true));
            bytes[bytes.Length/2]^=1;
            Assert.Null(Read(ledger,bytes));
            Assert.Null(Read(ledger,[]));
        });
    }
    [Fact]
    public void PendingOrUnapprovedHostAndRevokedCurrentPolicyDeny()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();
            Apply(ledger,Prepare(ledger,record,bytes));
            Assert.Null(ledger.ResolveInitialLocalRolePolicy(bytes,Service,()=>false,(_,_)=>true));
            Assert.Null(ledger.ResolveInitialLocalRolePolicy(bytes,Service,()=>true,(_,_)=>false));
            int approvals=0;
            Assert.Null(ledger.ResolveInitialLocalRolePolicy(bytes,Service,()=>true,(_,_)=>++approvals==1));
            int states=0;
            Assert.Null(ledger.ResolveInitialLocalRolePolicy(bytes,Service,()=>++states<=2,(_,_)=>true));
        });
    }
    [Fact]
    public void ApprovalReceivesExactRecordAndEncryptedDigest()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();var receipt=Prepare(ledger,record,bytes);
            Apply(ledger,receipt);
            int calls=0;
            Assert.NotNull(ledger.ResolveInitialLocalRolePolicy(bytes,Service,()=>true,(r,d)=>{
                calls++;return record.SameAs(r)&&d==receipt.PendingSha256;
            }));
            Assert.Equal(2,calls);
        });
    }
    [Fact]
    public void ConflictingBootstrapPreventsCurrentRoleEvenWithHistoricalReceipt()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();var receipt=Prepare(ledger,record,bytes);
            Apply(ledger,receipt);
            var conflict=Record();Prepare(ledger,conflict,conflict.Encode());
            Assert.True(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.Null(Read(ledger,bytes));
        });
    }
    [Fact]
    public void PreparedRoleChangeInvalidatesInitialReaderUntilReconciliation()
    {
        WithLedger((ledger,_)=>{
            var record=Record();var bytes=record.Encode();var receipt=Prepare(ledger,record,bytes);
            Apply(ledger,receipt);
            var old=Assert.IsType<LocalManagerRoleSnapshot>(Read(ledger,bytes));
            ledger.PrepareLocalRoleChange(new LocalRoleChangeRequest(1,Viewer,null,LocalRoleChangeReason.Revocation,Guid.NewGuid()),
                ()=>old,Actor,_=>true,()=>true,Now.AddSeconds(1));
            Assert.True(ledger.HasAppliedLocalRoleBootstrap(receipt));
            Assert.Null(Read(ledger,bytes));
            Assert.Null(old.ResolveCurrent(Viewer,()=>Read(ledger,bytes)));
        });
    }
    [Fact]
    public void DamagedOutboxAndUnavailableLedgerFailClosed()
    {
        WithLedger((ledger,path)=>{
            var record=Record();var bytes=record.Encode();Apply(ledger,Prepare(ledger,record,bytes));
            using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString()))
            {
                db.Open();using var cmd=db.CreateCommand();cmd.CommandText="DELETE FROM audit_export_outbox;";
                Assert.Equal(2,cmd.ExecuteNonQuery());
            }
            Assert.Null(Read(ledger,bytes));
            Assert.Null(Read(new OperationLedger(Path.Combine(Path.GetDirectoryName(path)!,"missing.db")),bytes));
        });
    }
}
