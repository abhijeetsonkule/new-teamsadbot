using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class BrowserResetCoordinatorTests:IDisposable
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly Guid Tenant=Guid.NewGuid(),Actor=Guid.NewGuid(),Target=Guid.NewGuid();
    private static readonly BrowserIdentity Identity=new(true,Tenant,Actor,Now.AddMinutes(10));
    private static DirectoryAccount User=>new(Target,"S-1-5-21-1-2-3-1001","fixture-user",
        "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
        Now.AddHours(-1).ToFileTime(),Now.AddDays(-1).ToFileTime(),long.MaxValue,2,true,true,true,false,0);
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-reset-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private sealed class Clock:TimeProvider{public override DateTimeOffset GetUtcNow()=>Now;}
    private sealed class Session:IBrowserResetSession
    {
        public DirectoryAccount Account=User;
        public int Writes;
        public DispatchResult Dispatch=DispatchResult.Accepted;
        public bool Change=true;
        public Action? OnDispatch;
        public DirectoryAccount? ReadById(Guid id)=>id==Account.ObjectId?Account:null;
        public EffectivePasswordPolicy? ReadPolicy(DirectoryAccount a)=>EffectivePasswordPolicy.Create(16,true,10,PasswordPolicySource.DomainDefault,Now);
        public DispatchResult Reset(DirectoryAccount target,ReadOnlySpan<char> password,ResetModificationPlan plan,Func<ResetDispatchEvidence> evidence)
        {
            Writes++;Assert.Equal(16,password.Length);
            if(Dispatch==DispatchResult.Accepted&&Change)
                Account=target with{PasswordLastSet=plan.WriteForceChange?0:Now.ToFileTime(),
                    LockoutTime=plan.WriteUnlock?0:target.LockoutTime,ComputedControl=plan.WriteUnlock?0:target.ComputedControl};
            OnDispatch?.Invoke();return Dispatch;
        }
        public void Dispose(){}
    }
    private BrowserRuntimePolicy policy=new(Tenant,1,[new(Tenant,Actor,true,true,EngineerPermissions.Reset,1)],
        new(true,true,true,true,true,true),
        new("dc.example.invalid","S-1-5-21-1-2-3-1003",Guid.NewGuid(),new HashSet<string>(),new HashSet<Guid>(),null,true,true,true),
        _=>new(true,true,"S-1-5-21-1-2-3-1002",false),16);
    private (OperationLedger Ledger,Session Session,BrowserResetCoordinator Coordinator,string Id) Setup()
    {
        System.IO.Directory.CreateDirectory(folder);var ledger=new OperationLedger(Db);ledger.Initialize();
        var b=new OperationBinding(Tenant,Actor,"fixture-chat",Target,User.Sid,User.DcFqdn,1,MutationKind.ResetPassword);
        string id=Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture",Now,AuditStatusSnapshot.From(User,Now)));
        var session=new Session();
        return(ledger,session,new BrowserResetCoordinator(ledger,()=>policy,(_,_)=>session,new Clock()),id);
    }
    private string Read(string sql)
    {
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());
        db.Open();using var c=db.CreateCommand();c.CommandText=sql;return Assert.IsType<string>(c.ExecuteScalar());
    }
    private static Task Never(ReadOnlyMemory<char> p,CancellationToken ct)=>throw new InvalidOperationException("Unexpected disclosure");
    [Fact]
    public async Task VerifiedOutcomeBeforeSingleResponseAndBufferCleared()
    {
        var f=Setup();ReadOnlyMemory<char> buffer=default;int sends=0;
        var result=await f.Coordinator.ExecuteAsync(f.Id,Identity,true,true,false,(p,ct)=>
        {
            Assert.Equal("SUCCESS_VERIFIED",Read("SELECT state FROM operations"));
            Assert.Equal("PENDING",Read("SELECT handover_status FROM operations"));
            Assert.Equal(16,p.Length);Assert.Contains(p.ToArray(),char.IsUpper);
            buffer=p;sends++;return Task.CompletedTask;
        });
        Assert.Equal(BrowserResetResult.VerifiedResponseSent,result);
        Assert.Equal("RESPONSE_SENT",Read("SELECT handover_status FROM operations"));
        Assert.All(buffer.ToArray(),c=>Assert.Equal('\0',c));
        Assert.Equal(0,f.Session.Account.LockoutTime);
        Assert.Equal(BrowserResetResult.Denied,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,true,false,Never));
        Assert.Equal(1,sends);Assert.Equal(1,f.Session.Writes);
    }
    [Theory]
    [InlineData(DispatchResult.Unknown,true,BrowserResetResult.Unknown)]
    [InlineData(DispatchResult.Rejected,true,BrowserResetResult.Failed)]
    [InlineData(DispatchResult.Accepted,false,BrowserResetResult.Unverified)]
    public async Task UncertainRejectedOrUnverifiedNeverReveal(DispatchResult dispatch,bool change,BrowserResetResult expected)
    {
        var f=Setup();f.Session.Dispatch=dispatch;f.Session.Change=change;
        int sends=0;
        Assert.Equal(expected,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,(p,ct)=>{sends++;return Task.CompletedTask;}));
        Assert.Equal(0,sends);Assert.Equal(1,f.Session.Writes);
        Assert.Equal(BrowserResetResult.Denied,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,Never));
        Assert.Equal(1,f.Session.Writes);
    }
    [Fact]
    public async Task WrongActorCsrfAndProviderDenialNeverDispatch()
    {
        var f=Setup();
        Assert.Equal(BrowserResetResult.Denied,await f.Coordinator.ExecuteAsync(f.Id,Identity with{ActorOid=Guid.NewGuid()},true,false,false,Never));
        Assert.Equal(BrowserResetResult.Denied,await f.Coordinator.ExecuteAsync(f.Id,Identity,false,false,false,Never));
        policy=policy with{Approval=policy.Approval with{ProviderApproved=false}};
        Assert.Equal(BrowserResetResult.Denied,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,Never));
        Assert.Equal(0,f.Session.Writes);
    }
    [Fact]
    public async Task RevocationAfterDispatchPreservesAdResultWithoutReveal()
    {
        var f=Setup();f.Session.OnDispatch=()=>policy=policy with{Engineers=[]};
        int sends=0;
        Assert.Equal(BrowserResetResult.VerifiedDeliveryUnknown,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,(p,ct)=>{sends++;return Task.CompletedTask;}));
        Assert.Equal("SUCCESS_VERIFIED",Read("SELECT state FROM operations"));
        Assert.Equal("EXPIRED",Read("SELECT handover_status FROM operations"));
        Assert.Equal(0,sends);Assert.Equal(1,f.Session.Writes);
    }
    [Fact]
    public async Task ResponseFailureDoesNotRetryOrChangeAdOutcome()
    {
        var f=Setup();int sends=0;
        Assert.Equal(BrowserResetResult.VerifiedDeliveryUnknown,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,
            (p,ct)=>{sends++;throw new IOException("synthetic disconnect");}));
        Assert.Equal("SUCCESS_VERIFIED",Read("SELECT state FROM operations"));
        Assert.Equal("UNKNOWN",Read("SELECT handover_status FROM operations"));
        Assert.Equal(BrowserResetResult.Denied,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,Never));
        Assert.Equal(1,sends);Assert.Equal(1,f.Session.Writes);
    }
    [Fact]
    public async Task AuditIntentFailurePreventsDispatch()
    {
        var f=Setup();
        using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString()))
        {db.Open();using var c=db.CreateCommand();c.CommandText="CREATE TRIGGER fail_intent BEFORE INSERT ON audit_events WHEN NEW.event_type='WRITE_INTENT' BEGIN SELECT RAISE(ABORT,'fixture'); END;";c.ExecuteNonQuery();}
        Assert.Equal(BrowserResetResult.Blocked,await f.Coordinator.ExecuteAsync(f.Id,Identity,true,false,false,Never));
        Assert.Equal(0,f.Session.Writes);
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
