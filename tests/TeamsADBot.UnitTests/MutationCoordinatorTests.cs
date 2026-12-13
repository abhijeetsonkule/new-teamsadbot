using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class MutationCoordinatorTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026,1,1,0,0,0,TimeSpan.Zero);
    private readonly string folder = Path.Combine(Path.GetTempPath(),"teamsadbot-mutation-"+Guid.NewGuid().ToString("N"));
    private static readonly Guid Target = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static DirectoryAccount User => new(Target,"S-1-5-21-1-2-3-1001","fixture-user",
        "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
        Now.AddHours(-1).ToFileTime(),Now.AddDays(-2).ToFileTime(),long.MaxValue,2,true,true,true,false,0);
    private static OperatorIdentity Actor => new(true,true,"S-1-5-21-1-2-3-1002",false);
    private static TargetPolicy Policy => new("dc.example.invalid","S-1-5-21-1-2-3-1003",
        Guid.NewGuid(),new HashSet<string>(),new HashSet<Guid>(),null,true,true,true);
    private string Db => Path.Combine(folder,"audit.db");
    private OperationLedger Ledger()
    {
        System.IO.Directory.CreateDirectory(folder);
        var ledger = new OperationLedger(Db); ledger.Initialize(); return ledger;
    }
    private static OperationBinding Bind(MutationKind kind) =>
        new(Guid.NewGuid(),Guid.NewGuid(),"fixture",Target,User.Sid,User.DcFqdn,1,kind);
    private sealed class FixedClock : TimeProvider { public override DateTimeOffset GetUtcNow() => Now; }
    private sealed class Fixture(DirectoryAccount account) : IDirectoryMutationSession
    {
        private DirectoryAccount current = account;
        public int Writes {get;private set;}
        public bool Unknown {get;init;}
        public bool Reject {get;init;}
        public bool FailPostRead {get;init;}
        public Action? BeforeWrite {get;init;}
        public DirectoryAccount? ReadById(Guid id) => id != current.ObjectId || (Writes > 0 && FailPostRead) ? null : current;
        public DispatchResult Unlock(DirectoryAccount a)
        {
            BeforeWrite?.Invoke(); Writes++;
            if (Unknown) throw new TimeoutException();
            if (Reject) return DispatchResult.Rejected;
            current = a with { ComputedControl = 0, LockoutTime = 0 };
            return DispatchResult.Accepted;
        }
        public DispatchResult ResetPassword(DirectoryAccount a, ReadOnlySpan<char> password)
        {
            BeforeWrite?.Invoke(); Writes++;
            if (password.Length < 16) throw new InvalidOperationException();
            current = a with {PasswordLastSet = Now.ToFileTime()};
            return DispatchResult.Accepted;
        }
    }
    private string? Scalar(string sql)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder {DataSource=Db,Pooling=false}.ToString());
        db.Open(); using var cmd=db.CreateCommand(); cmd.CommandText=sql; return Convert.ToString(cmd.ExecuteScalar());
    }
    [Fact]
    public void UnlockCommitsIntentBeforeWriteAndRejectsReplay()
    {
        var ledger=Ledger(); var binding=Bind(MutationKind.Unlock);
        var id=Assert.IsType<string>(ledger.CreateConfirmation(binding,"activity",Now));
        var fixture=new Fixture(User) {BeforeWrite=()=>Assert.Equal("EXECUTING",Scalar("SELECT state FROM operations"))};
        var core=new MutationCoordinator(ledger,fixture,new FixedClock());
        Assert.Equal(CoreExecutionResult.Verified,core.Execute(id,binding,Actor,Policy,false));
        Assert.Equal(CoreExecutionResult.DuplicateOrExpired,core.Execute(id,binding,Actor,Policy,false));
        Assert.Equal(1,fixture.Writes); Assert.Equal("SUCCESS_VERIFIED",Scalar("SELECT state FROM operations"));
    }
    [Fact]
    public void AlreadyUnlockedIsNoOpWithoutWriteIntent()
    {
        var ledger=Ledger(); var binding=Bind(MutationKind.Unlock);
        var id=Assert.IsType<string>(ledger.CreateConfirmation(binding,"activity",Now));
        var fixture=new Fixture(User with {ComputedControl=0});
        Assert.Equal(CoreExecutionResult.NoOp,new MutationCoordinator(ledger,fixture,new FixedClock()).Execute(id,binding,Actor,Policy,false));
        Assert.Equal(0,fixture.Writes);
        Assert.Equal("0",Scalar("SELECT count(*) FROM audit_events WHERE event_type='WRITE_INTENT'"));
    }
    [Theory]
    [InlineData(true,false,false,CoreExecutionResult.Unknown)]
    [InlineData(false,true,false,CoreExecutionResult.Failed)]
    [InlineData(false,false,true,CoreExecutionResult.Unverified)]
    public void OutcomeDistinctions(bool unknown,bool reject,bool failRead,CoreExecutionResult expected)
    {
        var ledger=Ledger(); var binding=Bind(MutationKind.Unlock);
        var id=Assert.IsType<string>(ledger.CreateConfirmation(binding,"activity",Now));
        var fixture=new Fixture(User){Unknown=unknown,Reject=reject,FailPostRead=failRead};
        var core=new MutationCoordinator(ledger,fixture,new FixedClock());
        Assert.Equal(expected,core.Execute(id,binding,Actor,Policy,false));
        Assert.Equal(CoreExecutionResult.DuplicateOrExpired,core.Execute(id,binding,Actor,Policy,false));
        Assert.Equal(1,fixture.Writes);
    }
    [Fact]
    public void ProtectedTargetBlocksDispatch()
    {
        var ledger=Ledger(); var binding=Bind(MutationKind.Unlock);
        var id=Assert.IsType<string>(ledger.CreateConfirmation(binding,"activity",Now));
        var fixture=new Fixture(User with {ProtectedMembership=true});
        Assert.Equal(CoreExecutionResult.Blocked,new MutationCoordinator(ledger,fixture,new FixedClock()).Execute(id,binding,Actor,Policy,false));
        Assert.Equal(0,fixture.Writes);
    }
    [Fact]
    public void ResetRequiresFixtureHandoverAndKnownPolicy()
    {
        var ledger=Ledger(); var binding=Bind(MutationKind.ResetPassword);
        var fixture=new Fixture(User);
        var core=new MutationCoordinator(ledger,fixture,new FixedClock());
        var first=Assert.IsType<string>(ledger.CreateConfirmation(binding,"first",Now));
        Assert.Equal(CoreExecutionResult.Blocked,core.Execute(first,binding,Actor,Policy,false,14));
        var second=Assert.IsType<string>(ledger.CreateConfirmation(binding,"second",Now));
        Assert.Equal(CoreExecutionResult.Blocked,core.Execute(second,binding,Actor,Policy,true));
        var third=Assert.IsType<string>(ledger.CreateConfirmation(binding,"third",Now));
        Assert.Equal(CoreExecutionResult.Verified,core.Execute(third,binding,Actor,Policy,true,14));
        Assert.Equal(1,fixture.Writes);
    }
    [Fact]
    public void AuditFailurePreventsActualDispatch()
    {
        var ledger=Ledger(); var binding=Bind(MutationKind.Unlock);
        var id=Assert.IsType<string>(ledger.CreateConfirmation(binding,"activity",Now));
        using(var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString()))
        { db.Open(); using var cmd=db.CreateCommand(); cmd.CommandText="CREATE TRIGGER fail_intent BEFORE INSERT ON audit_events WHEN NEW.event_type='WRITE_INTENT' BEGIN SELECT RAISE(ABORT,'fixture'); END;"; cmd.ExecuteNonQuery(); }
        var fixture=new Fixture(User);
        Assert.Throws<SqliteException>(()=>new MutationCoordinator(ledger,fixture,new FixedClock()).Execute(id,binding,Actor,Policy,false));
        Assert.Equal(0,fixture.Writes);
    }
    [Fact]
    public void PasswordMeetsClassesAndKnownMinimum()
    {
        var chars=PasswordGenerator.Generate(24,20,"fixture-user");
        try
        {
            Assert.Equal(24,chars.Length); Assert.Contains(chars,char.IsUpper);
            Assert.Contains(chars,char.IsLower); Assert.Contains(chars,char.IsDigit);
            Assert.Contains(chars,c=>!char.IsLetterOrDigit(c));
            Assert.Throws<ArgumentOutOfRangeException>(()=>PasswordGenerator.Generate(16,20,"fixture"));
        }
        finally {Array.Clear(chars);}
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
