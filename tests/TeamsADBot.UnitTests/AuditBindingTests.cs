using Microsoft.Data.Sqlite;
using System.Text.Json;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class AuditBindingTests : IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-binding-"+Guid.NewGuid().ToString("N"));
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private string Db=>Path.Combine(folder,"ledger.db");
    private OperationLedger Open()
    {
        System.IO.Directory.CreateDirectory(folder);
        var ledger=new OperationLedger(Db);ledger.Initialize();return ledger;
    }
    private static OperationBinding Bind()=>new(Guid.NewGuid(),Guid.NewGuid(),"fixture",Guid.NewGuid(),
        "S-1-5-21-1-2-3-1001","dc.example.invalid",1,MutationKind.ResetPassword);
    private static AuditStatusSnapshot Snapshot(bool locked)=>new(true,locked,false,false,false,2,
        Now.AddDays(-2),false,Now,true);
    private string Read(string sql)
    {
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());
        db.Open();using var cmd=db.CreateCommand();cmd.CommandText=sql;
        return Assert.IsType<string>(cmd.ExecuteScalar());
    }
    [Fact]
    public void ResetFlagsAreBoundToOriginalConfirmation()
    {
        var ledger=Open();var b=Bind() with{AutoUnlock=true};
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture",Now));
        Assert.Null(ledger.CreateConfirmation(b with{AutoUnlock=false},"fixture",Now));
        Assert.False(ledger.ClaimConfirmation(id,b with{ForceChange=true},Now));
        Assert.True(ledger.ClaimConfirmation(id,b,Now));
        Assert.False(ledger.BeginExecution(id,b with{AutoUnlock=false},Now));
        using var json=JsonDocument.Parse(Read("SELECT requested_flags_json FROM operations"));
        Assert.True(json.RootElement.GetProperty("autoUnlock").GetBoolean());
        Assert.False(json.RootElement.GetProperty("forceChange").GetBoolean());
    }
    [Fact]
    public void UnlockCannotRequestResetFlags()
    {
        var ledger=Open();var b=Bind() with{Action=MutationKind.Unlock,ForceChange=true};
        Assert.Throws<ArgumentException>(()=>ledger.CreateConfirmation(b,"fixture",Now));
    }
    [Fact]
    public void PreAndPostSnapshotsPersistWithOutcome()
    {
        var ledger=Open();var b=Bind();
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture",Now));
        Assert.True(ledger.ClaimConfirmation(id,b,Now));
        Assert.True(ledger.BeginExecution(id,b,Now,Snapshot(true)));
        Assert.True(ledger.Complete(id,MutationOutcome.SuccessVerified,Now,Snapshot(false)));
        using var pre=JsonDocument.Parse(Read("SELECT pre_status_json FROM operations"));
        using var post=JsonDocument.Parse(Read("SELECT post_status_json FROM operations"));
        Assert.True(pre.RootElement.GetProperty("Locked").GetBoolean());
        Assert.False(post.RootElement.GetProperty("Locked").GetBoolean());
        Assert.Equal("VERIFIED",Read("SELECT verification_status FROM operations"));
        Assert.False(ledger.Complete(id,MutationOutcome.Failed,Now,Snapshot(true)));
    }
    [Fact]
    public void MissingPostDoesNotBecomeVerifiedByDefault()
    {
        var ledger=Open();var b=Bind();
        var id=Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture",Now));
        Assert.True(ledger.ClaimConfirmation(id,b,Now));
        Assert.True(ledger.BeginExecution(id,b,Now,Snapshot(true)));
        Assert.True(ledger.Complete(id,MutationOutcome.SuccessUnverified,Now));
        Assert.Equal("UNVERIFIED",Read("SELECT verification_status FROM operations"));
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
