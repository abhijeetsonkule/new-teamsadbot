using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class BrowserResetBindingTests:IDisposable
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly Guid Tenant=Guid.NewGuid(),Actor=Guid.NewGuid();
    private static readonly BrowserIdentity Identity=new(true,Tenant,Actor,Now.AddMinutes(10));
    private static readonly BrowserResetApproval Approval=new(true,true,true,true,true,true);
    private static EngineerRecord Engineer=>new(Tenant,Actor,true,true,EngineerPermissions.Reset,1);
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-browser-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private (OperationLedger Ledger,OperationBinding Binding,string Id) Setup(MutationKind kind=MutationKind.ResetPassword)
    {
        System.IO.Directory.CreateDirectory(folder);var ledger=new OperationLedger(Db);ledger.Initialize();
        var b=new OperationBinding(Tenant,Actor,"original-chat",Guid.NewGuid(),"S-1-5-21-1-2-3-1001","dc.example.invalid",1,kind);
        return(ledger,b,Assert.IsType<string>(ledger.CreateConfirmation(b,"fixture",Now)));
    }
    private string Read(string sql)
    {
        using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=Db,Pooling=false}.ToString());
        db.Open();using var c=db.CreateCommand();c.CommandText=sql;return Assert.IsType<string>(c.ExecuteScalar());
    }
    [Fact]
    public void BrowserAuthorizationRequiresCurrentVerifiedEngineerAndProvider()
    {
        bool Allowed(BrowserIdentity identity,BrowserResetApproval approval,params EngineerRecord[] records)=>
            BrowserResetAuthorization.Allows(identity,Tenant,1,records,approval,Now);
        Assert.True(Allowed(Identity,Approval,Engineer));
        Assert.False(Allowed(Identity with{Authenticated=false},Approval,Engineer));
        Assert.False(Allowed(Identity with{ExpiresUtc=Now},Approval,Engineer));
        Assert.False(Allowed(Identity with{ActorOid=Guid.NewGuid()},Approval,Engineer));
        Assert.False(Allowed(Identity,Approval with{ProviderApproved=false},Engineer));
        Assert.False(Allowed(Identity,Approval,Engineer with{Active=false}));
        Assert.False(Allowed(Identity,Approval,Engineer,Engineer));
        Assert.False(Allowed(Identity,Approval,Engineer with{Permissions=EngineerPermissions.Status}));
    }
    [Fact]
    public void GetNeverClaimsAndForwardedLinkCannotRead()
    {
        var f=Setup();
        Assert.Null(f.Ledger.ReadBrowserReset(f.Id,Identity with{ActorOid=Guid.NewGuid()},1,Now));
        Assert.Null(f.Ledger.ReadBrowserReset(f.Id,Identity with{TenantId=Guid.NewGuid()},1,Now));
        Assert.Null(f.Ledger.ReadBrowserReset(f.Id,Identity,2,Now));
        Assert.Equal(f.Binding,f.Ledger.ReadBrowserReset(f.Id,Identity,1,Now)!.Binding);
        Assert.Equal("AWAITING_CONFIRMATION",Read("SELECT state FROM operations"));
    }
    [Fact]
    public void UnlockIntentNotAccessibleThroughBrowser()
    {
        var f=Setup(MutationKind.Unlock);
        Assert.Null(f.Ledger.ReadBrowserReset(f.Id,Identity,1,Now));
        Assert.Null(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,false,false,Now));
    }
    [Fact]
    public void ClaimRejectsCsrfExpiredAndUnapprovedFlags()
    {
        var f=Setup();
        Assert.Null(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,false,false,false,Now));
        Assert.Null(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,false,false,Now.AddMinutes(5)));
        Assert.Null(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval with{AutoUnlockApproved=false},true,true,false,Now));
        Assert.Null(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval with{AtomicBatchProven=false},true,false,true,Now));
        Assert.Equal("AWAITING_CONFIRMATION",Read("SELECT state FROM operations"));
    }
    [Fact]
    public void ClaimPersistsSelectedFlagsAndCannotReplay()
    {
        var f=Setup();
        var b=Assert.IsType<OperationBinding>(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,true,true,Now));
        Assert.True(b.AutoUnlock&&b.ForceChange);
        Assert.Equal("PENDING",Read("SELECT handover_status FROM operations"));
        var reopened=new OperationLedger(Db);reopened.Initialize();
        Assert.Null(reopened.ClaimBrowserReset(f.Id,b,Identity,Approval,true,true,true,Now));
        Assert.False(reopened.BeginExecution(f.Id,f.Binding,Now));
        Assert.True(reopened.BeginExecution(f.Id,b,Now));
    }
    [Theory]
    [InlineData(MutationOutcome.SuccessVerified,true)]
    [InlineData(MutationOutcome.SuccessUnverified,false)]
    [InlineData(MutationOutcome.OutcomeUnknown,false)]
    public void HandoverOutcomeSeparateAndImmutable(MutationOutcome outcome,bool maySend)
    {
        var f=Setup();var b=Assert.IsType<OperationBinding>(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,false,false,Now));
        Assert.True(f.Ledger.BeginExecution(f.Id,b,Now));
        Assert.False(f.Ledger.RecordHandover(f.Id,b,HandoverDisposition.ResponseSent,Now));
        Assert.True(f.Ledger.Complete(f.Id,outcome,Now));
        string state=Read("SELECT state FROM operations");
        Assert.Equal(maySend,f.Ledger.RecordHandover(f.Id,b,HandoverDisposition.ResponseSent,Now));
        if(!maySend)Assert.True(f.Ledger.RecordHandover(f.Id,b,HandoverDisposition.Unknown,Now));
        Assert.False(f.Ledger.RecordHandover(f.Id,b,HandoverDisposition.Failed,Now));
        Assert.Equal(state,Read("SELECT state FROM operations"));
    }
    [Fact]
    public void RestartExpiresClaimedBrowserConfirmationWithoutDispatch()
    {
        var f=Setup();var b=Assert.IsType<OperationBinding>(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,false,false,Now));
        Assert.Equal(0,f.Ledger.RecoverInterrupted(Now.AddSeconds(1)));
        Assert.Equal("EXPIRED",Read("SELECT state FROM operations"));
        Assert.Equal("EXPIRED",Read("SELECT handover_status FROM operations"));
        Assert.False(f.Ledger.BeginExecution(f.Id,b,Now.AddSeconds(2)));
    }
    [Theory]
    [InlineData(false,"OUTCOME_UNKNOWN")]
    [InlineData(true,"SUCCESS_VERIFIED")]
    public void RestartMarksPendingHandoverUnknownWithoutChangingKnownAdOutcome(bool complete,string state)
    {
        var f=Setup();var b=Assert.IsType<OperationBinding>(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,false,false,Now));
        Assert.True(f.Ledger.BeginExecution(f.Id,b,Now));
        if(complete)Assert.True(f.Ledger.Complete(f.Id,MutationOutcome.SuccessVerified,Now));
        Assert.Equal(complete?0:1,f.Ledger.RecoverInterrupted(Now.AddSeconds(1)));
        Assert.Equal(state,Read("SELECT state FROM operations"));
        Assert.Equal("UNKNOWN",Read("SELECT handover_status FROM operations"));
        Assert.False(f.Ledger.RecordHandover(f.Id,b,HandoverDisposition.ResponseSent,Now.AddSeconds(2)));
        Assert.Equal(0,f.Ledger.RecoverInterrupted(Now.AddSeconds(3)));
    }
    [Fact]
    public void RestartExpiresUnclaimedIntent()
    {
        var f=Setup();
        Assert.Equal(0,f.Ledger.RecoverInterrupted(Now.AddSeconds(1)));
        Assert.Equal("EXPIRED",Read("SELECT state FROM operations"));
        Assert.Null(f.Ledger.ClaimBrowserReset(f.Id,f.Binding,Identity,Approval,true,false,false,Now.AddSeconds(2)));
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
