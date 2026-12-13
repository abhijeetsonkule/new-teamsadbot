using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class TeamsRouterTests:IDisposable
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly Guid Tenant=Guid.NewGuid(),Actor=Guid.NewGuid(),Target=Guid.NewGuid();
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-router-"+Guid.NewGuid().ToString("N"));
    private static DirectoryAccount User=>new(Target,"S-1-5-21-1-2-3-1001","fixture-user",
        "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
        Now.AddHours(-1).ToFileTime(),Now.AddDays(-1).ToFileTime(),long.MaxValue,2,true,true,true,false,0);
    private static AuthenticatedTeamsContext Context(string id)=>new(true,"msteams","personal",Tenant,Actor,"fixture-chat",id);
    private static TeamsRuntimePolicy Policy=>new(Tenant,1,[new(Tenant,Actor,true,true,
        EngineerPermissions.Status|EngineerPermissions.Unlock|EngineerPermissions.Reset,1)],
        new("dc.example.invalid","S-1-5-21-1-2-3-1003",Guid.NewGuid(),new HashSet<string>(),new HashSet<Guid>(),null,true,true,true),
        _=>new(true,true,"S-1-5-21-1-2-3-1002",false),true,true,new Uri("https://example.invalid/"));
    private sealed class FixedClock:TimeProvider{public override DateTimeOffset GetUtcNow()=>Now;}
    private sealed class Fixture:IDirectoryReader,IDirectoryMutationSession
    {
        public DirectoryAccount Account=User;
        public int Reads,Writes;
        public Task<DirectoryAccount?> FindExactAsync(string name,CancellationToken ct)
        {Reads++;return Task.FromResult<DirectoryAccount?>(name==Account.SamAccountName?Account:null);}
        public DirectoryAccount? ReadById(Guid id)=>id==Account.ObjectId?Account:null;
        public DispatchResult Unlock(DirectoryAccount a)
        {Writes++;Account=a with{LockoutTime=0,ComputedControl=0};return DispatchResult.Accepted;}
        public DispatchResult ResetPassword(DirectoryAccount a,ReadOnlySpan<char> password)
        {Writes++;throw new InvalidOperationException("Teams must never reset");}
    }
    private (OperationLedger Ledger,Fixture Directory,TeamsCommandRouter Router) Setup(Func<TeamsRuntimePolicy>? policy=null)
    {
        System.IO.Directory.CreateDirectory(folder);
        var ledger=new OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
        var directory=new Fixture();
        return(ledger,directory,new TeamsCommandRouter(ledger,directory,directory,policy??(()=>Policy),new FixedClock()));
    }
    [Fact]
    public async Task StatusHelpAndRedelivery()
    {
        var f=Setup();
        Assert.Equal(TeamsReplyKind.Help,(await f.Router.HandleAsync(Context("help"),"help")).Kind);
        Assert.Equal(0,f.Directory.Reads);
        var status=await f.Router.HandleAsync(Context("status"),"status fixture-user");
        Assert.Equal(TeamsReplyKind.Status,status.Kind);Assert.True(status.Status!.Locked);
        Assert.Equal(TeamsReplyKind.Busy,(await f.Router.HandleAsync(Context("status"),"status fixture-user")).Kind);
        Assert.Equal(1,f.Directory.Reads);
    }
    [Fact]
    public async Task UnlockRequiresOwnedConfirmationAndOnlyExecutesOnce()
    {
        var f=Setup();
        var init=await f.Router.HandleAsync(Context("unlock"),"unlock fixture-user");
        Assert.Equal(TeamsReplyKind.UnlockConfirmation,init.Kind);Assert.Equal(0,f.Directory.Writes);
        var action=new TeamsCardAction(CardActionKind.ConfirmUnlock,init.Reference!);
        Assert.Equal(TeamsReplyKind.Denied,f.Router.HandleSubmit(Context("wrong") with{ConversationId="other"},action).Kind);
        Assert.Equal("SUCCESS_VERIFIED",f.Router.HandleSubmit(Context("confirm"),action).Outcome);
        Assert.Equal("SUCCESS_VERIFIED",f.Router.HandleSubmit(Context("repeat"),action).Outcome);
        Assert.Equal(1,f.Directory.Writes);
    }
    [Fact]
    public async Task ResetInitiationNeverDispatchesThroughTeams()
    {
        var f=Setup();var init=await f.Router.HandleAsync(Context("reset"),"reset fixture-user");
        Assert.Equal(TeamsReplyKind.ResetInitiated,init.Kind);
        Assert.Equal(TeamsReplyKind.Denied,f.Router.HandleSubmit(Context("confirm"),new(CardActionKind.ConfirmUnlock,init.Reference!)).Kind);
        Assert.Equal("CANCELLED",f.Router.HandleSubmit(Context("cancel"),new(CardActionKind.Cancel,init.Reference!)).Outcome);
        Assert.Equal(0,f.Directory.Writes);
    }
    [Fact]
    public async Task RevokedActorAndProtectedTargetDenied()
    {
        var p=Policy;var f=Setup(()=>p);
        Assert.Equal(TeamsReplyKind.Denied,(await f.Router.HandleAsync(Context("unknown") with{ActorOid=Guid.NewGuid()},"status fixture-user")).Kind);
        Assert.Equal(0,f.Directory.Reads);
        f.Directory.Account=User with{ProtectedMembership=true};
        Assert.Equal(TeamsReplyKind.Denied,(await f.Router.HandleAsync(Context("protected"),"status fixture-user")).Kind);
        f.Directory.Account=User;
        var init=await f.Router.HandleAsync(Context("unlock"),"unlock fixture-user");
        p=p with{Engineers=[]};
        Assert.Equal(TeamsReplyKind.Denied,f.Router.HandleSubmit(Context("confirm"),new(CardActionKind.ConfirmUnlock,init.Reference!)).Kind);
        Assert.Equal(0,f.Directory.Writes);
    }
    [Fact]
    public async Task ChangedStateRequiresNewConfirmation()
    {
        var f=Setup();var init=await f.Router.HandleAsync(Context("unlock"),"unlock fixture-user");
        f.Directory.Account=User with{BadPasswordCount=3};
        Assert.Equal("RECONFIRM_REQUIRED",f.Router.HandleSubmit(Context("confirm"),new(CardActionKind.ConfirmUnlock,init.Reference!)).Outcome);
        Assert.Equal(0,f.Directory.Writes);
    }
    [Fact]
    public async Task MissingOrUnsafeOriginBlocksResetBeforeDirectoryRead()
    {
        var p=Policy with{ApprovedResetOrigin=null};var f=Setup(()=>p);
        Assert.Equal(TeamsReplyKind.Denied,(await f.Router.HandleAsync(Context("missing"),"reset fixture-user")).Kind);
        p=p with{ApprovedResetOrigin=new Uri("http://example.invalid/")};
        Assert.Equal(TeamsReplyKind.Denied,(await f.Router.HandleAsync(Context("unsafe"),"reset fixture-user")).Kind);
        Assert.Equal(0,f.Directory.Reads);
        p=Policy with{ResetInitiationEnabled=false};
        Assert.Equal(TeamsReplyKind.Denied,(await f.Router.HandleAsync(Context("disabled"),"reset fixture-user")).Kind);
        Assert.Equal(TeamsReplyKind.Status,(await f.Router.HandleAsync(Context("status"),"status fixture-user")).Kind);
        Assert.Equal(0,f.Directory.Writes);
    }
    [Fact]
    public async Task CompletedBrowserResetCardReturnsSeparateHandoverReceiptOnlyToOwner()
    {
        var f=Setup();
        var initial=await f.Router.HandleAsync(Context("browser-reset"),"reset fixture-user");
        Assert.Equal(TeamsReplyKind.ResetInitiated,initial.Kind);
        string id=Assert.IsType<string>(initial.Reference);
        var owned=Assert.IsType<OwnedConfirmation>(f.Ledger.ReadOwnedConfirmation(id,Tenant,Actor,"fixture-chat",1));
        var identity=new TeamsADBot.Core.Handover.BrowserIdentity(true,Tenant,Actor,Now.AddMinutes(10));
        var approval=new TeamsADBot.Core.Handover.BrowserResetApproval(true,true,true,true,true,true);
        var binding=Assert.IsType<OperationBinding>(f.Ledger.ClaimBrowserReset(id,owned.Binding,identity,approval,true,false,false,Now));
        Assert.True(f.Ledger.BeginExecution(id,binding,Now));
        Assert.True(f.Ledger.Complete(id,MutationOutcome.SuccessVerified,Now));
        Assert.True(f.Ledger.RecordHandover(id,binding,HandoverDisposition.ResponseSent,Now));
        var action=new TeamsCardAction(CardActionKind.Cancel,id);
        var result=f.Router.HandleSubmit(Context("browser-result"),action);
        Assert.Equal("SUCCESS_VERIFIED",result.Outcome);
        Assert.Equal("RESPONSE_SENT",result.HandoverStatus);
        var rendered=TeamsReplyRenderer.Render(result);
        Assert.Contains("Browser response sent; human receipt not established.",rendered.Text);
        Assert.Equal(TeamsReplyKind.Denied,f.Router.HandleSubmit(Context("other") with{ConversationId="other"},action).Kind);
        Assert.Equal(TeamsReplyKind.Denied,f.Router.HandleSubmit(Context("wrong") with{ActorOid=Guid.NewGuid()},action).Kind);
        Assert.Equal(0,f.Directory.Writes);
    }
    public void Dispose(){if(System.IO.Directory.Exists(folder))System.IO.Directory.Delete(folder,true);}
}
