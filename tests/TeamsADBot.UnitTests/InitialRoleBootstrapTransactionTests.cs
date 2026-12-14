using System.Runtime.Versioning;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class InitialRoleBootstrapTransactionTests
{
    private const string Service="S-1-5-21-1-2-3-1001",Admin="S-1-5-21-1-2-3-1002";
    private static readonly string Digest=new('A',64);
    private static LocalManagerRoleRecord Record()=>new(new LocalManagerRoleSnapshot(Service,1,
        [new(Admin,LocalManagerRole.Administrator)]),Admin,Guid.NewGuid());
    private static PreparedLocalRoleBootstrap Receipt(LocalManagerRoleRecord record,string digest)=>new(record,digest,record.ApprovalReference.ToString("N"));
    [Fact]
    public void ExecutesExactlyOneOrderedBootstrap()
    {
        var record=Record();var calls=new List<string>();
        var result=InitialRoleBootstrapTransaction.Run(record,()=>true,()=>true,
            ()=>{calls.Add("stage");return Digest;},_=>true,d=>{calls.Add("intent");return Receipt(record,d);},
            _=>calls.Add("promote"),_=>{calls.Add("applied");return true;});
        Assert.Equal(new[]{"stage","intent","promote","applied"},calls);
        Assert.Equal(Digest,result.PendingSha256);
    }
    [Fact]
    public void ExistingRoleHistoryOrLostApprovalPreventsStage()
    {
        var record=Record();bool staged=false;
        void Run(bool current,bool clean)=>InitialRoleBootstrapTransaction.Run(record,()=>current,()=>clean,
            ()=>{staged=true;return Digest;},_=>true,d=>Receipt(record,d),_=>{},_=>true);
        Assert.Throws<InvalidOperationException>(()=>Run(true,false));
        Assert.Throws<UnauthorizedAccessException>(()=>Run(false,true));
        Assert.False(staged);
    }
    [Fact]
    public void UnverifiedStageNeverPreparesOrPromotes()
    {
        var record=Record();bool prepared=false,promoted=false;
        Assert.Throws<InvalidOperationException>(()=>InitialRoleBootstrapTransaction.Run(record,()=>true,()=>true,
            ()=>Digest,_=>false,d=>{prepared=true;return Receipt(record,d);},_=>promoted=true,_=>true));
        Assert.False(prepared);Assert.False(promoted);
    }
    [Fact]
    public void WrongReceiptOrRevocationAfterIntentNeverPromotes()
    {
        var record=Record();bool promoted=false;
        Assert.Throws<InvalidOperationException>(()=>InitialRoleBootstrapTransaction.Run(record,()=>true,()=>true,
            ()=>Digest,_=>true,d=>Receipt(Record(),d),_=>promoted=true,_=>true));
        bool current=true;
        Assert.Throws<UnauthorizedAccessException>(()=>InitialRoleBootstrapTransaction.Run(record,()=>current,()=>true,
            ()=>Digest,_=>true,d=>{current=false;return Receipt(record,d);},_=>promoted=true,_=>true));
        Assert.False(promoted);
    }
    [Fact]
    public void PromotionFailureOrMissingAppliedProofDoesNotRetry()
    {
        var record=Record();int promotions=0,checks=0;
        Assert.Throws<IOException>(()=>InitialRoleBootstrapTransaction.Run(record,()=>true,()=>true,
            ()=>Digest,_=>true,d=>Receipt(record,d),_=>{promotions++;throw new IOException();},_=>{checks++;return true;}));
        Assert.Equal(1,promotions);Assert.Equal(0,checks);
        Assert.Throws<InvalidOperationException>(()=>InitialRoleBootstrapTransaction.Run(record,()=>true,()=>true,
            ()=>Digest,_=>true,d=>Receipt(record,d),_=>promotions++,_=>false));
        Assert.Equal(2,promotions);
    }
    [Fact]
    public void StoppedOwnershipRequiresExactDisabledRegistrationAndZeroPid()
    {
        var plan=ServiceRegistrationPlan.Create(InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData"),
            @"FIXTURE\svc",Service,new string('A',64));
        bool Match(uint pid=0,uint type=16,uint state=1,uint start=4,string? command=null,string? sid=null)=>
            LocalManagerServiceProof.MatchesStoppedDisabled(plan,pid,type,state,start,command??plan.BinaryCommand,sid??Service);
        Assert.True(Match());
        Assert.False(Match(pid:123));Assert.False(Match(type:32));Assert.False(Match(state:4));
        Assert.False(Match(start:2));Assert.False(Match(command:plan.BinaryCommand+" --other"));Assert.False(Match(sid:Admin));
    }
    [Fact]
    public void RoleHistoryDetectsPreparedIntentWithoutRequiringApplied()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-role-history-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var ledger=new OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
            Assert.False(ledger.HasAnyLocalRoleHistory());
            ledger.PrepareLocalRoleBootstrap(Record(),Digest,()=>new(Admin,true),(_,_)=>true,()=>true,DateTimeOffset.UtcNow);
            Assert.True(ledger.HasAnyLocalRoleHistory());
        }
        finally{Directory.Delete(folder,true);}
    }
}
