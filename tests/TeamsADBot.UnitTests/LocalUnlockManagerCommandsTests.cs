using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class LocalUnlockManagerCommandsTests
{
    private const string Sid="S-1-5-21-1-2-3-1101",Other="S-1-5-21-1-2-3-1102";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private readonly UnlockServiceChallenge challenge=new(Guid.NewGuid(),new(Guid.NewGuid(),3,new string('A',64),
        new string('B',64),new string('C',64),Guid.NewGuid(),Now,Now.AddMinutes(30)),Now.AddMinutes(2));
    private readonly string receipt=Guid.NewGuid().ToString("N");
    private int issued,acked,revoked;
    private LocalUnlockManagerCommands Commands()=>new(
        admin=>{Assert.True(admin());issued++;return challenge;},
        (c,r,admin)=>{Assert.Equal(challenge,c);Assert.Equal(receipt,r);Assert.True(admin());acked++;return true;},
        ()=>revoked++);
    private static MemoryStream Request(byte[] bytes)
    {var s=new MemoryStream();s.Write(bytes);s.Position=0;return s;}
    private static Task Serve(Stream s,LocalUnlockManagerCommands commands,Func<LocalManagerPeer?>? peer=null,
        Func<string,LocalManagerRole?>? role=null)=>LocalManagerProtocol.ServeOverviewOnceAsync(s,
        peer??(()=>new(Sid,true)),role??(_=>LocalManagerRole.Administrator),
        ()=>throw new InvalidOperationException("No overview"),default,commands);
    [Fact]
    public async Task FixedIssueAndAckUseServerOwnedBindingAcrossConnections()
    {
        var commands=Commands();using var s=Request(LocalUnlockManagerCommands.IssueRequest());await Serve(s,commands);
        Assert.Equal(1,issued);var bytes=s.ToArray();Assert.Equal(112,bytes.Length);
        Assert.Equal(challenge.ChallengeId,new Guid(bytes.AsSpan(16,16)));
        Assert.Equal(challenge.Binding.ServiceInstance,new Guid(bytes.AsSpan(32,16)));
        Assert.Equal(challenge.Binding.ApprovalId,new Guid(bytes.AsSpan(48,16)));
        using var a=Request(LocalUnlockManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));await Serve(a,commands);
        Assert.True(LocalUnlockManagerCommands.IsAcknowledged(a.ToArray().AsSpan(40)));Assert.Equal(1,acked);Assert.Equal(0,revoked);
        using var replay=Request(LocalUnlockManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(replay,commands));Assert.Equal(1,acked);
    }
    [Theory]
    [InlineData(false,true)]
    [InlineData(true,false)]
    [InlineData(false,false)]
    public async Task ViewerOrNonElevatedAdminCannotIssue(bool elevated,bool admin)
    {
        using var s=Request(LocalUnlockManagerCommands.IssueRequest());var commands=Commands();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(s,commands,()=>new(Sid,elevated),
            _=>admin?LocalManagerRole.Administrator:LocalManagerRole.Viewer));Assert.Equal(0,issued);
    }
    [Fact]
    public async Task DifferentMappedAdminCannotAcknowledgeOriginalChallenge()
    {
        var commands=Commands();using var s=Request(LocalUnlockManagerCommands.IssueRequest());await Serve(s,commands);
        using var a=Request(LocalUnlockManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(a,commands,()=>new(Other,true)));
        Assert.Equal(0,acked);
    }
    [Fact]
    public async Task TruncatedAckDoesNotCallHandler()
    {
        var commands=Commands();using var s=Request(LocalUnlockManagerCommands.IssueRequest());await Serve(s,commands);
        using var a=Request(LocalUnlockManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt)[..25]);
        await Assert.ThrowsAsync<EndOfStreamException>(()=>Serve(a,commands));Assert.Equal(0,acked);
    }
    [Fact]
    public async Task WrongChallengeCannotCallHandler()
    {
        var commands=Commands();using var s=Request(LocalUnlockManagerCommands.IssueRequest());await Serve(s,commands);
        using var a=Request(LocalUnlockManagerCommands.AcknowledgeRequest(Guid.NewGuid(),receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(a,commands));Assert.Equal(0,acked);
    }
    [Fact]
    public async Task AuthorityLossAfterIssueRevokesTransition()
    {
        bool active=true;var commands=new LocalUnlockManagerCommands(admin=>{Assert.True(admin());active=false;return challenge;},
            (_,_,_)=>false,()=>revoked++);
        using var s=Request(LocalUnlockManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(s,commands,()=>active?new(Sid,true):null));
        Assert.Equal(1,revoked);Assert.Equal(8L,s.Length);
    }
    [Fact]
    public async Task AuthorityLossAfterAckRevokesTransition()
    {
        bool active=true;var commands=new LocalUnlockManagerCommands(_=>challenge,(_,_,_)=>{active=false;return true;},()=>revoked++);
        using var s=Request(LocalUnlockManagerCommands.IssueRequest());await Serve(s,commands);
        using var a=Request(LocalUnlockManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(a,commands,()=>active?new(Sid,true):null));
        Assert.Equal(1,revoked);Assert.Equal(40L,a.Length);
    }
}
