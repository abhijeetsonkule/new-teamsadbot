using System.Text.Json;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class TeamsAuthorizationTests
{
    private static readonly Guid Tenant=Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid Actor=Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static AuthenticatedTeamsContext Context=>new(true,"msteams","personal",Tenant,Actor,"fixture-chat","fixture-message");
    private static EngineerRecord Engineer=>new(Tenant,Actor,true,true,EngineerPermissions.Status|EngineerPermissions.Unlock,1);
    private static EngineerRecord? Resolve(AuthenticatedTeamsContext c,params EngineerRecord[] records)=>
        EngineerAuthorization.Resolve(c,Tenant,records,1);
    [Fact]
    public void AuthorizedEngineerHasOnlyAssignedActions()
    {
        var e=Resolve(Context,Engineer);
        Assert.NotNull(e);
        Assert.True(EngineerAuthorization.Allows(e,CommandKind.Help));
        Assert.True(EngineerAuthorization.Allows(e,CommandKind.Status));
        Assert.True(EngineerAuthorization.Allows(e,CommandKind.Unlock));
        Assert.False(EngineerAuthorization.Allows(e,CommandKind.Reset));
    }
    [Fact]
    public void TenantActorChannelAndScopeAreMandatory()
    {
        foreach(var c in new[]{Context with{ChannelAuthenticated=false},Context with{TenantId=Guid.NewGuid()},
            Context with{ActorOid=Guid.Empty},Context with{ActorOid=Guid.NewGuid()},Context with{ChannelId="emulator"},
            Context with{ConversationType="groupChat"},Context with{ActivityId=""}})
            Assert.Null(Resolve(c,Engineer));
    }
    [Fact]
    public void RevokedGuestDuplicateAndStaleRecordsDenied()
    {
        Assert.Null(Resolve(Context,Engineer with{Active=false}));
        Assert.Null(Resolve(Context,Engineer with{VerifiedMember=false}));
        Assert.Null(Resolve(Context,Engineer with{ConfigurationRevision=2}));
        Assert.Null(Resolve(Context,Engineer,Engineer));
        Assert.Null(Resolve(Context));
    }
    [Theory]
    [InlineData("help",CommandKind.Help,null)]
    [InlineData("STATUS fixture-user",CommandKind.Status,"fixture-user")]
    [InlineData("unlock user@example.invalid",CommandKind.Unlock,"user@example.invalid")]
    [InlineData("reset fixture-user",CommandKind.Reset,"fixture-user")]
    public void ExactCommands(string text,CommandKind kind,string? target)
        =>Assert.Equal(new TeamsCommand(kind,target),TeamsCommandParser.Parse(text));
    [Theory]
    [InlineData("reset user secret")]
    [InlineData("status *")]
    [InlineData("status (user)")]
    [InlineData("help extra")]
    [InlineData("confirm_reset user")]
    [InlineData("status user\nreset other")]
    [InlineData("status user@")]
    [InlineData("status a@@example.invalid")]
    public void InvalidCommandsRejectedWithoutEcho(string text)=>Assert.Null(TeamsCommandParser.Parse(text));
    [Fact]
    public void AttachmentsDenied()=>Assert.Null(TeamsCommandParser.Parse("help",true));
    [Theory]
    [InlineData("confirm_unlock",true)]
    [InlineData("cancel",true)]
    [InlineData("confirm_reset",false)]
    [InlineData("reset",false)]
    public void CardActionsAreRestricted(string action,bool accepted)
    {
        using var doc=JsonDocument.Parse(JsonSerializer.Serialize(new{action,operationId="0123456789abcdef0123456789abcdef"}));
        Assert.Equal(accepted,TeamsCommandParser.ParseSubmit(doc.RootElement)is not null);
    }
    [Fact]
    public void CardWithExtraTargetOrDuplicateActionDenied()
    {
        using var doc=JsonDocument.Parse("""{"action":"cancel","operationId":"0123456789abcdef0123456789abcdef","target":"fixture"}""");
        using var dup=JsonDocument.Parse("""{"action":"cancel","action":"confirm_unlock","operationId":"0123456789abcdef0123456789abcdef"}""");
        Assert.Null(TeamsCommandParser.ParseSubmit(doc.RootElement));
        Assert.Null(TeamsCommandParser.ParseSubmit(dup.RootElement));
    }
}
