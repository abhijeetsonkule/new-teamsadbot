using TeamsADBot.Core.Teams;
using TeamsADBot.Core.Directory;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class TeamsCardTests
{
    private const string Id="0123456789ABCDEF0123456789ABCDEF";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static TeamsReply Reply(TeamsReplyKind kind)=>new(kind,Id,"fixture-user",
        new AccountStatus(false,true,null,false,false,null,Now,2,false),ObservedUtc:Now,ExpiresUtc:Now.AddMinutes(5));

    [Fact]
    public void StatusUsesUnknownAndNoDirectoryInternals()
    {
        var rendered=TeamsReplyRenderer.Render(Reply(TeamsReplyKind.Status));
        var json=rendered.Card!.Value.GetRawText();
        Assert.Contains("Unknown",json);Assert.Contains("queried DC only",json);
        Assert.Contains("1.4",json);Assert.DoesNotContain("DistinguishedName",json);
        Assert.DoesNotContain("S-1-",json);Assert.DoesNotContain("Action.Submit",json);
    }
    [Fact]
    public void UnlockOnlySubmitsOpaqueReference()
    {
        var card=TeamsReplyRenderer.Render(Reply(TeamsReplyKind.UnlockConfirmation)).Card!.Value;
        var actions=card.GetProperty("actions");
        Assert.Equal(2,actions.GetArrayLength());
        Assert.Equal("confirm_unlock",actions[0].GetProperty("data").GetProperty("action").GetString());
        Assert.Equal(2,actions[0].GetProperty("data").EnumerateObject().Count());
    }
    [Fact]
    public void ResetLinkUsesApprovedOriginAndNeverTeamsConfirm()
    {
        var card=TeamsReplyRenderer.Render(Reply(TeamsReplyKind.ResetInitiated),new Uri("https://example.invalid/")).Card!.Value;
        Assert.Equal("https://example.invalid/reset/"+Id,card.GetProperty("actions")[0].GetProperty("url").GetString());
        Assert.DoesNotContain("confirm_reset",card.GetRawText());
        var disabled=TeamsReplyRenderer.Render(Reply(TeamsReplyKind.ResetInitiated)).Card!.Value;
        Assert.Single(disabled.GetProperty("actions").EnumerateArray());
        Assert.DoesNotContain("Action.OpenUrl",disabled.GetRawText());
    }
    [Theory]
    [InlineData("http://example.invalid/")]
    [InlineData("https://example.invalid/other")]
    [InlineData("https://user@example.invalid/")]
    public void UnsafeOriginsNeverRenderLinks(string origin)
        =>Assert.DoesNotContain("Action.OpenUrl",TeamsReplyRenderer.Render(Reply(TeamsReplyKind.ResetInitiated),new Uri(origin)).Card!.Value.GetRawText());

    [Fact]
    public void UnexpectedNamesAndOutcomesNeverEcho()
    {
        var card=TeamsReplyRenderer.Render(Reply(TeamsReplyKind.Status) with{Username="**untrusted**"});
        Assert.DoesNotContain("untrusted",card.Card!.Value.GetRawText());
        Assert.DoesNotContain("secret-canary",TeamsReplyRenderer.Render(new(TeamsReplyKind.Outcome,Id,Outcome:"secret-canary")).Text);
    }
}
