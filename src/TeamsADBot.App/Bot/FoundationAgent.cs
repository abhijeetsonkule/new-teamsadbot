using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.App;
using Microsoft.Agents.Builder.State;
using Microsoft.Agents.Core.Models;

namespace TeamsADBot.App.Bot;

// Compile-first adapter target only. Even if invoked, this agent never accesses AD.
internal sealed class FoundationAgent : AgentApplication
{
    public FoundationAgent(AgentApplicationOptions options) : base(options)
    {
        OnActivity(ActivityTypes.Message, ReplyUnavailableAsync);
    }

    private static async Task ReplyUnavailableAsync(ITurnContext context, ITurnState state, CancellationToken cancellationToken)
    {
        await context.SendActivityAsync("TeamsADBot is not activated. No directory operation is available.", cancellationToken: cancellationToken);
    }
}
