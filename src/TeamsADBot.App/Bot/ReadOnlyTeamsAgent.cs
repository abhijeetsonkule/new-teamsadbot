using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.App;
using Microsoft.Agents.Builder.State;
using Microsoft.Agents.Core.Models;
using TeamsADBot.App.Hosting;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Bot;

// No submit or write command path. Only invoked behind the public ABS JWT
// and exact current installed read-only policy in FoundationHost.
internal sealed class ReadOnlyTeamsAgent:AgentApplication
{
    private readonly WindowsReadOnlyRuntime runtime;
    public ReadOnlyTeamsAgent(AgentApplicationOptions options,WindowsReadOnlyRuntime runtime):base(options)
    {
        this.runtime=runtime;OnActivity(ActivityTypes.Message,Handle);
    }
    private async Task Handle(ITurnContext context,ITurnState state,CancellationToken ct)
    {
        var trusted=TeamsRoutingAgent.TryContext(context.Activity);
        var command=TeamsCommandParser.Parse(context.Activity.Text,context.Activity.Attachments?.Count>0);
        var reply=trusted is not null&&runtime.Current()&&context.Activity.Value is null&&
            command?.Kind is (CommandKind.Help or CommandKind.Status)?
            await runtime.Router().HandleAsync(trusted,context.Activity.Text,false,ct).ConfigureAwait(false):
            new TeamsReply(TeamsReplyKind.Denied);
        // A revoked policy never releases the previously read status.
        if(!runtime.Current())return;
        var rendered=TeamsReplyRenderer.Render(reply);
        if(rendered.Card is System.Text.Json.JsonElement card)
            await context.SendActivityAsync(new Activity{Type=ActivityTypes.Message,Text=rendered.Text,
                Attachments=[new Attachment{ContentType="application/vnd.microsoft.card.adaptive",Content=card}]},ct);
        else await context.SendActivityAsync(rendered.Text,cancellationToken:ct);
    }
}
