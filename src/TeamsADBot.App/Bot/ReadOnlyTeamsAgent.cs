using System.Text.Json;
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
        var initial=runtime.CurrentPolicy();
        var reply=new TeamsReply(TeamsReplyKind.Denied);
        if(trusted is not null&&initial is not null)
        {
            if(context.Activity.Value is not null)
            {
                var submit=TeamsCommandParser.ParseSubmit(JsonSerializer.SerializeToElement(context.Activity.Value));
                if(initial.TargetPolicy.UnlockEnabled&&submit is not null&&
                    string.IsNullOrWhiteSpace(context.Activity.Text)&&context.Activity.Attachments?.Count is not >0)
                    reply=runtime.Router().HandleSubmit(trusted,submit,ct);
            }
            else
            {
                var command=TeamsCommandParser.Parse(context.Activity.Text,context.Activity.Attachments?.Count>0);
                if(command?.Kind is (CommandKind.Help or CommandKind.Status)||
                    (command?.Kind==CommandKind.Unlock&&initial.TargetPolicy.UnlockEnabled))
                    reply=await runtime.Router().HandleAsync(trusted,context.Activity.Text,false,ct).ConfigureAwait(false);
            }
        }
        // Never release a reply obtained under a different/revoked revision.
        if(initial is null||runtime.CurrentPolicy()?.Revision!=initial.Revision)return;
        var rendered=TeamsReplyRenderer.Render(reply);
        if(rendered.Card is System.Text.Json.JsonElement card)
            await context.SendActivityAsync(new Activity{Type=ActivityTypes.Message,Text=rendered.Text,
                Attachments=[new Attachment{ContentType="application/vnd.microsoft.card.adaptive",Content=card}]},ct);
        else await context.SendActivityAsync(rendered.Text,cancellationToken:ct);
    }
}
