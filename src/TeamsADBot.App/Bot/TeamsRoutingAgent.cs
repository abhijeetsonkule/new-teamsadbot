using System.Text.Json;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.App;
using Microsoft.Agents.Builder.State;
using Microsoft.Agents.Core.Models;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Bot;

// Candidate SDK agent. Register ONLY on an authenticated, channel-validated
// adapter route. The release host remains closed. No native adapter is wired.
internal sealed class TeamsRoutingAgent : AgentApplication
{
    private readonly TeamsCommandRouter router;
    public TeamsRoutingAgent(AgentApplicationOptions options,TeamsCommandRouter router):base(options)
    {
        this.router=router;
        OnActivity(ActivityTypes.Message,HandleMessage);
    }

    private async Task HandleMessage(ITurnContext context,ITurnState state,CancellationToken ct)
    {
        var a=context.Activity;
        var trusted=TryContext(a);
        TeamsReply reply;
        if(trusted is null)reply=new(TeamsReplyKind.Denied);
        else if(a.Value is not null)
        {
            // Only the documented message + Action.Submit shape is supported
            // here; invoke variants must be independently verified before use.
            var submit=TeamsCommandParser.ParseSubmit(JsonSerializer.SerializeToElement(a.Value));
            reply=submit is null||!string.IsNullOrWhiteSpace(a.Text)||a.Attachments?.Count>0
                ?new(TeamsReplyKind.Invalid):router.HandleSubmit(trusted,submit,ct);
        }
        else reply=await router.HandleAsync(trusted,a.Text,a.Attachments?.Count>0,ct);
        // Only the router's protected runtime policy can supply a reset origin.
        // Never use activity URL, submitted data, Host or forwarded headers.
        var rendered=TeamsReplyRenderer.Render(reply,reply.ResetOrigin);
        if(rendered.Card is JsonElement card)
        {
            var message=new Activity{Type=ActivityTypes.Message,Text=rendered.Text,
                Attachments=[new Attachment{ContentType="application/vnd.microsoft.card.adaptive",Content=card}]};
            await context.SendActivityAsync(message,ct);
        }
        else await context.SendActivityAsync(rendered.Text,cancellationToken:ct);
    }

    internal static AuthenticatedTeamsContext? TryContext(IActivity a)
    {
        if(a.From is null||a.Conversation is null||a.Recipient is null||
            !Guid.TryParse(Convert.ToString(a.From.AadObjectId),out var actor)||actor==Guid.Empty)
            return null;
        string? conversationTenant=Convert.ToString(a.Conversation.TenantId);
        Guid tenant=Guid.Empty;
        if(!string.IsNullOrEmpty(conversationTenant)&&
            (!Guid.TryParse(conversationTenant,out tenant)||tenant==Guid.Empty))return null;
        if(a.ChannelData is not null)
        {
            var data=JsonSerializer.SerializeToElement(a.ChannelData);
            if(data.ValueKind!=JsonValueKind.Object)return null;
            if(data.TryGetProperty("tenant",out var t))
            {
                if(t.ValueKind!=JsonValueKind.Object||!t.TryGetProperty("id",out var id)||
                    id.ValueKind!=JsonValueKind.String||!Guid.TryParse(id.GetString(),out var channelTenant)||
                    channelTenant==Guid.Empty||(tenant!=Guid.Empty&&tenant!=channelTenant))return null;
                tenant=channelTenant;
            }
        }
        if(tenant==Guid.Empty)return null;
        // True is authorized by the enclosing authenticated SDK HTTP route,
        // not by a field in the activity. No route is registered in release.
        return new(true,Convert.ToString(a.ChannelId)??"",Convert.ToString(a.Conversation.ConversationType)??"",
            tenant,actor,a.Conversation.Id??"",a.Id??"");
    }
}
