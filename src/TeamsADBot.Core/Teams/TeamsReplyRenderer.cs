using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.Core.Teams;

public sealed record RenderedTeamsReply(string Text,JsonElement? Card=null);

public static class TeamsReplyRenderer
{
    private static bool Reference(string? s)=>s is {Length:32}&&s.All(Uri.IsHexDigit);
    private static string SafeName(string? s)=>s is {Length:>0 and <=256}&&
        s.All(c=>char.IsLetterOrDigit(c)||c is '.' or '_' or '-' or '@')?s:"Account";
    private static string Yes(bool? v)=>v==true?"Yes":v==false?"No":"Unknown";
    private static string Time(DateTimeOffset? t)=>t?.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'",CultureInfo.InvariantCulture)??"Unknown";
    private static object Text(string s,bool heading=false)=>new{type="TextBlock",text=s,wrap=true,weight=heading?"Bolder":"Default"};
    private static object Fact(string title,string value)=>new{title,value};
    private static object Submit(string label,string action,string id)=>new{type="Action.Submit",title=label,data=new{action,operationId=id}};
    private static JsonElement Card(List<object> body,List<object> actions)=>JsonSerializer.SerializeToElement(new
    {type="AdaptiveCard",version="1.4",body,actions});

    public static RenderedTeamsReply Render(TeamsReply reply,Uri? approvedResetOrigin=null)
    {
        if(reply.Kind==TeamsReplyKind.Denied)return new("Access denied or account unavailable.");
        if(reply.Kind==TeamsReplyKind.Invalid)return new("Unsupported request. Use help. Do not send passwords.");
        if(reply.Kind==TeamsReplyKind.Busy)return new("Request unavailable or already processed. Check before retrying.");
        if(reply.Kind==TeamsReplyKind.Help)
        {
            var commands=new List<string>{"help"};
            if(reply.Permissions.HasFlag(EngineerPermissions.Status))commands.Add("status <username>");
            if(reply.Permissions.HasFlag(EngineerPermissions.Unlock))commands.Add("unlock <username>");
            if(reply.Permissions.HasFlag(EngineerPermissions.Reset))commands.Add("reset <username>");
            return new("Available commands: "+string.Join("; ",commands)+". On-premises AD only. Never send passwords in Teams.");
        }
        if(!Reference(reply.Reference))return new("Request unavailable.");
        string id=reply.Reference!;
        if(reply.Kind==TeamsReplyKind.Outcome)
        {
            string state=reply.Outcome switch
            {
                "SUCCESS_VERIFIED"=>"Requested AD effect verified on selected DC.",
                "SUCCESS_UNVERIFIED"=>"AD accepted; readback inconclusive. Do not blindly retry.",
                "OUTCOME_UNKNOWN"=>"Outcome unknown. Manual reconciliation required; do not retry.",
                "NO_OP"=>"No change required.",
                "FAILED"=>"Operation rejected.",
                "BLOCKED"=>"Operation blocked.",
                "EXPIRED"=>"Confirmation expired.",
                "CANCELLED"=>"Confirmation cancelled.",
                "RECONFIRM_REQUIRED"=>"Account changed. Start a new request.",
                "PARTIAL_SUCCESS"=>"Partial result. Manual reconciliation required.",
                "EXECUTING" or "CONFIRMED"=>"Operation pending.",
                _=>"Request unavailable."
            };
            string handover=reply.HandoverStatus switch
            {
                "RESPONSE_SENT"=>" Browser response sent; human receipt not established.",
                "FAILED"=>" Browser handover failed; contact support.",
                "UNKNOWN" or "EXPIRED"=>" Browser delivery uncertain or expired. No password retrieval. Contact support.",
                "PENDING"=>" Browser handover pending.",
                _=>""
            };
            return new(state+handover+" Request: "+id);
        }
        if(reply.Status is not AccountStatus status)return new("Account unavailable.");
        string user=SafeName(reply.Username);
        var body=new List<object>();
        var actions=new List<object>();
        string heading=reply.Kind switch
        {
            TeamsReplyKind.Status=>"Active Directory Account Status",
            TeamsReplyKind.UnlockConfirmation=>"Confirm account unlock",
            TeamsReplyKind.ResetInitiated=>"Secure password reset",
            _=>"Account request"
        };
        body.Add(Text(heading,true));
        body.Add(new{type="FactSet",facts=new[]{
            Fact("Account",user),Fact("Enabled",Yes(status.Disabled is null?null:!status.Disabled)),
            Fact("Locked",Yes(status.Locked)),Fact("Password expired",Yes(status.PasswordExpired)),
            Fact("Account expired",Yes(status.Expired)),Fact("Force change required",Yes(status.ForceChange)),
            Fact("Bad password count",status.BadPasswordCount?.ToString(CultureInfo.InvariantCulture) is string n?n+" (queried DC only)":"Unknown"),
            Fact("Password last set",Time(status.LastPasswordSetUtc)),Fact("Scope","Eligible"),
            Fact("Observed",Time(reply.ObservedUtc))}});
        body.Add(Text("On-premises AD only. Request: "+id));
        if(reply.Kind is TeamsReplyKind.UnlockConfirmation or TeamsReplyKind.ResetInitiated)
        {
            if(reply.ExpiresUtc is null)return new("Confirmation unavailable.");
            body.Add(Text("Expires: "+Time(reply.ExpiresUtc)));
            if(reply.Kind==TeamsReplyKind.UnlockConfirmation)
                actions.Add(Submit("Confirm unlock","confirm_unlock",id));
            else
            {
                if(IsApprovedOrigin(approvedResetOrigin))
                {
                    body.Add(Text("Sign in as the initiating engineer, confirm and reveal once in the browser. Never send a password in Teams. Use status <username> for a fresh account status if no Teams follow-up arrives."));
                    actions.Add(new{type="Action.OpenUrl",title="Open secure reset",url=new Uri(approvedResetOrigin!,"/reset/"+id).AbsoluteUri});
                }
                else body.Add(Text("Secure browser handover is unavailable. No password has been changed."));
            }
            actions.Add(Submit("Cancel","cancel",id));
        }
        string fallback=heading+": "+user+"; locked="+Yes(status.Locked)+
            "; enabled="+Yes(status.Disabled is null?null:!status.Disabled)+
            ". Request: "+id+". On-premises AD only.";
        return new(fallback,Card(body,actions));
    }

    public static bool IsApprovedOrigin(Uri? uri)=>uri is {IsAbsoluteUri:true}&&
        uri.Scheme==Uri.UriSchemeHttps&&uri.HostNameType==UriHostNameType.Dns&&
        uri.UserInfo.Length==0&&uri.Query.Length==0&&uri.Fragment.Length==0&&uri.AbsolutePath=="/";
}
