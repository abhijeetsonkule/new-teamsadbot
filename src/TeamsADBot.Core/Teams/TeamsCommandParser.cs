using System.Text.Json;

namespace TeamsADBot.Core.Teams;

public sealed record TeamsCommand(CommandKind Kind,string? Target);
public enum CardActionKind { ConfirmUnlock, Cancel }
public sealed record TeamsCardAction(CardActionKind Kind,string OperationId);

public static class TeamsCommandParser
{
    // Adapter must remove only verified recipient mentions before calling.
    // Reject unsupported syntax rather than guessing intent or echoing content.
    public static TeamsCommand? Parse(string? text,bool hasAttachments=false)
    {
        if(hasAttachments||string.IsNullOrWhiteSpace(text)||text.Length>320||text.Any(char.IsControl))return null;
        var pieces=text.Split(' ',StringSplitOptions.RemoveEmptyEntries);
        if(pieces.Length==1&&pieces[0].Equals("help",StringComparison.OrdinalIgnoreCase))
            return new(CommandKind.Help,null);
        if(pieces.Length!=2)return null;
        CommandKind? kind=pieces[0].ToLowerInvariant() switch
        {"status"=>CommandKind.Status,"unlock"=>CommandKind.Unlock,"reset"=>CommandKind.Reset,_=>null};
        string target=pieces[1];
        if(kind is null||target.Length is <1 or >256||target.Any(c=>!char.IsLetterOrDigit(c)&&c is not ('.' or '_' or '-' or '@')))
            return null;
        int at=target.IndexOf('@');
        if(at>=0&&(at==0||at==target.Length-1||at!=target.LastIndexOf('@')||
            !target[(at+1)..].Contains('.')))return null;
        return new(kind.Value,target);
    }

    // Only opaque operation references accepted; no target, actor, flags,
    // password, arbitrary JSON or Teams confirm-reset command.
    public static TeamsCardAction? ParseSubmit(JsonElement data)
    {
        if(data.ValueKind!=JsonValueKind.Object)return null;
        string? action=null,id=null;
        foreach(var p in data.EnumerateObject())
        {
            if(p.Value.ValueKind!=JsonValueKind.String)return null;
            if(p.Name=="action"&&action is null)action=p.Value.GetString();
            else if(p.Name=="operationId"&&id is null)id=p.Value.GetString();
            else return null;
        }
        if(id is not {Length:32}||!id.All(Uri.IsHexDigit))return null;
        return action switch
        {
            "confirm_unlock"=>new(CardActionKind.ConfirmUnlock,id.ToUpperInvariant()),
            "cancel"=>new(CardActionKind.Cancel,id.ToUpperInvariant()),
            _=>null
        };
    }
}
