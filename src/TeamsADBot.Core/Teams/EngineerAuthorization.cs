namespace TeamsADBot.Core.Teams;

[Flags]
public enum EngineerPermissions { None=0, Status=1, Unlock=2, Reset=4 }
public enum CommandKind { Help, Status, Unlock, Reset }

// This context may only be constructed by the validated channel adapter.
// Channel JWT authenticates Microsoft service, not the individual engineer.
public sealed record AuthenticatedTeamsContext(bool ChannelAuthenticated, string ChannelId,
    string ConversationType, Guid TenantId, Guid ActorOid, string ConversationId, string ActivityId);
public sealed record EngineerRecord(Guid TenantId, Guid ActorOid, bool Active, bool VerifiedMember,
    EngineerPermissions Permissions, long ConfigurationRevision);

public static class EngineerAuthorization
{
    public static EngineerRecord? Resolve(AuthenticatedTeamsContext context, Guid expectedTenant,
        IEnumerable<EngineerRecord> currentInventory,long revision)
    {
        if(!context.ChannelAuthenticated||expectedTenant==Guid.Empty||context.TenantId!=expectedTenant||
            context.ActorOid==Guid.Empty||revision<1||
            !string.Equals(context.ChannelId,"msteams",StringComparison.Ordinal)||
            !string.Equals(context.ConversationType,"personal",StringComparison.OrdinalIgnoreCase)||
            !ValidKey(context.ConversationId,256)||!ValidKey(context.ActivityId,512))return null;
        var matches=currentInventory.Where(e=>e.TenantId==expectedTenant&&e.ActorOid==context.ActorOid).Take(2).ToArray();
        if(matches.Length!=1)return null;
        var record=matches[0];
        const EngineerPermissions all=EngineerPermissions.Status|EngineerPermissions.Unlock|EngineerPermissions.Reset;
        return record.Active&&record.VerifiedMember&&record.ConfigurationRevision==revision&&
            (record.Permissions&~all)==0?record:null;
    }
    private static bool ValidKey(string? value,int max)=>!string.IsNullOrWhiteSpace(value)&&
        value.Length<=max&&!value.Any(char.IsControl);
    public static bool Allows(EngineerRecord? record,CommandKind kind)
    {
        if(record is null||!record.Active||!record.VerifiedMember)return false;
        return kind switch
        {
            CommandKind.Help=>true,
            CommandKind.Status=>record.Permissions.HasFlag(EngineerPermissions.Status),
            CommandKind.Unlock=>record.Permissions.HasFlag(EngineerPermissions.Unlock),
            CommandKind.Reset=>record.Permissions.HasFlag(EngineerPermissions.Reset),
            _=>false
        };
    }
}
