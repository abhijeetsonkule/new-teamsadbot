using TeamsADBot.Core.Directory;

namespace TeamsADBot.Core.Audit;

// Allowlisted status only. No identity strings, raw LDAP payload, or password fields.
public sealed record AuditStatusSnapshot(bool AccountFound,bool? Locked,bool? Disabled,bool? AccountExpired,
    bool? PasswordExpired,int? BadPwdCount,DateTimeOffset? PwdLastSetUtc,bool? ForceChangeRequired,
    DateTimeOffset ObservedUtc,bool Complete)
{
    public static AuditStatusSnapshot From(DirectoryAccount account,DateTimeOffset now)
    {
        var status=AccountStatus.From(account,now);
        return new(true,status.Locked,status.Disabled,status.Expired,status.PasswordExpired,
            status.BadPasswordCount,status.LastPasswordSetUtc,status.ForceChange,now.ToUniversalTime(),status.Complete);
    }
}
