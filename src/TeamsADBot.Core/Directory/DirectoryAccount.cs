namespace TeamsADBot.Core.Directory;

// Nullable attributes preserve uncertainty rather than treating absent LDAP data as zero.
public sealed record DirectoryAccount(
    Guid ObjectId, string Sid, string SamAccountName, string DistinguishedName,
    string DcFqdn, int? UserAccountControl, int? ComputedControl, long? LockoutTime,
    long? PasswordLastSet, long? AccountExpires, int? BadPasswordCount,
    bool HumanUser, bool ClassificationComplete, bool ApprovedEmployeeOu,
    bool ProtectedMembership, int? AdminCount);

public sealed record AccountStatus(bool? Disabled, bool? Locked, bool? PasswordExpired,
    bool? ForceChange, bool? Expired, DateTimeOffset? LastLockoutUtc,
    DateTimeOffset? LastPasswordSetUtc, int? BadPasswordCount, bool Complete)
{
    public static AccountStatus From(DirectoryAccount account, DateTimeOffset now)
    {
        static bool? HasFlag(int? value, int mask) =>
            value.HasValue ? (value.Value & mask) != 0 : null;
        static (DateTimeOffset? Time, bool Valid) Parse(long? value, bool expiry = false)
        {
            if (value is null || value < 0) return (null, false);
            if (value == 0 || (expiry && value == long.MaxValue)) return (null, true);
            try { return (DateTimeOffset.FromFileTime(value.Value).ToUniversalTime(), true); }
            catch (ArgumentOutOfRangeException) { return (null, false); }
        }
        var lockout = Parse(account.LockoutTime);
        var pwd = Parse(account.PasswordLastSet);
        var expiry = Parse(account.AccountExpires, true);
        var expired = expiry.Valid ? (bool?)(expiry.Time is not null && expiry.Time <= now) : null;
        var disabled = HasFlag(account.UserAccountControl, 0x0002);
        var locked = HasFlag(account.ComputedControl, 0x0010);
        var passwordExpired = HasFlag(account.ComputedControl, 0x800000);
        var forceChange = pwd.Valid ? (bool?)(account.PasswordLastSet == 0) : null;
        var badCount = account.BadPasswordCount is >= 0 ? account.BadPasswordCount : null;
        return new(disabled, locked, passwordExpired, forceChange, expired, lockout.Time,
            pwd.Time, badCount, disabled.HasValue && locked.HasValue && passwordExpired.HasValue &&
            forceChange.HasValue && expired.HasValue && lockout.Valid && badCount.HasValue);
    }
}

public enum DirectoryAction { Status, Unlock, Reset }
public sealed record OperatorIdentity(bool Authorized, bool MappingVerified, string? AdSid,
    bool VerifiedNoOnPremAccount);
public sealed record TargetPolicy(string ApprovedDcFqdn, string ServiceSid, Guid ServiceObjectId,
    IReadOnlySet<string> ProtectedSids, IReadOnlySet<Guid> ProtectedObjectIds,
    IReadOnlySet<Guid>? PilotAllowlist, bool InventoryVerified, bool UnlockEnabled = false,
    bool ResetEnabled = false);

public static class TargetGuard
{
    // The real LDAP adapter must establish parsed OU ancestry, complete group/primary
    // group/SID history and inventory classification. These values are server-owned,
    // never parsed from a card, HTTP request or user-provided fields.
    public static bool Allows(DirectoryAccount a, OperatorIdentity actor, TargetPolicy p,
        DirectoryAction action, DateTimeOffset now)
    {
        if (!Enum.IsDefined(action) || !actor.Authorized || !p.InventoryVerified ||
            p.ServiceObjectId == Guid.Empty || string.IsNullOrWhiteSpace(p.ServiceSid) ||
            string.IsNullOrWhiteSpace(p.ApprovedDcFqdn) || a.ObjectId == Guid.Empty ||
            string.IsNullOrWhiteSpace(a.Sid) || string.IsNullOrWhiteSpace(a.DistinguishedName) ||
            string.IsNullOrWhiteSpace(a.SamAccountName) ||
            !string.Equals(a.DcFqdn, p.ApprovedDcFqdn, StringComparison.OrdinalIgnoreCase) ||
            !a.HumanUser || !a.ClassificationComplete || !a.ApprovedEmployeeOu ||
            a.ProtectedMembership || a.AdminCount is null or < 0 or > 0)
            return false;

        // Domain SID + RID exclusion is conservative across domain accounts.
        var pieces = a.Sid.Split('-');
        if (pieces.Length != 8 || !a.Sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
            !pieces.Skip(4).All(x => uint.TryParse(x, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out _)) ||
            !uint.TryParse(pieces[^1], out var rid) || rid is 500 or 501 or 502)
            return false;
        if (a.ObjectId == p.ServiceObjectId || a.Sid.Equals(p.ServiceSid, StringComparison.OrdinalIgnoreCase) ||
            p.ProtectedObjectIds.Contains(a.ObjectId) ||
            p.ProtectedSids.Any(x => x.Equals(a.Sid, StringComparison.OrdinalIgnoreCase)) ||
            new[] { "Administrator", "Guest", "krbtgt", "DefaultAccount" }.Contains(a.SamAccountName, StringComparer.OrdinalIgnoreCase) ||
            (actor.AdSid is not null && actor.AdSid.Equals(a.Sid, StringComparison.OrdinalIgnoreCase)) ||
            (p.PilotAllowlist is not null && !p.PilotAllowlist.Contains(a.ObjectId)))
            return false;
        if (action == DirectoryAction.Status) return true;
        if (!actor.MappingVerified || (string.IsNullOrWhiteSpace(actor.AdSid) == !actor.VerifiedNoOnPremAccount))
            return false;
        var status = AccountStatus.From(a, now);
        return status.Complete && status.Disabled == false && status.Expired == false &&
            (action == DirectoryAction.Unlock ? p.UnlockEnabled : p.ResetEnabled);
    }
}
