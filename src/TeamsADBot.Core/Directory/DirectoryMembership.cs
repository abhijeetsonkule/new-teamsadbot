namespace TeamsADBot.Core.Directory;

public sealed record MembershipDecision(bool Complete, bool Protected);

public static class DirectoryMembership
{
    private static readonly HashSet<uint> PrivilegedRids =
        [498, 512, 516, 517, 518, 519, 520, 521, 522, 525, 526, 527, 553];

    public static bool IsDomainSid(string? sid) =>
        sid is not null && sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
        sid.Split('-').Length == 7 && sid.Split('-').Skip(4).All(CanonicalUInt);

    private static bool CanonicalUInt(string s) =>
        uint.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,out var n)
        && n.ToString(System.Globalization.CultureInfo.InvariantCulture)==s;

    public static bool IsAccountSid(string sid, string domainSid) =>
        IsDomainSid(domainSid) && sid.StartsWith(domainSid+"-",StringComparison.Ordinal) &&
        CanonicalUInt(sid[(domainSid.Length+1)..]);

    // tokenGroups must be an independently authorized complete read; primary group
    // is additionally resolved by a bounded exact group SID query. No inference
    // from display names or a missing memberOf attribute. Conservative v2.1:
    // deny foreign-domain and unclassified well-known memberships.
    public static MembershipDecision Evaluate(string accountSid, string domainSid, uint? primaryRid,
        IReadOnlyCollection<string>? tokenGroups, bool primaryResolved, bool hasSidHistory,
        bool inventoryVerified, IReadOnlySet<string> excludedGroupSids)
    {
        if (!inventoryVerified || !IsAccountSid(accountSid,domainSid) || primaryRid is null or 0 ||
            !primaryResolved || tokenGroups is null || tokenGroups.Count == 0 ||
            !tokenGroups.Contains(domainSid+"-"+primaryRid.Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                StringComparer.Ordinal))
            return new(false,true);
        if (hasSidHistory) return new(true,true);
        foreach (string sid in tokenGroups)
        {
            if (excludedGroupSids.Contains(sid)) return new(true,true);
            if (IsAccountSid(sid,domainSid))
            {
                uint rid = uint.Parse(sid[(domainSid.Length+1)..],System.Globalization.CultureInfo.InvariantCulture);
                if (PrivilegedRids.Contains(rid)) return new(true,true);
                continue;
            }
            if (sid is "S-1-1-0" or "S-1-5-11" or "S-1-5-32-545") continue;
            if (sid.StartsWith("S-1-5-32-",StringComparison.Ordinal)) return new(true,true);
            return new(false,true);
        }
        return new(true,false);
    }
}
