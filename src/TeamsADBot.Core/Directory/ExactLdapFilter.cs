using System.Text;

namespace TeamsADBot.Core.Directory;

public static class ExactLdapFilter
{
    // Escape each UTF-8 octet to avoid wildcard, delimiter and malformed UTF-8 injection.
    public static string ForSamAccountName(string value) => Build("sAMAccountName", value);
    public static string ForUpn(string value) => Build("userPrincipalName", value);
    private static string Build(string attribute, string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 256 || value != value.Trim() ||
            value.Any(char.IsControl))
            throw new ArgumentException("Invalid exact directory identifier.", nameof(value));
        var bytes = new UTF8Encoding(false, true).GetBytes(value);
        var escaped = new StringBuilder(bytes.Length * 3);
        foreach (var b in bytes) escaped.Append('\\').Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        return $"(&(objectCategory=person)(objectClass=user)({attribute}={escaped}))";
    }
}
