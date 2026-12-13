using System.Text;

namespace TeamsADBot.Core.Directory;

// Conservative RFC4514 subset: single-valued RDNs, escaped delimiters and UTF-8 hex
// escapes. Ambiguous/unsupported encodings are denied, never compared by suffix.
public static class DistinguishedNameScope
{
    private sealed record Rdn(string Type, string Value);

    public static bool IsWithin(string child, string ancestor, bool allowEqual = false)
    {
        var c = Parse(child); var a = Parse(ancestor);
        if (c is null || a is null || c.Count < a.Count || (!allowEqual && c.Count == a.Count))
            return false;
        for (int i = 1; i <= a.Count; i++)
            if (!string.Equals(c[^i].Type, a[^i].Type, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(c[^i].Value, a[^i].Value, StringComparison.OrdinalIgnoreCase))
                return false;
        return true;
    }

    public static bool IsEmployeeOuUnderDomain(string ou, string domain) =>
        Parse(ou) is { Count: > 0 } r && r[0].Type.Equals("OU", StringComparison.OrdinalIgnoreCase)
        && Parse(domain) is { Count: > 0 } d && d.All(x => x.Type.Equals("DC", StringComparison.OrdinalIgnoreCase))
        && IsWithin(ou, domain);

    private static List<Rdn>? Parse(string dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || dn.Length > 4096 || dn.Any(char.IsControl)) return null;
        var parts = new List<Rdn>();
        int start = 0;
        for (int i = 0; i <= dn.Length; i++)
        {
            if (i < dn.Length && dn[i] == '\\')
            {
                if (++i >= dn.Length) return null;
                continue;
            }
            if (i < dn.Length && dn[i] != ',') continue;
            var component = dn[start..i];
            int eq = component.IndexOf('=');
            if (eq <= 0 || eq == component.Length - 1) return null;
            string type = component[..eq];
            if (!char.IsAsciiLetter(type[0]) || !type.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
                return null;
            var value = Decode(component[(eq+1)..]);
            if (value is null) return null;
            parts.Add(new Rdn(type, value));
            start = i+1;
        }
        return parts;
    }

    private static string? Decode(string value)
    {
        if (value.Length == 0 || value[0] is ' ' or '#' || value[^1] == ' ' && !EndsWithEscapedSpace(value))
            return null;
        var bytes = new List<byte>();
        var utf8 = new UTF8Encoding(false, true);
        try
        {
            for (int i = 0; i < value.Length;)
            {
                if (value[i] == '\\')
                {
                    if (i+1 >= value.Length) return null;
                    if (i+2 < value.Length && Uri.IsHexDigit(value[i+1]) && Uri.IsHexDigit(value[i+2]))
                    {
                        bytes.Add(Convert.ToByte(value.Substring(i+1,2),16)); i+=3; continue;
                    }
                    if (!" ,+\"\\<>;=#".Contains(value[i+1])) return null;
                    bytes.Add((byte)value[i+1]); i+=2; continue;
                }
                if ("+,\"<>;=".Contains(value[i])) return null;
                int len = char.IsHighSurrogate(value[i]) ? 2 : 1;
                if (i+len > value.Length) return null;
                bytes.AddRange(utf8.GetBytes(value.Substring(i,len)));
                i+=len;
            }
            var result = utf8.GetString(bytes.ToArray());
            return result.Length == 0 || result.Any(char.IsControl) ? null : result;
        }
        catch (ArgumentException) { return null; }
    }

    private static bool EndsWithEscapedSpace(string value)
    {
        int n = 0;
        for (int i = value.Length-2; i >= 0 && value[i]=='\\'; i--) n++;
        return n%2 == 1;
    }
}
