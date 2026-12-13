using System.Security.Cryptography;

namespace TeamsADBot.Core.Directory;

// Caller owns and clears the returned buffer. No string conversion or persistence here.
public static class PasswordGenerator
{
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Digits = "23456789";
    private const string Symbols = "!#$%&()*+-=?@^_";
    private const string All = Upper + Lower + Digits + Symbols;

    public static char[] Generate(int length, int effectiveMinimum, string accountName)
    {
        if (length < 16 || length > 64 || effectiveMinimum < 1 || length < effectiveMinimum)
            throw new ArgumentOutOfRangeException(nameof(length));
        if (string.IsNullOrWhiteSpace(accountName))
            throw new ArgumentException("Account name required.", nameof(accountName));

        var chars = new char[length];
        try
        {
            for (int attempt = 0; attempt < 32; attempt++)
            {
                chars[0] = Pick(Upper); chars[1] = Pick(Lower);
                chars[2] = Pick(Digits); chars[3] = Pick(Symbols);
                for (int i = 4; i < chars.Length; i++) chars[i] = Pick(All);
                for (int i = chars.Length - 1; i > 0; i--)
                {
                    int j = RandomNumberGenerator.GetInt32(i + 1);
                    (chars[i], chars[j]) = (chars[j], chars[i]);
                }
                // Reject the complete account name when meaningful; policy filters remain authoritative.
                if (accountName.Length < 3 ||
                    chars.AsSpan().IndexOf(accountName.AsSpan(), StringComparison.OrdinalIgnoreCase) < 0)
                    return chars;
            }
            throw new InvalidOperationException("PASSWORD_GENERATION_FAILED");
        }
        catch { Array.Clear(chars); throw; }
    }

    private static char Pick(string alphabet) => alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
}
