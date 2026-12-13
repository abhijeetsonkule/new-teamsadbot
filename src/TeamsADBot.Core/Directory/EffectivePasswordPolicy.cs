namespace TeamsADBot.Core.Directory;

public enum PasswordPolicySource { DomainDefault, FineGrained }

public sealed record EffectivePasswordPolicy(int MinimumLength, bool ComplexityRequired,
    int HistoryLength, PasswordPolicySource Source, DateTimeOffset ObservedUtc)
{
    // Unknown or unsupported values cannot be converted into permissive defaults.
    public static EffectivePasswordPolicy? Create(int? minimum, bool? complexity, int? history,
        PasswordPolicySource source, DateTimeOffset observed)
    {
        if (minimum is null or < 0 or > 64 || complexity is null || history is null or < 0 or > 1024 ||
            !Enum.IsDefined(source)) return null;
        return new(Math.Max(1,minimum.Value),complexity.Value,history.Value,source,observed.ToUniversalTime());
    }

    public bool AllowsLength(int length) => length is >=16 and <=64 && length>=MinimumLength;
}
