namespace TeamsADBot.Core.Configuration;

public static class DisabledStartupPolicy
{
    // Exact configured extraction/temp roots, not proof of actual extraction
    // or effective access. Native startup must verify the directories too.
    public static bool ExtractionMatches(InstallLayoutPlan layout,string? extraction,string? temp,string? tmp)
    {
        ArgumentNullException.ThrowIfNull(layout);
        return string.Equals(extraction,layout.ServiceCache,StringComparison.OrdinalIgnoreCase)&&
            string.Equals(temp,layout.ServiceTemp,StringComparison.OrdinalIgnoreCase)&&
            string.Equals(tmp,layout.ServiceTemp,StringComparison.OrdinalIgnoreCase);
    }
}
