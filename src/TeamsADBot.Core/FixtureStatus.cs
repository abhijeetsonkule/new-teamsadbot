using Microsoft.Data.Sqlite;

namespace TeamsADBot.Core;

// Deliberately synthetic; no directory connector, no credentials, no mutation methods.
public sealed record FixtureStatus(string Username, bool Enabled, bool Locked, string Source);

public static class FixtureProbe
{
    public static FixtureStatus Read() => new("fixture-user", true, true, "SYNTHETIC — NOT LIVE AD");

    public static bool SqliteNativeSmoke()
    {
        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1";
        return Convert.ToInt64(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture) == 1;
    }
}
