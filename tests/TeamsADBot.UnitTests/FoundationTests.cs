using TeamsADBot.Core;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class FoundationTests
{
    [Fact] public void FixtureIsClearlySynthetic()
    {
        var result = FixtureProbe.Read();
        Assert.Equal("fixture-user", result.Username);
        Assert.Contains("SYNTHETIC", result.Source);
    }
    [Fact] public void NativeSqliteCanQueryInMemory() => Assert.True(FixtureProbe.SqliteNativeSmoke());
}
