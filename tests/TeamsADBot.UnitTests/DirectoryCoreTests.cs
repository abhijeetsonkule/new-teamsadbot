using TeamsADBot.Core.Directory;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class DirectoryCoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid UserId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static DirectoryAccount User => new(UserId, "S-1-5-21-1-2-3-1001", "fixture-user",
        "CN=Fixture,OU=Employees,DC=example,DC=invalid", "dc.example.invalid", 512, 0,
        Now.AddDays(-1).ToFileTime(), Now.AddDays(-2).ToFileTime(), long.MaxValue, 2, true, true, true, false, 0);
    private static OperatorIdentity Actor => new(true, true, "S-1-5-21-1-2-3-1002", false);
    private static TargetPolicy Policy => new("dc.example.invalid", "S-1-5-21-1-2-3-1003",
        Guid.Parse("22222222-2222-2222-2222-222222222222"), new HashSet<string>(), new HashSet<Guid>(), null, true, true, true);

    [Fact]
    public void HistoricalLockoutDoesNotMeanLocked()
    {
        var status = AccountStatus.From(User, Now);
        Assert.True(status.Complete);
        Assert.False(status.Locked);
        Assert.NotNull(status.LastLockoutUtc);
        Assert.False(status.Expired);
    }

    [Fact]
    public void ComputedFlagsAndForceChange()
    {
        var status = AccountStatus.From(User with { ComputedControl = 0x800010, PasswordLastSet = 0 }, Now);
        Assert.True(status.Locked);
        Assert.True(status.PasswordExpired);
        Assert.True(status.ForceChange);
        Assert.Null(status.LastPasswordSetUtc);
    }

    [Theory]
    [InlineData(0L, false)]
    [InlineData(long.MaxValue, false)]
    [InlineData(1L, true)]
    public void AccountExpirySentinels(long value, bool expired) =>
        Assert.Equal(expired, AccountStatus.From(User with { AccountExpires = value }, Now).Expired);

    [Fact]
    public void MissingOrMalformedAttributesDoNotPermitWrites()
    {
        var malformed = User with { ComputedControl = null, AccountExpires = -1 };
        Assert.False(AccountStatus.From(malformed, Now).Complete);
        Assert.Null(AccountStatus.From(malformed, Now).Locked);
        Assert.False(TargetGuard.Allows(malformed, Actor, Policy, DirectoryAction.Unlock, Now));
    }

    [Theory]
    [InlineData("renamed-admin", "S-1-5-21-1-2-3-500")]
    [InlineData("renamed-guest", "S-1-5-21-1-2-3-501")]
    [InlineData("renamed-krbtgt", "S-1-5-21-1-2-3-502")]
    [InlineData("Administrator", "S-1-5-21-1-2-3-1001")]
    [InlineData("self", "S-1-5-21-1-2-3-1002")]
    [InlineData("service", "S-1-5-21-1-2-3-1003")]
    public void ProtectedIdentityDenied(string name, string sid) =>
        Assert.False(TargetGuard.Allows(User with { SamAccountName = name, Sid = sid }, Actor, Policy, DirectoryAction.Status, Now));

    [Fact]
    public void ScopeAndClassificationFailClosed()
    {
        foreach (var a in new[] { User with { ApprovedEmployeeOu = false }, User with { HumanUser = false },
            User with { ClassificationComplete = false }, User with { ProtectedMembership = true },
            User with { AdminCount = 1 }, User with { AdminCount = null }, User with { DcFqdn = "other.example.invalid" } })
            Assert.False(TargetGuard.Allows(a, Actor, Policy, DirectoryAction.Status, Now));
        Assert.False(TargetGuard.Allows(User, Actor, Policy with { InventoryVerified = false }, DirectoryAction.Status, Now));
        Assert.False(TargetGuard.Allows(User, Actor, Policy with { PilotAllowlist = new HashSet<Guid>() }, DirectoryAction.Status, Now));
    }

    [Fact]
    public void WritePolicyAndOperatorMappingAreRequired()
    {
        Assert.True(TargetGuard.Allows(User, Actor, Policy, DirectoryAction.Unlock, Now));
        Assert.False(TargetGuard.Allows(User, Actor, Policy with { UnlockEnabled = false }, DirectoryAction.Unlock, Now));
        Assert.False(TargetGuard.Allows(User, Actor with { MappingVerified = false }, Policy, DirectoryAction.Unlock, Now));
        Assert.False(TargetGuard.Allows(User with { UserAccountControl = 514 }, Actor, Policy, DirectoryAction.Reset, Now));
        Assert.False(TargetGuard.Allows(User with { AccountExpires = 1 }, Actor, Policy, DirectoryAction.Reset, Now));
    }

    [Fact]
    public async Task SyntheticExactLookupAndAuthorization()
    {
        var service = new DirectoryStatusService(new SyntheticDirectoryReader([User]), Policy);
        Assert.NotNull(await service.ReadAsync("FIXTURE-USER", Actor, Now, CancellationToken.None));
        Assert.Null(await service.ReadAsync("fixture*", Actor, Now, CancellationToken.None));
        Assert.Null(await service.ReadAsync("fixture-user", Actor with { Authorized = false }, Now, CancellationToken.None));
        var ambiguous = new DirectoryStatusService(new SyntheticDirectoryReader([User, User]), Policy);
        Assert.Null(await ambiguous.ReadAsync("fixture-user", Actor, Now, CancellationToken.None));
    }
}
