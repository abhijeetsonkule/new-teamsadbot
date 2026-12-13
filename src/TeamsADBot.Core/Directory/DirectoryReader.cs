namespace TeamsADBot.Core.Directory;

// A read interface, deliberately no public mutation methods until durable intent and
// replay protection exist. All results must be exact, bounded, same-DC and classified.
public interface IDirectoryReader
{
    Task<DirectoryAccount?> FindExactAsync(string samAccountName, CancellationToken cancellationToken);
}

public sealed class SyntheticDirectoryReader : IDirectoryReader
{
    private readonly DirectoryAccount[] accounts;
    public SyntheticDirectoryReader(IEnumerable<DirectoryAccount> accounts) => this.accounts = accounts.ToArray();

    public Task<DirectoryAccount?> FindExactAsync(string samAccountName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(samAccountName) || samAccountName.Length > 256)
            return Task.FromResult<DirectoryAccount?>(null);
        var matches = accounts.Where(a => string.Equals(a.SamAccountName, samAccountName,
            StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
        return Task.FromResult(matches.Length == 1 ? matches[0] : null);
    }
}

public sealed class DirectoryStatusService(IDirectoryReader reader, TargetPolicy policy)
{
    public async Task<AccountStatus?> ReadAsync(string exactName, OperatorIdentity actor,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (!actor.Authorized) return null; // no lookup on unauthorized request
        var account = await reader.FindExactAsync(exactName, cancellationToken).ConfigureAwait(false);
        return account is not null && TargetGuard.Allows(account, actor, policy, DirectoryAction.Status, now)
            ? AccountStatus.From(account, now) : null;
    }
}
