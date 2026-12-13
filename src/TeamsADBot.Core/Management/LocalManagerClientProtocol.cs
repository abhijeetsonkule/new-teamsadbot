using System.Buffers.Binary;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Management;

public sealed record LocalManagerClientOverview(LocalManagerRole Role,ObservedServiceState Service,DateTimeOffset ObservedUtc);

// Transport caller must verify server identity and the current client's role
// from trusted local state, never from the response or a request parameter.
public static class LocalManagerClientProtocol
{
    public static LocalManagerClientOverview ParseOverview(ReadOnlySpan<byte> response,LocalManagerRole approvedRole,DateTimeOffset now)
    {
        if(response.Length!=LocalManagerProtocol.ResponseSize||
            !response[..4].SequenceEqual("TAR1"u8)||response[6]!=0||response[7]!=0||
            approvedRole is not (LocalManagerRole.Viewer or LocalManagerRole.Administrator)||
            response[4]!=(byte)approvedRole||!Enum.IsDefined((ObservedServiceState)response[5]))
            throw new InvalidDataException("LOCAL_MANAGER_RESPONSE_INVALID");
        long observed=BinaryPrimitives.ReadInt64LittleEndian(response[8..]);
        long current=now.ToUnixTimeSeconds();
        if(observed<current-30||observed>current+5)
            throw new InvalidDataException("LOCAL_MANAGER_RESPONSE_STALE");
        DateTimeOffset timestamp;
        try{timestamp=DateTimeOffset.FromUnixTimeSeconds(observed);}
        catch(ArgumentOutOfRangeException){throw new InvalidDataException("LOCAL_MANAGER_RESPONSE_INVALID");}
        return new(approvedRole,(ObservedServiceState)response[5],timestamp);
    }

    public static async Task<LocalManagerClientOverview> ReadOverviewOnceAsync(Stream stream,
        Func<LocalManagerRole?> verifyServerAndCurrentRole,Func<DateTimeOffset> utcNow,CancellationToken cancellationToken=default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(verifyServerAndCurrentRole);
        ArgumentNullException.ThrowIfNull(utcNow);
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        var ct=timeout.Token;
        ct.ThrowIfCancellationRequested();
        var approved=verifyServerAndCurrentRole();
        if(approved is not (LocalManagerRole.Viewer or LocalManagerRole.Administrator))
            throw new UnauthorizedAccessException("LOCAL_MANAGER_SERVER_UNVERIFIED");
        ct.ThrowIfCancellationRequested();
        byte[] request=[(byte)'T',(byte)'A',(byte)'B',(byte)'1',1,0,0,0];
        await stream.WriteAsync(request.AsMemory(),ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        var response=new byte[LocalManagerProtocol.ResponseSize];
        await stream.ReadExactlyAsync(response.AsMemory(),ct).ConfigureAwait(false);
        if(verifyServerAndCurrentRole()!=approved)
            throw new UnauthorizedAccessException("LOCAL_MANAGER_SERVER_OR_ROLE_CHANGED");
        ct.ThrowIfCancellationRequested();
        return ParseOverview(response,approved.Value,utcNow());
    }
}
