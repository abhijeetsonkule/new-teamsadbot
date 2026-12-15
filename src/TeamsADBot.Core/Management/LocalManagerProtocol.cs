using System.Buffers.Binary;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Management;

public enum LocalManagerRole { Viewer=1, Administrator=2 }
public sealed record LocalManagerPeer(string Sid,bool Elevated);
public sealed record LocalManagerOverview(ObservedServiceState Service,DateTimeOffset ObservedUtc);

// One fixed-size, versioned request and one fixed-size response per connection.
// No caller-provided identity, path, process, command, operation ID or secrets.
// Transport must authenticate a local Windows peer and close after one request.
public static class LocalManagerProtocol
{
    public const int RequestSize=8;
    public const int ResponseSize=16;
    private static bool ValidSid(string sid)
    {
        if(sid.Length is <1 or >184||!sid.StartsWith("S-1-5-21-",StringComparison.Ordinal))return false;
        var fields=sid.Split('-');
        return fields.Length==8&&fields.Skip(4).All(x=>uint.TryParse(x,
            System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out _));
    }
    private static (LocalManagerPeer Peer,LocalManagerRole Role) Authorize(
        Func<LocalManagerPeer?> currentPeer,Func<string,LocalManagerRole?> currentRole)
    {
        var peer=currentPeer();
        if(peer is null||!ValidSid(peer.Sid))throw new UnauthorizedAccessException("LOCAL_MANAGER_DENIED");
        var role=currentRole(peer.Sid);
        if(role is not (LocalManagerRole.Viewer or LocalManagerRole.Administrator))
            throw new UnauthorizedAccessException("LOCAL_MANAGER_DENIED");
        return (peer,role.Value);
    }

    public static async Task ServeOverviewOnceAsync(Stream stream,Func<LocalManagerPeer?> currentPeer,
        Func<string,LocalManagerRole?> currentRole,Func<LocalManagerOverview> observe,
        CancellationToken cancellationToken=default,LocalUnlockManagerCommands? unlock=null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(currentPeer);
        ArgumentNullException.ThrowIfNull(currentRole);
        ArgumentNullException.ThrowIfNull(observe);
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        var ct=timeout.Token;
        var request=new byte[RequestSize];
        await stream.ReadExactlyAsync(request.AsMemory(),ct).ConfigureAwait(false);
        // Magic + overview method (1) + three reserved zero bytes.
        if(!request.AsSpan(0,4).SequenceEqual("TAB1"u8)||request[5]!=0||request[6]!=0||request[7]!=0)
            throw new InvalidDataException("LOCAL_MANAGER_METHOD_DENIED");
        if(request[4]!=1)
        {
            if(unlock is null||request[4] is not (2 or 3))throw new InvalidDataException("LOCAL_MANAGER_METHOD_DENIED");
            LocalManagerPeer? Admin()
            {
                try
                {
                    var a=Authorize(currentPeer,currentRole);
                    return a.Role==LocalManagerRole.Administrator&&a.Peer.Elevated?a.Peer:null;
                }
                catch{return null;}
            }
            await unlock.ServeAsync(stream,request[4],Admin,ct).ConfigureAwait(false);
            return;
        }
        ct.ThrowIfCancellationRequested();
        var approved=Authorize(currentPeer,currentRole);
        var overview=observe();
        if(!Enum.IsDefined(overview.Service))
            throw new InvalidDataException("LOCAL_MANAGER_OBSERVATION_INVALID");
        // Re-read token and current role before releasing even the coarse status.
        if(Authorize(currentPeer,currentRole)!=approved)
            throw new UnauthorizedAccessException("LOCAL_MANAGER_AUTH_CHANGED");
        ct.ThrowIfCancellationRequested();
        var response=new byte[ResponseSize];
        "TAR1"u8.CopyTo(response);
        response[4]=(byte)approved.Role;
        response[5]=(byte)overview.Service;
        // bytes 6/7 remain zero: no active features or control capability claimed.
        BinaryPrimitives.WriteInt64LittleEndian(response.AsSpan(8),overview.ObservedUtc.ToUnixTimeSeconds());
        await stream.WriteAsync(response.AsMemory(),ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }
}
