using System.Buffers.Binary;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.Core.Management;

// Fixed wire layout: TAB1 method 2 has no body, method 3 has 32 bytes
// (challenge GUID + APPLIED receipt GUID). TAR2 issue response 104 bytes:
// header, challenge, instance, approval GUID, revision, UTC expiry, digest.
// TAR2 ack response 8 bytes. All reserved bytes must be zero. No policy,
// target, identity, path, executable, or arbitrary command is accepted.
public sealed class LocalUnlockManagerCommands
{
    public const int ChallengeResponseSize=104;
    public const int AcknowledgeBodySize=32;
    public const int AcknowledgeResponseSize=8;
    private readonly object sync=new();
    private readonly Func<UnlockServiceChallenge,string,Func<bool>,bool> acknowledge;
    private readonly Action revoke;
    private UnlockServiceChallenge? pending;
    private string? issuingSid;
    private bool consumed;

    // Trusted composition only: issue callback must recheck current admin
    // through the provided function. Never accept approval objects from IPC.
    public LocalUnlockManagerCommands(Func<Func<bool>,UnlockServiceChallenge?> issue,
        Func<UnlockServiceChallenge,string,Func<bool>,bool> acknowledge,Action revoke)
    {
        issueWithAdmin=issue??throw new ArgumentNullException(nameof(issue));
        this.acknowledge=acknowledge??throw new ArgumentNullException(nameof(acknowledge));this.revoke=revoke??throw new ArgumentNullException(nameof(revoke));
    }
    private readonly Func<Func<bool>,UnlockServiceChallenge?> issueWithAdmin;

    internal async Task ServeAsync(Stream stream,byte method,Func<LocalManagerPeer?> admin,CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var actor=admin()??throw new UnauthorizedAccessException("UNLOCK_IPC_DENIED");
        bool Current()=>!ct.IsCancellationRequested&&admin()==actor;
        byte[] body=new byte[AcknowledgeBodySize];
        if(method==3)await stream.ReadExactlyAsync(body.AsMemory(),ct).ConfigureAwait(false);
        bool changed=false;
        try
        {
            byte[] response;
            lock(sync)
            {
                if(!Current())throw new UnauthorizedAccessException("UNLOCK_IPC_DENIED");
                if(method==2)
                {
                    if(pending is not null||consumed)throw new InvalidOperationException("UNLOCK_IPC_CHALLENGE_UNAVAILABLE");
                    pending=issueWithAdmin(Current)??throw new InvalidOperationException("UNLOCK_IPC_CHALLENGE_DENIED");
                    issuingSid=actor.Sid;changed=true;
                    response=EncodeChallenge(pending);
                }
                else
                {
                    var challengeId=new Guid(body.AsSpan(0,16));var receipt=new Guid(body.AsSpan(16,16));
                    if(pending is null||consumed||issuingSid!=actor.Sid||challengeId!=pending.ChallengeId||receipt==Guid.Empty)
                        throw new UnauthorizedAccessException("UNLOCK_IPC_ACK_DENIED");
                    consumed=true;changed=true;
                    if(!acknowledge(pending,receipt.ToString("N"),Current))throw new UnauthorizedAccessException("UNLOCK_IPC_ACK_DENIED");
                    response=new byte[AcknowledgeResponseSize];"TAR2"u8.CopyTo(response);response[4]=3;response[5]=1;
                }
                if(!Current())throw new UnauthorizedAccessException("UNLOCK_IPC_AUTH_CHANGED");
            }
            await stream.WriteAsync(response.AsMemory(),ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
            if(!Current())throw new UnauthorizedAccessException("UNLOCK_IPC_AUTH_CHANGED");
        }
        catch
        {
            // A lost reply or changed authority after a state transition
            // revokes this service instance; never replay the transaction.
            if(changed){lock(sync){consumed=true;revoke();}}
            throw;
        }
    }
    private static byte[] EncodeChallenge(UnlockServiceChallenge c)
    {
        var b=c.Binding;var response=new byte[ChallengeResponseSize];
        "TAR2"u8.CopyTo(response);response[4]=2;response[5]=1;
        c.ChallengeId.TryWriteBytes(response.AsSpan(8,16));
        b.ServiceInstance.TryWriteBytes(response.AsSpan(24,16));
        b.ApprovalId.TryWriteBytes(response.AsSpan(40,16));
        BinaryPrimitives.WriteInt64LittleEndian(response.AsSpan(56,8),b.Revision);
        BinaryPrimitives.WriteInt64LittleEndian(response.AsSpan(64,8),c.ExpiresUtc.ToUnixTimeSeconds());
        Convert.FromHexString(b.ApprovalSha256).CopyTo(response,72);
        return response;
    }
    // Client independently holds the reviewed policy; returned fields are
    // compared, never treated as trusted approval. Transport must verify
    // pinned SCM PID, exact ACL, local admin identity and role before/after.
    public static UnlockServiceChallenge ParseChallenge(ReadOnlySpan<byte> bytes,UnlockPilotPolicy approved,DateTimeOffset now)
    {
        if(bytes.Length!=ChallengeResponseSize||!bytes[..4].SequenceEqual("TAR2"u8)||bytes[4]!=2||bytes[5]!=1||bytes[6]!=0||bytes[7]!=0)
            throw new InvalidDataException("UNLOCK_IPC_RESPONSE");
        var id=new Guid(bytes.Slice(8,16));var instance=new Guid(bytes.Slice(24,16));var approval=new Guid(bytes.Slice(40,16));
        long revision=BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(56,8));
        DateTimeOffset expiry;
        try{expiry=DateTimeOffset.FromUnixTimeSeconds(BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(64,8)));}
        catch(ArgumentOutOfRangeException){throw new InvalidDataException("UNLOCK_IPC_RESPONSE");}
        if(id==Guid.Empty||instance==Guid.Empty||approval!=approved.ApprovalId||revision!=approved.Revision||
            Convert.ToHexString(bytes.Slice(72,32))!=approved.ApprovalSha256||now<approved.IssuedUtc||
            expiry<=now||expiry>now.AddMinutes(2)||expiry>approved.ExpiresUtc)
            throw new InvalidDataException("UNLOCK_IPC_RESPONSE");
        return new(id,approved.BindActivation(instance),expiry);
    }
    public static byte[] IssueRequest()=>[(byte)'T',(byte)'A',(byte)'B',(byte)'1',2,0,0,0];
    public static byte[] AcknowledgeRequest(Guid challenge,string receipt)
    {
        if(challenge==Guid.Empty||!Guid.TryParseExact(receipt,"N",out var id)||id==Guid.Empty)throw new ArgumentException("UNLOCK_IPC_ACK_INVALID");
        var b=new byte[8+AcknowledgeBodySize];"TAB1"u8.CopyTo(b);b[4]=3;
        challenge.TryWriteBytes(b.AsSpan(8,16));id.TryWriteBytes(b.AsSpan(24,16));return b;
    }
    public static bool IsAcknowledged(ReadOnlySpan<byte> response)=>response.Length==AcknowledgeResponseSize&&
        response[..4].SequenceEqual("TAR2"u8)&&response[4]==3&&response[5]==1&&response[6]==0&&response[7]==0;
}
