using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.Core.Management;

// Explicit administrative orchestration, never a public request handler.
// Acknowledged is a point-in-time protocol result, not dispatch permission.
public sealed record LocalUnlockActivationResult(bool Acknowledged,bool StopConfirmed,bool RecoveryRequired);
public static class LocalUnlockActivationClient
{
    public static async Task<byte[]> ExchangeAsync(Stream stream,byte[] request,int responseSize,Func<bool> verified,
        CancellationToken cancellationToken)
    {
        bool issue=request.Length==8&&request.AsSpan().SequenceEqual(LocalUnlockManagerCommands.IssueRequest())&&
            responseSize==LocalUnlockManagerCommands.ChallengeResponseSize;
        bool ack=request.Length==40&&request.AsSpan(0,4).SequenceEqual("TAB1"u8)&&request[4]==3&&
            request[5]==0&&request[6]==0&&request[7]==0&&new Guid(request.AsSpan(8,16))!=Guid.Empty&&
            new Guid(request.AsSpan(24,16))!=Guid.Empty&&responseSize==LocalUnlockManagerCommands.AcknowledgeResponseSize;
        if(!issue&&!ack)throw new InvalidDataException("UNLOCK_CLIENT_FRAME");
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));var ct=timeout.Token;
        ct.ThrowIfCancellationRequested();
        if(!verified())throw new UnauthorizedAccessException("UNLOCK_CLIENT_UNVERIFIED");
        await stream.WriteAsync(request.AsMemory(),ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        byte[] response=new byte[responseSize];await stream.ReadExactlyAsync(response.AsMemory(),ct).ConfigureAwait(false);
        if(!verified())throw new UnauthorizedAccessException("UNLOCK_CLIENT_UNVERIFIED");
        ct.ThrowIfCancellationRequested();return response;
    }
    // current independently checks approved scope, admin and pinned running
    // process; apply receives the service's exact binding and deadline guard.
    // Once apply starts, any uncertain result or lost ack triggers independent
    // authorized STOP recovery, even when the original feature approval expires.
    public static async Task<LocalUnlockActivationResult> ExecuteAsync(UnlockPilotPolicy approved,TimeProvider clock,
        Func<bool> current,Func<CancellationToken,Task<UnlockServiceChallenge>> issue,
        Func<UnlockServiceChallenge,Func<bool>,UnlockActivationResult> apply,
        Func<UnlockServiceChallenge,string,CancellationToken,Task<bool>> acknowledge,
        Func<bool> emergencyStop,CancellationToken cancellationToken=default)
    {
        bool attempted=false;
        bool Current()=>!cancellationToken.IsCancellationRequested&&current()&&
            clock.GetUtcNow()>=approved.IssuedUtc&&clock.GetUtcNow()<approved.ExpiresUtc;
        LocalUnlockActivationResult Recover()
        {
            bool stopped=false;
            try{stopped=emergencyStop();}
            catch(Exception ex) when(ex is not OutOfMemoryException){}
            return new(false,stopped,!stopped);
        }
        try
        {
            if(!Current())return new(false,false,false);
            var c=await issue(cancellationToken).ConfigureAwait(false);
            bool ChallengeCurrent()=>Current()&&clock.GetUtcNow()<c.ExpiresUtc;
            if(c.ChallengeId==Guid.Empty||c.Binding.ServiceInstance==Guid.Empty||
                c.Binding!=approved.BindActivation(c.Binding.ServiceInstance)||c.ExpiresUtc>approved.ExpiresUtc||
                c.ExpiresUtc>clock.GetUtcNow().AddMinutes(2)||!ChallengeCurrent())return new(false,false,false);
            attempted=true;
            var result=apply(c,ChallengeCurrent);
            if(!result.ReadyForServiceAcknowledgement)
                return result.PersistedStop?new(false,true,false):Recover();
            if(result.PersistedStop||!Guid.TryParseExact(result.AppliedReceiptId,"N",out var receipt)||receipt==Guid.Empty||
                !ChallengeCurrent())return Recover();
            if(!await acknowledge(c,receipt.ToString("N"),cancellationToken).ConfigureAwait(false)||!ChallengeCurrent())return Recover();
            return new(true,false,false);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException)
        {
            return attempted?Recover():new(false,false,false);
        }
    }
}
