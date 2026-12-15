using TeamsADBot.Core.Audit;

namespace TeamsADBot.Core.Configuration;

// No service registration or public API. Native callers must establish
// exclusive administrator ownership and independently reviewed approval.
// A released marker is NOT sufficient to authorize a single write.
public sealed class UnlockActivationMarker
{
    private readonly string folder,path;
    private readonly IProtectedPathVerifier paths;
    public UnlockActivationMarker(string approvedFolder,IProtectedPathVerifier paths)
    {
        if(!Path.IsPathFullyQualified(approvedFolder)||approvedFolder.StartsWith(@"\\",StringComparison.Ordinal))
            throw new ArgumentException("UNLOCK_MARKER_PATH");
        folder=Path.TrimEndingDirectorySeparator(Path.GetFullPath(approvedFolder));
        path=Path.Combine(folder,"emergency-write-stop");
        this.paths=paths??throw new ArgumentNullException(nameof(paths));
    }
    private void Verify()
    {
        if(!paths.IsApproved(folder,true)||!paths.IsApproved(path,false))throw new UnauthorizedAccessException("UNLOCK_MARKER_PATH");
        for(DirectoryInfo? d=new(folder);d is not null;d=d.Parent)
            if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)throw new UnauthorizedAccessException("UNLOCK_MARKER_PATH");
        if((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new UnauthorizedAccessException("UNLOCK_MARKER_PATH");
    }
    private bool Confirm(byte expected)
    {
        try
        {
            Verify();using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            return f.Length==1&&f.ReadByte()==expected;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    public bool ConfirmStopped()=>Confirm(1);
    public bool ConfirmReleased()=>Confirm(0);
    internal void Release(Func<bool> current)
    {
        if(!current())throw new UnauthorizedAccessException("UNLOCK_RELEASE_DENIED");
        Verify();
        using(var f=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough))
        {
            if(f.Length!=1||f.ReadByte()!=1||!current())throw new InvalidOperationException("UNLOCK_RELEASE_DENIED");
            f.Position=0;f.WriteByte(0);f.Flush(true);f.Position=0;
            if(f.Length!=1||f.ReadByte()!=0)throw new IOException("UNLOCK_RELEASE_READBACK");
        }
        if(!ConfirmReleased()||!current())throw new InvalidOperationException("UNLOCK_RELEASE_UNCONFIRMED");
    }
    internal bool RestoreStop(Func<bool> rollbackOwnership)
    {
        try
        {
            if(!rollbackOwnership())return false;
            Verify();
            using(var f=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough))
            {
                if(f.Length!=1||!rollbackOwnership())return false;
                f.Position=0;f.WriteByte(1);f.Flush(true);f.Position=0;
                if(f.Length!=1||f.ReadByte()!=1)return false;
            }
            return ConfirmStopped();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}

// The result is an administrative transaction receipt, not proof the
// service has acknowledged the activation. Never use it as dispatch authority.
public sealed record UnlockActivationResult(bool ReadyForServiceAcknowledgement,bool PersistedStop,string? AppliedReceiptId,string? TerminalReceiptId);

public static class UnlockActivationTransaction
{
    // current must not open the marker for data reads: it is also called
    // inside the exclusive marker handle. rollbackOwnership is independent
    // of the feature approval, but must still prove protected ownership.
    public static UnlockActivationResult Execute(OperationLedger ledger,UnlockActivationBinding binding,
        UnlockActivationMarker marker,Func<string?> administrator,Func<bool> current,
        Func<bool> rollbackOwnership,TimeProvider clock)
    {
        string? prepared=null;bool releaseAttempted=false;
        try
        {
            if(!current()||!rollbackOwnership()||!marker.ConfirmStopped())return new(false,marker.ConfirmStopped(),null,null);
            prepared=ledger.RecordUnlockActivation(binding,"PREPARED",administrator,current,marker.ConfirmStopped,clock.GetUtcNow());
            if(!current()||!rollbackOwnership()||!marker.ConfirmStopped())throw new InvalidOperationException("UNLOCK_PREPARE_REVOKED");
            releaseAttempted=true;
            marker.Release(current);
            string applied=ledger.RecordUnlockActivation(binding,"APPLIED",administrator,current,marker.ConfirmReleased,clock.GetUtcNow());
            if(!current()||!rollbackOwnership()||!marker.ConfirmReleased()||
                !ledger.IsCurrentUnlockActivation(binding,clock.GetUtcNow())||!current())
                throw new InvalidOperationException("UNLOCK_APPLY_UNCONFIRMED");
            return new(true,false,applied,null);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException)
        {
            // Do not touch an unrelated active marker on failed preparation or
            // replay. After attempting release, restore STOP even if the
            // feature approval was revoked; never bypass path/ownership checks.
            bool stopped=releaseAttempted?marker.RestoreStop(rollbackOwnership):marker.ConfirmStopped();
            string? terminal=null;
            if(prepared is not null)
            {
                try
                {
                    if(stopped)
                        terminal=ledger.RecordUnlockActivation(binding,"BLOCKED",administrator,current,marker.ConfirmStopped,clock.GetUtcNow());
                    else
                        terminal=ledger.RecordUnlockActivation(binding,"OUTCOME_UNKNOWN",administrator,current,()=>true,clock.GetUtcNow());
                }
                catch(Exception failure) when(failure is not OutOfMemoryException){/* no receipt claimed */}
            }
            // No successful acknowledgement is returned after any failure.
            return new(false,stopped&&marker.ConfirmStopped(),null,terminal);
        }
    }
}
