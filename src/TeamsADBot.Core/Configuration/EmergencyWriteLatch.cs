namespace TeamsADBot.Core.Configuration;

// Local administrator-owned one-byte file in the read-only configuration root.
// Installer must provision it with restrictive ACL before enabling operations.
// Missing, malformed, inaccessible or unapproved state is always STOPPED.
// No clear/reset API: re-enablement belongs to separate reviewed activation.
public sealed class EmergencyWriteLatch
{
    private readonly string folder,path;
    private readonly IProtectedPathVerifier paths;
    private int observedStop;

    public EmergencyWriteLatch(string approvedConfigFolder,IProtectedPathVerifier paths)
    {
        if(!Path.IsPathFullyQualified(approvedConfigFolder)||approvedConfigFolder.StartsWith(@"\\",StringComparison.Ordinal))
            throw new ArgumentException("EMERGENCY_PATH_INVALID");
        folder=Path.TrimEndingDirectorySeparator(Path.GetFullPath(approvedConfigFolder));
        path=Path.Combine(folder,"emergency-write-stop");
        this.paths=paths??throw new ArgumentNullException(nameof(paths));
    }
    private void VerifyPath()
    {
        if(!paths.IsApproved(folder,true)||!paths.IsApproved(path,false))
            throw new InvalidOperationException("EMERGENCY_PATH_UNAPPROVED");
        for(DirectoryInfo? d=new(folder);d is not null;d=d.Parent)
            if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("EMERGENCY_PATH_UNAPPROVED");
        if((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new InvalidOperationException("EMERGENCY_PATH_UNAPPROVED");
    }
    public bool IsStopped()
    {
        if(Volatile.Read(ref observedStop)!=0)return true;
        try
        {
            VerifyPath();
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length==1&&file.ReadByte()==0&&Volatile.Read(ref observedStop)==0)return false;
        }
        catch{/* Fail closed, no raw exception output. */}
        Interlocked.Exchange(ref observedStop,1);
        return true;
    }

    // Caller must establish current local administrator authorization and
    // audited installation ownership. Never expose through public HTTP.
    // Latch memory first, then durably persist STOP. Failure still blocks this
    // instance but does not prove that other processes observed the request.
    public void RequestStop(Func<bool> authorizedLocalAdministrator)
    {
        if(!authorizedLocalAdministrator())throw new UnauthorizedAccessException("EMERGENCY_ADMIN_REQUIRED");
        Interlocked.Exchange(ref observedStop,1);
        VerifyPath();
        if(!authorizedLocalAdministrator())throw new UnauthorizedAccessException("EMERGENCY_ADMIN_REQUIRED");
        using var file=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        if(file.Length!=1)throw new InvalidDataException("EMERGENCY_MARKER_INVALID");
        if(!authorizedLocalAdministrator())throw new UnauthorizedAccessException("EMERGENCY_ADMIN_REQUIRED");
        file.Position=0;file.WriteByte(1);file.Flush(true);
        file.Position=0;
        if(file.ReadByte()!=1)throw new IOException("EMERGENCY_MARKER_READBACK_FAILED");
    }
    // Unlike IsStopped, this confirms actual durable marker contents;
    // missing/corrupt/locked state blocks writes but is not a success receipt.
    public bool ConfirmPersistedStop()
    {
        try
        {
            VerifyPath();
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            return file.Length==1&&file.ReadByte()==1;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
