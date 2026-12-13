using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Tunnel;

// Installer must pre-provision this non-secret one-byte file in an independently
// verified restricted writable state directory. Never auto-create, delete, or
// reset it. FileShare.None spans launch through confirmed process cleanup.
public sealed class TunnelOwnershipLease : IDisposable
{
    private readonly FileStream file;
    private bool disposed;
    private TunnelOwnershipLease(FileStream file)=>this.file=file;

    public static TunnelOwnershipLease Acquire(string path,IProtectedPathVerifier verifier)
    {
        TunnelProtectedPath.RequireFile(path,verifier);
        if(Path.GetFileName(path)!="tunnel.lease")throw new InvalidOperationException("TUNNEL_LEASE_PATH_INVALID");
        var file=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        try
        {
            if(file.Length!=1||file.ReadByte()!=0)
                throw new InvalidOperationException("TUNNEL_PREVIOUS_OWNERSHIP_UNCERTAIN");
            // Mark dirty durably before any native start attempt. A crash,
            // uncertain cleanup or incomplete write must not permit auto-retry.
            file.Position=0;file.WriteByte(1);file.Flush(true);
            return new(file);
        }
        catch{file.Dispose();throw;}
    }
    // Only after confirmed job cleanup or before ANY native start attempt.
    public void ConfirmClean()
    {
        ObjectDisposedException.ThrowIf(disposed,this);
        file.Position=0;file.WriteByte(0);file.Flush(true);
    }
    public void Dispose()
    {
        if(disposed)return;disposed=true;
        file.Dispose(); // deliberately does not clear an uncertain marker
    }
}

internal static class TunnelProtectedPath
{
    internal static void RequireFile(string path,IProtectedPathVerifier verifier)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal))
            throw new InvalidOperationException("TUNNEL_PATH_NOT_APPROVED");
        string full=Path.GetFullPath(path);
        if(!string.Equals(full,path,StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("TUNNEL_PATH_NOT_APPROVED");
        var parent=Path.GetDirectoryName(full);
        if(parent is null||!verifier.IsApproved(parent,true)||!verifier.IsApproved(full,false)||
            (File.GetAttributes(full)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new InvalidOperationException("TUNNEL_PATH_NOT_APPROVED");
        for(DirectoryInfo? d=new(parent);d is not null;d=d.Parent)
            if((d.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("TUNNEL_PATH_NOT_APPROVED");
    }
}
