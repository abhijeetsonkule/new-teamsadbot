using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Tunnel;

// Trusted release approval, not wizard-entered hash or remote response.
// A version and both SHA-256 hashes must be independently approved locally.
public sealed record AgentRelease(Uri DownloadUri,string Version,string ArchiveSha256,string ExeSha256,bool Approved)
{
    public bool IsValid=>Approved&&DownloadUri.IsAbsoluteUri&&DownloadUri.Scheme=="https"&&
        DownloadUri.Host=="bin.equinox.io"&&DownloadUri.IsDefaultPort&&DownloadUri.UserInfo.Length==0&&
        DownloadUri.Query.Length==0&&DownloadUri.Fragment.Length==0&&
        DownloadUri.AbsolutePath.EndsWith("/ngrok-v3-stable-windows-amd64.zip",StringComparison.Ordinal)&&
        Version.Length is >0 and <=32&&Version.StartsWith("3.",StringComparison.Ordinal)&&
        Version.Split('.').Length==3&&Version.Split('.').All(s=>s.Length>0&&s.All(char.IsAsciiDigit))&&
        Hash(ArchiveSha256)&&Hash(ExeSha256);
    private static bool Hash(string v)=>v.Length==64&&v.All(Uri.IsHexDigit);
}
public static class AgentAcquisition
{
    public const int MaxArchive=128*1024*1024;
    public const int MaxExecutable=256*1024*1024;

    // Downloads only the approved vendor URI with normal TLS validation,
    // no redirects, no credentials and no uncontrolled update channel.
    public static async Task<byte[]> DownloadAsync(AgentRelease release,CancellationToken ct=default)
    {
        if(!release.IsValid)throw new InvalidOperationException("AGENT_RELEASE_NOT_APPROVED");
        using var handler=new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,AutomaticDecompression=DecompressionMethods.None};
        using var client=new HttpClient(handler){Timeout=TimeSpan.FromMinutes(2)};
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));
        using var response=await client.GetAsync(release.DownloadUri,HttpCompletionOption.ResponseHeadersRead,timeout.Token).ConfigureAwait(false);
        if(response.StatusCode!=HttpStatusCode.OK||response.Content.Headers.ContentLength is >MaxArchive)
            throw new InvalidDataException("AGENT_DOWNLOAD_REJECTED");
        using var stream=await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
        using var output=new MemoryStream();
        byte[] buffer=new byte[65536];
        int count;
        while((count=await stream.ReadAsync(buffer,timeout.Token).ConfigureAwait(false))>0)
        {
            if(output.Length+count>MaxArchive)throw new InvalidDataException("AGENT_ARCHIVE_SIZE_INVALID");
            output.Write(buffer,0,count);
        }
        byte[] archive=output.ToArray();
        if(!Matches(archive,release.ArchiveSha256))throw new InvalidDataException("AGENT_ARCHIVE_HASH_MISMATCH");
        return archive;
    }

    // No extraction by arbitrary ZIP paths. Only the single exact root
    // ngrok.exe is accepted; verify both archive and extracted bytes.
    public static byte[] VerifyArchive(AgentRelease release,byte[] archive)
    {
        if(!release.IsValid||archive.Length is <1 or >MaxArchive||!Matches(archive,release.ArchiveSha256))
            throw new InvalidDataException("AGENT_ARCHIVE_REJECTED");
        using var input=new MemoryStream(archive,false);
        using var zip=new ZipArchive(input,ZipArchiveMode.Read);
        if(zip.Entries.Count!=1)throw new InvalidDataException("AGENT_ARCHIVE_LAYOUT_INVALID");
        var entry=zip.Entries[0];
        if(entry.FullName!="ngrok.exe"||entry.Length is <2 or >MaxExecutable)
            throw new InvalidDataException("AGENT_ARCHIVE_LAYOUT_INVALID");
        // Reject Unix symlink/special-file entries; Windows entries may have no Unix type.
        int type=(entry.ExternalAttributes>>16)&0xF000;
        if(type!=0&&type!=0x8000)throw new InvalidDataException("AGENT_ARCHIVE_LAYOUT_INVALID");
        using var content=entry.Open();
        var binary=new byte[(int)entry.Length];content.ReadExactly(binary);
        if(content.ReadByte()!=-1||binary[0]!=0x4D||binary[1]!=0x5A||!Matches(binary,release.ExeSha256))
            throw new InvalidDataException("AGENT_EXE_REJECTED");
        return binary;
    }
    public static bool Matches(ReadOnlySpan<byte> data,string expected)
    {
        if(expected.Length!=64||!expected.All(Uri.IsHexDigit))return false;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(data),Convert.FromHexString(expected));
    }

    // The installer supplies a trusted protected-path verifier. Existing
    // files are never overwritten. ACL provisioning and publisher/version
    // verification are independent installer gates, not claimed by this API.
    public static string StageNew(AgentRelease release,byte[] archive,string approvedFolder,IProtectedPathVerifier paths)=>
        StageNewApproved(release,archive,approvedFolder,paths,()=>true,_=>true);

    // Native composition must supply current approval and actual publisher/PE
    // verification. Verify staged bytes before promotion, then final readback.
    public static string StageNewApproved(AgentRelease release,byte[] archive,string approvedFolder,IProtectedPathVerifier paths,
        Func<bool> currentApproval,Func<string,bool> verifyPublisher,Func<string,FileStream>? createProtectedFile=null)
    {
        ArgumentNullException.ThrowIfNull(currentApproval);ArgumentNullException.ThrowIfNull(verifyPublisher);
        if(!currentApproval())throw new UnauthorizedAccessException("AGENT_APPROVAL_REVOKED");
        var binary=VerifyArchive(release,archive);
        if(!Path.IsPathFullyQualified(approvedFolder)||approvedFolder.StartsWith(@"\\",StringComparison.Ordinal)||
            !System.IO.Directory.Exists(approvedFolder)||!paths.IsApproved(approvedFolder,true))
            throw new InvalidOperationException("AGENT_PATH_NOT_APPROVED");
        for(DirectoryInfo? d=new(approvedFolder);d is not null;d=d.Parent)
            if((d.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("AGENT_PATH_NOT_APPROVED");
        string final=Path.Combine(approvedFolder,"ngrok.exe");
        if(File.Exists(final)||System.IO.Directory.Exists(final))throw new IOException("AGENT_EXISTS");
        string staged=Path.Combine(approvedFolder,"agent-"+Guid.NewGuid().ToString("N")+".tmp");
        bool created=false;
        try
        {
            if(!currentApproval()||!paths.IsApproved(approvedFolder,true))throw new UnauthorizedAccessException("AGENT_APPROVAL_REVOKED");
            using(var f=createProtectedFile is null?new FileStream(staged,FileMode.CreateNew,FileAccess.Write,FileShare.None):createProtectedFile(staged))
            {
                created=true;
                if(f.Length!=0||!f.CanWrite)throw new InvalidOperationException("AGENT_STAGING_NOT_NEW");
                f.Write(binary);f.Flush(true);
            }
            if(!VerifyExisting(release,staged,paths)||!verifyPublisher(staged)||!currentApproval())throw new InvalidDataException("AGENT_STAGING_REJECTED");
            if(!paths.IsApproved(approvedFolder,true)||!currentApproval())throw new InvalidOperationException("AGENT_PATH_NOT_APPROVED");
            File.Move(staged,final,false);
            if(!VerifyExisting(release,final,paths)||!verifyPublisher(final)||!currentApproval())throw new InvalidDataException("AGENT_STAGING_REJECTED");
            return final;
        }
        finally{if(createProtectedFile is null&&created&&File.Exists(staged))File.Delete(staged);}
        // Native staging preserves uncertain files for explicit reconciliation.
    }
    public static bool VerifyExisting(AgentRelease release,string path,IProtectedPathVerifier paths)
    {
        try
        {
            if(!release.IsValid||!Path.IsPathFullyQualified(path)||!paths.IsApproved(path,false)||
                (File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)return false;
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <2 or >MaxExecutable||file.ReadByte()!=0x4D||file.ReadByte()!=0x5A)return false;
            file.Position=0;
            return CryptographicOperations.FixedTimeEquals(SHA256.HashData(file),Convert.FromHexString(release.ExeSha256));
        }
        catch{return false;}
    }
}
