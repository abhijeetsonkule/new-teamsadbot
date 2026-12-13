using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace TeamsADBot.Core.Configuration;

// Trusted local boundary. Actual NTFS DACL/owner checks and exclusive manager
// ownership must be implemented before production use. No host registration.
public interface IProtectedPathVerifier
{
    bool IsApproved(string absolutePath,bool directory);
}

[SupportedOSPlatform("windows")]
public sealed class ProtectedDraftStore
{
    private static readonly object Sync=new();
    private readonly string folder;
    private readonly IProtectedPathVerifier verifier;
    private string ConfigPath=>Path.Combine(folder,"config.enc");

    public ProtectedDraftStore(string approvedFolder,IProtectedPathVerifier verifier)
    {
        if(!Path.IsPathFullyQualified(approvedFolder)||approvedFolder.StartsWith(@"\\",StringComparison.Ordinal))
            throw new ArgumentException("CONFIG_PATH_INVALID");
        folder=Path.GetFullPath(approvedFolder);
        this.verifier=verifier??throw new ArgumentNullException(nameof(verifier));
    }

    private void CheckDirectory()
    {
        DirectoryInfo? current=new(folder);
        if(!current.Exists||!verifier.IsApproved(folder,true))throw new InvalidOperationException("CONFIG_PATH_UNAPPROVED");
        while(current is not null)
        {
            if((current.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("CONFIG_PATH_UNAPPROVED");
            current=current.Parent;
        }
    }
    private void CheckFile(string file)
    {
        if((File.GetAttributes(file)&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0||
            !verifier.IsApproved(file,false))throw new InvalidOperationException("CONFIG_PATH_UNAPPROVED");
    }
    private byte[] ReadValidated(string file)
    {
        CheckDirectory();CheckFile(file);
        using var stream=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(stream.Length is <1 or >512*1024)throw new InvalidDataException("CONFIG_SIZE_INVALID");
        var encoded=new byte[(int)stream.Length];stream.ReadExactly(encoded);
        var plain=ProtectedConfigurationEnvelope.Decrypt(encoded);
        try{ConfigurationDraftValidator.Validate(plain);return plain;}
        catch{CryptographicOperations.ZeroMemory(plain);throw;}
    }
    // Caller owns returned plaintext; no automatic fallback on corruption.
    public byte[] Read(){lock(Sync)return ReadValidated(ConfigPath);}
    public void Save(ReadOnlyMemory<byte> plaintext)
    {
        lock(Sync)
        {
            long revision=ConfigurationDraftValidator.Validate(plaintext);
            CheckDirectory();
            bool exists=File.Exists(ConfigPath);
            if(exists)
            {
                byte[] prior=ReadValidated(ConfigPath);
                try
                {
                    long previous=ConfigurationDraftValidator.Validate(prior);
                    if(previous==long.MaxValue||revision!=previous+1)throw new InvalidDataException("CONFIG_REVISION_INVALID");
                }
                finally{CryptographicOperations.ZeroMemory(prior);}
            }
            else if(revision!=1)throw new InvalidDataException("CONFIG_REVISION_INVALID");
            string suffix=Guid.NewGuid().ToString("N");
            string temp=Path.Combine(folder,"config-"+suffix+".enc.tmp");
            string backup=Path.Combine(folder,"config-"+suffix+".enc.bak");
            byte[] encoded=ProtectedConfigurationEnvelope.Encrypt(plaintext.Span);
            bool created=false;
            try
            {
                using(var stream=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.Read))
                {
                    created=true;CheckFile(temp);stream.Write(encoded);stream.Flush(flushToDisk:true);
                }
                byte[] validated=ReadValidated(temp);
                try
                {
                    if(!validated.AsSpan().SequenceEqual(plaintext.Span))throw new CryptographicException("CONFIG_VALIDATION_FAILED");
                }
                finally{CryptographicOperations.ZeroMemory(validated);}
                CheckDirectory();
                if(exists)
                {
                    CheckFile(ConfigPath);File.Replace(temp,ConfigPath,backup,false);CheckFile(backup);
                }
                else File.Move(temp,ConfigPath,false);
                CheckFile(ConfigPath);
            }
            finally{if(created&&File.Exists(temp))File.Delete(temp);}
        }
    }
}
