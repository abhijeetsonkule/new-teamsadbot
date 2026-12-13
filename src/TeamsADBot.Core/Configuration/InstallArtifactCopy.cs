using System.Security.Cryptography;

namespace TeamsADBot.Core.Configuration;

// File-content primitive only. Native installer owns ACLs, exclusive handles,
// canonical paths and independent artifact approval. Never executes a payload.
public static class InstallArtifactCopy
{
    public const long MaximumBytes=512L*1024*1024;
    private static byte[] Expected(string sha256)
    {
        if(sha256.Length!=64||!sha256.All(Uri.IsHexDigit))
            throw new ArgumentException("INSTALL_ARTIFACT_HASH_INVALID");
        return Convert.FromHexString(sha256);
    }
    public static void Verify(Stream image,string sha256)
    {
        ArgumentNullException.ThrowIfNull(image);
        byte[] expected=Expected(sha256);
        if(!image.CanRead||!image.CanSeek||image.Length is <2 or >MaximumBytes)
            throw new InvalidDataException("INSTALL_ARTIFACT_SIZE");
        image.Position=0;
        if(!CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(image)))
            throw new InvalidDataException("INSTALL_ARTIFACT_HASH_MISMATCH");
        image.Position=0;
    }
    public static void CopyNew(FileStream source,FileStream destination,string sha256)
    {
        ArgumentNullException.ThrowIfNull(source);ArgumentNullException.ThrowIfNull(destination);
        if(ReferenceEquals(source,destination)||!destination.CanRead||!destination.CanWrite||
            !destination.CanSeek||destination.Length!=0)
            throw new InvalidOperationException("INSTALL_ARTIFACT_DESTINATION_NOT_NEW");
        Verify(source,sha256);
        long length=source.Length;
        destination.Position=0;
        byte[] buffer=new byte[64*1024];
        long remaining=length;
        while(remaining>0)
        {
            int count=(int)Math.Min(remaining,buffer.Length);
            source.ReadExactly(buffer.AsSpan(0,count));
            destination.Write(buffer,0,count);
            remaining-=count;
        }
        if(source.ReadByte()!=-1||destination.Length!=length)
            throw new InvalidDataException("INSTALL_ARTIFACT_LENGTH_CHANGED");
        destination.Flush(true);
        Verify(destination,sha256);
    }
}
