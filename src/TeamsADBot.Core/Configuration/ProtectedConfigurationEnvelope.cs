using System.Security.Cryptography;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TeamsADBot.Core.Configuration;

// Cryptographic envelope only. A machine-scope DPAPI blob is NOT an identity
// boundary. The manager must enforce protected NTFS ACLs, single writer and
// schema validation before any file persistence or activation.
[SupportedOSPlatform("windows")]
public static class ProtectedConfigurationEnvelope
{
    private const int Version=1;
    private const int MaxPlaintext=256*1024;
    private const int MaxEnvelope=512*1024;
    private static readonly byte[] Context=Encoding.UTF8.GetBytes("TeamsADBot|configuration|envelope=1|schema=2.1");
    private static readonly byte[] RoleContext=Encoding.UTF8.GetBytes("TeamsADBot|local-manager-roles|envelope=1|record=1");
    private static readonly JsonSerializerOptions Options=new()
    {
        PropertyNamingPolicy=JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,
        MaxDepth=4
    };

    private sealed record Envelope(int Version,byte[] WrappedKey,byte[] Nonce,byte[] Ciphertext,byte[] Tag);

    // Input is a caller-owned buffer; caller clears it when no longer required.
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext)=>EncryptFor(plaintext,Context);
    internal static byte[] EncryptLocalRoles(ReadOnlySpan<byte> plaintext)=>EncryptFor(plaintext,RoleContext);
    private static byte[] EncryptFor(ReadOnlySpan<byte> plaintext,byte[] context)
    {
        if(plaintext.IsEmpty || plaintext.Length>MaxPlaintext)
            throw new ArgumentException("CONFIG_SIZE_INVALID");
        byte[] key=RandomNumberGenerator.GetBytes(32);
        try
        {
            byte[] nonce=RandomNumberGenerator.GetBytes(12);
            byte[] ciphertext=new byte[plaintext.Length];
            byte[] tag=new byte[16];
            using(var aes=new AesGcm(key,16))
                aes.Encrypt(nonce,plaintext,ciphertext,tag,context);
            byte[] wrapped=ProtectedData.Protect(key,context,DataProtectionScope.LocalMachine);
            return JsonSerializer.SerializeToUtf8Bytes(new Envelope(Version,wrapped,nonce,ciphertext,tag),Options);
        }
        finally{CryptographicOperations.ZeroMemory(key);}
    }

    // No fallback key, plaintext path or automatic defaults. Returned plaintext
    // is owned by the caller and must be cleared after strict schema validation.
    public static byte[] Decrypt(ReadOnlySpan<byte> encoded)=>DecryptFor(encoded,Context);
    internal static byte[] DecryptLocalRoles(ReadOnlySpan<byte> encoded)=>DecryptFor(encoded,RoleContext);
    private static byte[] DecryptFor(ReadOnlySpan<byte> encoded,byte[] context)
    {
        if(encoded.IsEmpty || encoded.Length>MaxEnvelope)
            throw new CryptographicException("CONFIG_ENVELOPE_INVALID");
        Envelope? e;
        try {e=JsonSerializer.Deserialize<Envelope>(encoded,Options);}
        catch(JsonException){throw new CryptographicException("CONFIG_ENVELOPE_INVALID");}
        if(e is null || e.Version!=Version ||
            e.WrappedKey is not {Length:>0 and <=8192} ||
            e.Nonce is not {Length:12} || e.Tag is not {Length:16} ||
            e.Ciphertext is not {Length:>0 and <=MaxPlaintext})
            throw new CryptographicException("CONFIG_ENVELOPE_INVALID");
        byte[] key=ProtectedData.Unprotect(e.WrappedKey,context,DataProtectionScope.LocalMachine);
        byte[]? plain=null;
        try
        {
            if(key.Length!=32)throw new CryptographicException("CONFIG_KEY_INVALID");
            plain=new byte[e.Ciphertext.Length];
            using var aes=new AesGcm(key,16);
            aes.Decrypt(e.Nonce,e.Ciphertext,e.Tag,plain,context);
            return plain;
        }
        catch
        {
            if(plain is not null)CryptographicOperations.ZeroMemory(plain);
            throw;
        }
        finally{CryptographicOperations.ZeroMemory(key);}
    }
}
