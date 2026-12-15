using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace TeamsADBot.Core.Configuration;

// Fresh disabled configuration only, not a deployment approval or activation.
public static class FreshInstallConfiguration
{
    public static string Validate(ReadOnlyMemory<byte> draft,string approvedServiceSid)
    {
        if(ConfigurationDraftValidator.Validate(draft)!=1)
            throw new InvalidDataException("INSTALL_CONFIG_REVISION_INVALID");
        return ValidateIdentity(draft,approvedServiceSid);
    }
    public static string ValidateReadOnly(ReadOnlyMemory<byte> draft,string approvedServiceSid)
    {
        ConfigurationDraftValidator.ValidateReadOnly(draft);
        return ValidateIdentity(draft,approvedServiceSid);
    }
    private static string ValidateIdentity(ReadOnlyMemory<byte> draft,string approvedServiceSid)
    {
        using var doc=JsonDocument.Parse(draft);
        var ad=doc.RootElement.GetProperty("activeDirectory");
        string? sid=ad.GetProperty("serviceAccountSid").GetString();
        string? upn=ad.GetProperty("serviceAccountUpn").GetString();
        if(string.IsNullOrEmpty(approvedServiceSid)||sid!=approvedServiceSid||
            upn is null||upn.Length is <3 or >256||upn.Any(char.IsWhiteSpace)||
            upn.Count(c=>c=='@')!=1||upn.StartsWith('@')||upn.EndsWith('@'))
            throw new InvalidDataException("INSTALL_CONFIG_IDENTITY_INVALID");
        return upn;
    }

    [SupportedOSPlatform("windows")]
    public static void WriteNew(FileStream destination,ReadOnlyMemory<byte> draft,string approvedServiceSid)
    {
        ArgumentNullException.ThrowIfNull(destination);
        Validate(draft,approvedServiceSid);
        if(!destination.CanRead||!destination.CanWrite||!destination.CanSeek||destination.Length!=0)
            throw new InvalidOperationException("INSTALL_CONFIG_NOT_NEW");
        byte[] encoded=ProtectedConfigurationEnvelope.Encrypt(draft.Span);
        try
        {
            destination.Position=0;destination.Write(encoded);destination.Flush(true);
            Verify(destination,draft,approvedServiceSid);
        }
        finally{CryptographicOperations.ZeroMemory(encoded);}
    }

    [SupportedOSPlatform("windows")]
    public static void Verify(FileStream file,ReadOnlyMemory<byte> expected,string approvedServiceSid)
    {
        Validate(expected,approvedServiceSid);
        if(!file.CanRead||!file.CanSeek||file.Length is <1 or >512*1024)
            throw new InvalidDataException("INSTALL_CONFIG_ENVELOPE_INVALID");
        file.Position=0;
        byte[] encoded=new byte[(int)file.Length];byte[]? plain=null;
        try
        {
            file.ReadExactly(encoded);
            plain=ProtectedConfigurationEnvelope.Decrypt(encoded);
            Validate(plain,approvedServiceSid);
            if(!CryptographicOperations.FixedTimeEquals(plain,expected.Span))
                throw new InvalidDataException("INSTALL_CONFIG_READBACK_MISMATCH");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            if(plain is not null)CryptographicOperations.ZeroMemory(plain);
        }
    }
}
