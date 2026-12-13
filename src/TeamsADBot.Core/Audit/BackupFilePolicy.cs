using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace TeamsADBot.Core.Audit;

// Structural file policy, independent of effective parent and token approval.
// No path creation or deletion, and no arbitrary file export route.
public static class BackupFilePolicy
{
    public const int MaximumCiphertext=16*1024*1024+65536;
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier Admin()=>new(WellKnownSidType.BuiltinAdministratorsSid,null);
    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier SystemAccount()=>new(WellKnownSidType.LocalSystemSid,null);

    [SupportedOSPlatform("windows")]
    public static FileSecurity BuildSecurity()
    {
        var sd=new FileSecurity();
        sd.SetAccessRuleProtection(true,false);sd.SetOwner(Admin());
        sd.AddAccessRule(new FileSystemAccessRule(Admin(),FileSystemRights.FullControl,AccessControlType.Allow));
        sd.AddAccessRule(new FileSystemAccessRule(SystemAccount(),FileSystemRights.FullControl,AccessControlType.Allow));
        return sd;
    }

    [SupportedOSPlatform("windows")]
    public static bool Matches(RawSecurityDescriptor sd)
    {
        if(sd.Owner is null||(!sd.Owner.Equals(Admin())&&!sd.Owner.Equals(SystemAccount()))||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            sd.DiscretionaryAcl is not RawAcl acl||acl.Count!=2)return false;
        var seen=new HashSet<SecurityIdentifier>();
        foreach(GenericAce item in acl)
            if(item is not CommonAce ace||ace.IsCallback||ace.AceFlags!=AceFlags.None||
                ace.AceQualifier!=AceQualifier.AccessAllowed||ace.AccessMask!=(int)FileSystemRights.FullControl||
                (!ace.SecurityIdentifier.Equals(Admin())&&!ace.SecurityIdentifier.Equals(SystemAccount()))||
                !seen.Add(ace.SecurityIdentifier))return false;
        return seen.Contains(Admin())&&seen.Contains(SystemAccount());
    }

    public static string Name(string receiptId,bool pending)
    {
        if(!Guid.TryParseExact(receiptId,"N",out var id)||id==Guid.Empty)
            throw new ArgumentException("BACKUP_FILE_RECEIPT_INVALID");
        return "audit-"+id.ToString("N")+".dpapi"+(pending?".pending":"");
    }

    public static string WriteNewCiphertext(FileStream file,ReadOnlySpan<byte> ciphertext)=>WriteNewPayload(file,ciphertext);

    // Shared byte-write primitive: caller selects format and enforces its bounds.
    internal static string WriteNewPayload(FileStream file,ReadOnlySpan<byte> ciphertext)
    {
        if(!file.CanRead||!file.CanWrite||!file.CanSeek||file.Length!=0)
            throw new InvalidOperationException("BACKUP_FILE_NOT_NEW");
        if(ciphertext.Length<1||ciphertext.Length>MaximumCiphertext)
            throw new InvalidDataException("BACKUP_FILE_SIZE");
        byte[] expected=SHA256.HashData(ciphertext);
        file.Position=0;file.Write(ciphertext);file.Flush(true);file.Position=0;
        if(file.Length!=ciphertext.Length||!CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(file)))
            throw new IOException("BACKUP_FILE_READBACK");
        return Convert.ToHexString(expected);
    }

    public static void VerifyCiphertext(FileStream file,int length,string sha256)
    {
        if(length<1||length>MaximumCiphertext||file.Length!=length||sha256.Length!=64||!sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("BACKUP_FILE_READBACK");
        file.Position=0;
        if(!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(sha256),SHA256.HashData(file)))
            throw new InvalidDataException("BACKUP_FILE_READBACK");
    }
}
