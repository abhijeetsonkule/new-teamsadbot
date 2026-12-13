using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Configuration;

// First-install marker only. No API here can enable writes or replace an
// existing marker. The protected directory and actual effective ACL require
// independent installer verification.
public static class EmergencyMarkerProvisioning
{
    [SupportedOSPlatform("windows")]
    public static FileSecurity BuildSecurity(string serviceSid)
    {
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var service=new SecurityIdentifier(serviceSid);
        if(!service.IsAccountSid()||service.Equals(system)||service.Equals(admin)||
            service.IsWellKnown(WellKnownSidType.LocalServiceSid)||service.IsWellKnown(WellKnownSidType.NetworkServiceSid))
            throw new ArgumentException("EMERGENCY_SERVICE_SID_INVALID");
        var security=new FileSecurity();
        security.SetAccessRuleProtection(true,false);
        security.SetOwner(admin);
        security.AddAccessRule(new FileSystemAccessRule(system,FileSystemRights.FullControl,AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(admin,FileSystemRights.FullControl,AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(service,FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize,AccessControlType.Allow));
        return security;
    }

    // Caller owns an exclusively opened, newly created file. Empty state or
    // interrupted initialization is already fail-closed for the reader.
    public static void InitializeStopped(FileStream file)
    {
        if(!file.CanRead||!file.CanWrite||!file.CanSeek||file.Length!=0)
            throw new InvalidOperationException("EMERGENCY_MARKER_NOT_NEW");
        file.Position=0;
        file.WriteByte(1);
        file.Flush(true);
        file.Position=0;
        if(file.Length!=1||file.ReadByte()!=1)throw new IOException("EMERGENCY_MARKER_READBACK_FAILED");
    }
}
