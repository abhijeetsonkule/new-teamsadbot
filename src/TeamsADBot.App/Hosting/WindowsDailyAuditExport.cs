using System.IO;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.App.Setup;

namespace TeamsADBot.App.Hosting;

// Installed write-disabled host only. No public route, ngrok, AD write or
// retention deletion. Logs inherit exact service-only directory policy.
// Service account is trusted within its own writable log subtree.
[SupportedOSPlatform("windows")]
internal static class WindowsDailyAuditExport
{
    internal static async Task RunAsync(InstallLayoutPlan layout,CancellationToken stop)
    {
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("AUDIT_EXPORT_IDENTITY");
        var service=new SecurityIdentifier(sid);
        var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var serviceGroup=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
        var dirs=new InstallDirectoryAcl(sid);var audit=new AuditStorageFilePolicy(sid);
        string folder=Path.Combine(layout.DataRoot,"logs");
        bool Storage()
        {
            try
            {
                if(stop.IsCancellationRequested)return false;
                using var impersonated=WindowsIdentity.GetCurrent(true);
                using var current=WindowsIdentity.GetCurrent();
                var principal=new WindowsPrincipal(current);
                return impersonated is null&&current.IsAuthenticated&&current.User?.Value==sid&&
                    !principal.IsInRole(WindowsBuiltInRole.Administrator)&&principal.IsInRole(serviceGroup)&&
                    layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
                    string.Equals(Environment.ProcessPath,layout.Executable,StringComparison.OrdinalIgnoreCase)&&
                    dirs.VerifyDirectory(folder,InstallDirectoryAccess.ServiceModify)&&audit.VerifyExisting(layout);
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        bool FileApproved(string path,bool mustExist)
        {
            try
            {
                if(!Storage()||Path.GetDirectoryName(path)!=folder)return false;
                string name=Path.GetFileName(path);
                if(name.Length!=22||!name.StartsWith("audit-",StringComparison.Ordinal)||!name.EndsWith(".jsonl",StringComparison.Ordinal)||
                    !DateOnly.TryParseExact(name.Substring(6,10),"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out _))return false;
                if(new DriveInfo(Path.GetPathRoot(folder)!).AvailableFreeSpace<128L*1024*1024)return false;
                FileAttributes attributes;
                try{attributes=File.GetAttributes(path);}
                catch(FileNotFoundException){return !mustExist;}
                if((attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)return false;
                var sd=new RawSecurityDescriptor(new FileInfo(path).GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access)
                    .GetSecurityDescriptorBinaryForm(),0);
                if(sd.Owner is null||(!sd.Owner.Equals(admin)&&!sd.Owner.Equals(system)&&!sd.Owner.Equals(service))||
                    (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||sd.DiscretionaryAcl is not RawAcl acl||acl.Count!=3)return false;
                var expected=new Dictionary<SecurityIdentifier,int>{{admin,(int)FileSystemRights.FullControl},
                    {system,(int)FileSystemRights.FullControl},{service,(int)(FileSystemRights.Modify|FileSystemRights.Synchronize)}};
                foreach(GenericAce item in acl)
                    if(item is not CommonAce ace||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||
                        ace.AceFlags is not (AceFlags.None or AceFlags.Inherited)||
                        !expected.Remove(ace.SecurityIdentifier,out int mask)||ace.AccessMask!=mask)return false;
                return expected.Count==0;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        var retry=new AuditExportBackoff();
        while(!stop.IsCancellationRequested)
        {
            bool blocked=true;
            try
            {
                if(Storage())
                {
                    var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
                    blocked=ledger.ExportPendingProtected(folder,DateTimeOffset.UtcNow,Storage,FileApproved).Blocked;
                }
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){/* Outbox remains authoritative; no raw exception logging. */}
            try{await Task.Delay(retry.Next(blocked),stop);}
            catch(OperationCanceledException) when(stop.IsCancellationRequested){break;}
        }
    }
}
