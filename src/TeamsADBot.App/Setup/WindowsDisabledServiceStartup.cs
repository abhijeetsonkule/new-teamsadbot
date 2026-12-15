using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Local startup preflight for a freshly installed, write-disabled SCM host.
// No network/AD operations, credential logging, mutation replay or activation.
// SCM registration/start and independent installer acceptance are separate.
[SupportedOSPlatform("windows")]
internal static class WindowsDisabledServiceStartup
{
    internal static bool TryVerify(InstallLayoutPlan layout,bool recordReady=false,bool readOnly=false)
    {
        try
        {
            if(!OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)||
                RuntimeInformation.OSArchitecture!=Architecture.X64||RuntimeInformation.ProcessArchitecture!=Architecture.X64||
                !layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)||
                !string.Equals(Environment.ProcessPath,layout.Executable,StringComparison.OrdinalIgnoreCase))return false;
            using var identity=WindowsIdentity.GetCurrent();
            string sid=identity.User?.Value??throw new UnauthorizedAccessException("STARTUP_IDENTITY_REQUIRED");
            var serviceSid=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name).Translate(typeof(SecurityIdentifier));
            bool CurrentIdentity()
            {
                using var impersonated=WindowsIdentity.GetCurrent(true);
                using var current=WindowsIdentity.GetCurrent();
                var principal=new WindowsPrincipal(current);
                return impersonated is null&&current.User?.Value==sid&&current.User.IsAccountSid()&&
                    !principal.IsInRole(WindowsBuiltInRole.Administrator)&&principal.IsInRole(serviceSid);
            }
            if(!CurrentIdentity())return false;
            var directories=new InstallDirectoryAcl(sid);
            var audit=new AuditStorageFilePolicy(sid);
            var program=new WindowsConfigPathVerifier(layout.ProgramRoot,sid);
            var data=new WindowsConfigPathVerifier(layout.DataRoot,sid);
            bool CurrentStorage()
            {
                return CurrentIdentity()&&
                    layout.Directories.Where(d=>d.Access!=InstallDirectoryAccess.AdministratorsOnly)
                        .All(d=>directories.VerifyDirectory(d.Path,d.Access))&&
                    program.IsApproved(layout.Executable,false)&&data.IsApproved(layout.Config,false)&&
                    data.IsApproved(layout.EmergencyMarker,false)&&audit.VerifyExisting(layout)&&
                    DisabledStartupPolicy.ExtractionMatches(layout,Environment.GetEnvironmentVariable("DOTNET_BUNDLE_EXTRACT_BASE_DIR"),
                        Environment.GetEnvironmentVariable("TEMP"),Environment.GetEnvironmentVariable("TMP"));
            }
            if(!CurrentStorage())return false;
            // Hold read handles while checking the encrypted draft, STOP
            // marker and actual retained database transaction access.
            using var marker=new FileStream(layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(marker.Length!=1||marker.ReadByte()!=1)return false;
            using var config=new FileStream(layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(config.Length is <1 or >512*1024)return false;
            byte[] encoded=new byte[(int)config.Length];byte[]? plain=null;
            try
            {
                config.ReadExactly(encoded);
                plain=ProtectedConfigurationEnvelope.Decrypt(encoded);
                if(readOnly)FreshInstallConfiguration.ValidateReadOnly(plain,sid);
                else FreshInstallConfiguration.Validate(plain,sid);
                var ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,CurrentStorage);
                ledger.VerifyRetainedStartupAccess();
                if(!CurrentStorage())return false;
                if(recordReady)
                {
                    using var process=Process.GetCurrentProcess();
                    var stamp=new DisabledServiceStartupStamp((uint)process.Id,
                        new DateTimeOffset(process.StartTime.ToUniversalTime()),sid);
                    ledger.RecordDisabledStartupReady(stamp,DateTimeOffset.UtcNow);
                }
                return CurrentStorage();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
                if(plain is not null)CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
