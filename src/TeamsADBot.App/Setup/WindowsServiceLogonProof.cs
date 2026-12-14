using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;

namespace TeamsADBot.App.Setup;

// Explicitly approved single service-logon check for the dedicated account,
// after protected staging and before SCM create. Never grant rights, retry
// credentials, log in an employee, start a process or dispatch AD operations.
[SupportedOSPlatform("windows")]
internal static class WindowsServiceLogonProof
{
    internal static void VerifyOnce(ServiceRegistrationPlan plan,SecureString password,
        ReadOnlyMemory<byte> draft,WindowsInstallerMutex mutex,Func<bool> approved)
    {
        ArgumentNullException.ThrowIfNull(approved);
        var audit=new AuditStorageFilePolicy(plan.AccountSid);
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var program=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
        var data=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        void Check()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(!mutex.IsHeld()||impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                !approved()||LocalPreflight.ReadServiceState()!=ObservedServiceState.Absent||
                !plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)||
                plan.Layout.Directories.Any(d=>!dirs.VerifyDirectory(d.Path,d.Access))||
                !program.IsApproved(plan.Layout.Executable,false)||!data.IsApproved(plan.Layout.Config,false)||
                !data.IsApproved(plan.Layout.EmergencyMarker,false)||!audit.VerifyExisting(plan.Layout))
                throw new UnauthorizedAccessException("INSTALL_LOGON_PROBE_BLOCKED");
        }
        Check();
        WindowsServiceRegistration.ValidatePassword(password);
        WindowsFreshInstallConfiguration.VerifyIdentity(plan,draft);
        string upn=FreshInstallConfiguration.Validate(draft,plan.AccountSid);
        Check();
        SafeAccessTokenHandle token;
        IntPtr secret=IntPtr.Zero;
        try
        {
            secret=Marshal.SecureStringToGlobalAllocUnicode(password);
            // UPN requires null domain. SERVICE logon (5), default provider (0).
            // This is OS account authentication, not the application's LDAP transport.
            if(!LogonUserW(upn,null,secret,5,0,out token))
            {
                token?.Dispose();
                throw new UnauthorizedAccessException("INSTALL_SERVICE_LOGON_FAILED");
            }
        }
        finally{if(secret!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(secret);}
        using(token)
        {
            Check();
            using(var loggedOn=new WindowsIdentity(token.DangerousGetHandle()))
                if(!Matches(loggedOn,plan.AccountSid))throw new UnauthorizedAccessException("INSTALL_SERVICE_TOKEN_MISMATCH");
            WindowsIdentity.RunImpersonated(token,()=>
            {
                bool Identity()
                {
                    using var current=WindowsIdentity.GetCurrent(true);
                    return current is not null&&Matches(current,plan.AccountSid);
                }
                if(!ServiceLogonAccessProbe.Verify(plan.Layout,Identity,Observe))
                    throw new UnauthorizedAccessException("INSTALL_SERVICE_EFFECTIVE_ACCESS_FAILED");
                bool Storage()=>Identity()&&audit.VerifyExisting(plan.Layout);
                OperationLedger.ForRetainedStorage(plan.Layout.AuditDatabase,Storage).VerifyRetainedStartupAccess();
            });
        }
        Check(); // verify revert and current independent approval
    }
    private static bool Matches(WindowsIdentity identity,string sid)=>
        identity.User?.Value==sid&&identity.User.IsAccountSid()&&
        !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    private static ExistingAccessResult Observe(ExistingAccessCheck check)
    {
        // OPEN_EXISTING, share read/write/delete; no DELETE_ON_CLOSE.
        // Backup semantics permits opening directories, not a privilege grant.
        using var file=CreateFileW(check.Path,check.Rights,7,IntPtr.Zero,3,
            0x00200000u|(check.Directory?0x02000000u:0u),IntPtr.Zero);
        int error=Marshal.GetLastWin32Error();
        return !file.IsInvalid?ExistingAccessResult.Allowed:error==5?ExistingAccessResult.Denied:ExistingAccessResult.Unavailable;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUserW(string username,string? domain,IntPtr password,uint logonType,uint provider,
        out SafeAccessTokenHandle token);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,
        uint creation,uint flags,IntPtr template);
}
