using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Current independent SCM running PID and exact pipe owner/DACL are mandatory.
// The service retains full protected image and service-token self-verification.
[SupportedOSPlatform("windows")]
internal static class WindowsLocalManagerClient
{
    internal static async Task<LocalManagerClientOverview> ReadVerifiedOnceAsync(LocalManagerPipePolicy approved,
        ServiceRegistrationPlan plan,Func<bool> currentInstallationApproved,Func<string,LocalManagerRole?> currentRole,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(approved);ArgumentNullException.ThrowIfNull(plan);
        cancellationToken.ThrowIfCancellationRequested();
        if(approved.ServiceSid!=plan.AccountSid)throw new UnauthorizedAccessException("LOCAL_MANAGER_SERVICE_UNAPPROVED");
        return await WindowsInstalledServiceProof.WithManagerStatusProofAsync(plan,currentInstallationApproved,
            verify=>ReadOnceAsync(approved,verify,currentRole,cancellationToken)).ConfigureAwait(false);
    }

    private static async Task<LocalManagerClientOverview> ReadOnceAsync(LocalManagerPipePolicy approved,
        Func<uint,bool> verifyInstalledServiceProcess,Func<string,LocalManagerRole?> currentRole,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(approved);
        ArgumentNullException.ThrowIfNull(verifyInstalledServiceProcess);
        ArgumentNullException.ThrowIfNull(currentRole);
        string? CurrentInteractiveSid()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            // Read-only client must not lend an elevated token to the server.
            if(impersonated is not null||!identity.IsAuthenticated||
                new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                identity.User is not { } sid||!sid.IsAccountSid())return null;
            return sid.Value;
        }
        string? actor=CurrentInteractiveSid();
        if(actor is null||approved.RoleFor(actor) is not { } role||currentRole(actor)!=role)
            throw new UnauthorizedAccessException("LOCAL_MANAGER_CLIENT_DENIED");
        cancellationToken.ThrowIfCancellationRequested();

        // No GENERIC_WRITE (would include create-instance). Fixed local path,
        // no retry/busy wait; static impersonation, effective-only, no delegation.
        using var handle=CreateFileW(@"\\.\pipe\"+LocalManagerPipePolicy.PipeName,
            (uint)LocalManagerPipePolicy.ClientAccess,0,IntPtr.Zero,3,0x401A0000,IntPtr.Zero);
        if(handle.IsInvalid)throw new InvalidOperationException("LOCAL_MANAGER_PIPE_UNAVAILABLE");
        using var pipe=new NamedPipeClientStream(PipeDirection.InOut,true,true,handle);
        if(!GetNamedPipeServerProcessId(handle,out uint originalPid)||originalPid==0)
            throw new UnauthorizedAccessException("LOCAL_MANAGER_SERVER_UNVERIFIED");

        LocalManagerRole? Verify()
        {
            if(CurrentInteractiveSid()!=actor||approved.RoleFor(actor)!=role||currentRole(actor)!=role||
                !GetNamedPipeServerProcessId(handle,out uint pid)||pid!=originalPid||
                !verifyInstalledServiceProcess(pid))return null;
            var actual=pipe.GetAccessControl();
            if(!approved.Matches(new RawSecurityDescriptor(actual.GetSecurityDescriptorBinaryForm(),0)))return null;
            // Recheck independent SCM proof after ACL retrieval.
            return verifyInstalledServiceProcess(pid)&&currentRole(actor)==role?role:null;
        }
        return await LocalManagerClientProtocol.ReadOverviewOnceAsync(pipe,Verify,
            ()=>DateTimeOffset.UtcNow,cancellationToken).ConfigureAwait(false);
    }

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern SafePipeHandle CreateFileW(string name,uint access,uint share,IntPtr security,
        uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint processId);
}
