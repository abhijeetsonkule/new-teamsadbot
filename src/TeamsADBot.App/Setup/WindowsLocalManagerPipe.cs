using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// One-shot server candidate; NOT registered in the host or manager. Caller
// must hold verified installation/service ownership and independently approved
// SID policy. No remote clients, arbitrary endpoint names or control methods.
[SupportedOSPlatform("windows")]
internal static class WindowsLocalManagerPipe
{
    internal static async Task ServeOneAsync(LocalManagerPipePolicy policy,Func<bool> currentTransportApproved,
        Func<string,LocalManagerRole?> currentRole,Func<LocalManagerOverview> observe,CancellationToken cancellationToken,
        LocalUnlockManagerCommands? unlock=null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(currentTransportApproved);
        ArgumentNullException.ThrowIfNull(currentRole);
        ArgumentNullException.ThrowIfNull(observe);
        using var impersonated=WindowsIdentity.GetCurrent(true);
        using var identity=WindowsIdentity.GetCurrent();
        if(impersonated is not null||identity.User?.Value!=policy.ServiceSid||!currentTransportApproved())
            throw new UnauthorizedAccessException("LOCAL_MANAGER_SERVICE_UNAPPROVED");
        cancellationToken.ThrowIfCancellationRequested();

        using var pipe=Create(policy);
        using(var wait=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            wait.CancelAfter(TimeSpan.FromSeconds(5));
            await pipe.WaitForConnectionAsync(wait.Token).ConfigureAwait(false);
        }
        if(!currentTransportApproved())throw new UnauthorizedAccessException("LOCAL_MANAGER_TRANSPORT_REVOKED");
        await LocalManagerProtocol.ServeOverviewOnceAsync(pipe,
            ()=>currentTransportApproved()?WindowsLocalManagerPeer.Capture(pipe):null,
            sid=>
            {
                var role=policy.RoleFor(sid);
                return role is not null&&currentTransportApproved()&&currentRole(sid)==role?role:null;
            },observe,cancellationToken,unlock).ConfigureAwait(false);
    }

    // Connected read-only candidate, not host registration. Each transport
    // or actor check reloads the protected current policy; any conflict or
    // loss of approval invalidates the entire original connection snapshot.
    internal static Task ServeApprovedInitialOverviewAsync(ServiceRegistrationPlan plan,
        Func<bool> currentServiceOwnershipApproved,Func<string,bool> effectiveParentApproved,
        Func<LocalManagerRoleRecord,string,bool> currentApproval,Func<LocalManagerOverview> observe,
        CancellationToken cancellationToken,LocalUnlockManagerCommands? unlock=null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        LocalManagerRoleSnapshot? Read()=>WindowsLocalRoleRecordStore.ReadCurrentInitial(plan,
            currentServiceOwnershipApproved,effectiveParentApproved,currentApproval);
        var initial=Read()??throw new UnauthorizedAccessException("LOCAL_MANAGER_POLICY_UNAVAILABLE");
        return ServeOneAsync(initial.CreatePipePolicy(),()=>initial.SameAs(Read()),
            sid=>initial.ResolveCurrent(sid,Read),observe,cancellationToken,unlock);
    }

    private static NamedPipeServerStream Create(LocalManagerPipePolicy policy)
    {
        var descriptor=policy.BuildDescriptor();
        var bytes=new byte[descriptor.BinaryLength];descriptor.GetBinaryForm(bytes,0);
        IntPtr memory=Marshal.AllocHGlobal(bytes.Length);
        SafePipeHandle handle;
        try
        {
            Marshal.Copy(bytes,0,memory,bytes.Length);
            var attributes=new SecurityAttributes
            {
                Length=Marshal.SizeOf<SecurityAttributes>(),Descriptor=memory,Inherit=false
            };
            handle=CreateNamedPipeW(@"\\.\pipe\"+LocalManagerPipePolicy.PipeName,LocalManagerPipePolicy.OpenMode,
                LocalManagerPipePolicy.PipeMode,1,256,256,5000,ref attributes);
        }
        finally{Marshal.FreeHGlobal(memory);}
        if(handle.IsInvalid){handle.Dispose();throw new InvalidOperationException("LOCAL_MANAGER_PIPE_CREATE_FAILED");}
        NamedPipeServerStream? pipe=null;
        try
        {
            pipe=new NamedPipeServerStream(PipeDirection.InOut,true,false,handle);
            var actual=pipe.GetAccessControl();
            if(!policy.Matches(new RawSecurityDescriptor(actual.GetSecurityDescriptorBinaryForm(),0)))
                throw new UnauthorizedAccessException("LOCAL_MANAGER_PIPE_ACL_MISMATCH");
            return pipe;
        }
        catch
        {
            if(pipe is not null)pipe.Dispose();else handle.Dispose();
            throw;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern SafePipeHandle CreateNamedPipeW(string name,uint openMode,uint pipeMode,uint maxInstances,
        uint outBufferSize,uint inBufferSize,uint defaultTimeout,ref SecurityAttributes securityAttributes);
}
