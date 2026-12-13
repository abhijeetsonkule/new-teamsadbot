using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Read-only candidate; no ACL or token privilege changes.
// Pin original process and protected disk image throughout the request.
// The file digest is not an in-memory process attestation.
[SupportedOSPlatform("windows")]
internal sealed class WindowsInstalledServiceProof:IDisposable
{
    private readonly ServiceRegistrationPlan plan;
    private readonly Func<bool> approved;
    private readonly ServiceHandle scm,service;
    private readonly SafeProcessHandle process;
    private readonly FileStream image;
    private readonly uint pid;
    private bool disposed;
    private WindowsInstalledServiceProof(ServiceRegistrationPlan plan,Func<bool> approved,ServiceHandle scm,
        ServiceHandle service,SafeProcessHandle process,FileStream image,uint pid)
    {
        this.plan=plan;this.approved=approved;this.scm=scm;this.service=service;
        this.process=process;this.image=image;this.pid=pid;
    }

    internal static WindowsInstalledServiceProof Open(ServiceRegistrationPlan plan,Func<bool> approved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(approved);
        if(!approved()||!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))throw Denied();
        ServiceHandle? scm=null,service=null;SafeProcessHandle? process=null;FileStream? image=null;
        try
        {
            scm=OpenSCManagerW(null,null,1);
            if(scm.IsInvalid)throw Denied();
            service=OpenServiceW(scm,ServiceRegistrationPlan.Name,5); // QUERY_CONFIG | QUERY_STATUS
            if(service.IsInvalid)throw Denied();
            var state=ReadState(service);
            if(state.State!=4||state.Type!=ServiceRegistrationPlan.OwnProcess||state.Pid==0)throw Denied();
            process=OpenProcess(0x00101000,false,state.Pid);
            if(process.IsInvalid)throw Denied();
            var paths=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
            if(!paths.IsApproved(plan.Layout.ProgramRoot,true)||!paths.IsApproved(plan.Layout.Executable,false))throw Denied();
            image=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(image.Length is <2 or >512*1024*1024||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(image),Convert.FromHexString(plan.ExecutableSha256)))throw Denied();
            var proof=new WindowsInstalledServiceProof(plan,approved,scm,service,process,image,state.Pid);
            if(!proof.Verify(state.Pid))throw Denied();
            scm=null;service=null;process=null;image=null;
            return proof;
        }
        finally{image?.Dispose();process?.Dispose();service?.Dispose();scm?.Dispose();}
    }
    private static UnauthorizedAccessException Denied()=>new("LOCAL_MANAGER_SERVER_UNVERIFIED");
    internal bool Verify(uint connectedPid)
    {
        if(disposed||connectedPid!=pid)return false;
        try
        {
            if(!approved()||WaitForSingleObject(process,0)!=258||GetProcessId(process)!=pid)return false;
            var state=ReadState(service);
            if(state.Pid!=pid||state.State!=4||state.Type!=ServiceRegistrationPlan.OwnProcess)return false;
            var config=ReadConfig(service);
            var name=new StringBuilder(32768);uint length=(uint)name.Capacity;
            if(!QueryFullProcessImageNameW(process,0,name,ref length)||length==0)return false;
            if(!OpenProcessToken(process,8,out var token)){token?.Dispose();return false;}
            using(token)
            using(var identity=new WindowsIdentity(token.DangerousGetHandle()))
            {
                var principal=new WindowsPrincipal(identity);
                var serviceSid=(SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name)
                    .Translate(typeof(SecurityIdentifier));
                var observed=new ServiceProcessObservation(state.Pid,GetProcessId(process),state.Type,state.State,config.StartType,
                    config.Command,config.AccountSid,name.ToString(),identity.User?.Value,
                    principal.IsInRole(serviceSid),principal.IsInRole(WindowsBuiltInRole.Administrator),WaitForSingleObject(process,0)==258);
                if(!LocalManagerServiceProof.Matches(plan,pid,observed))return false;
            }
            var last=ReadState(service);
            return last.Pid==pid&&last.State==4&&last.Type==ServiceRegistrationPlan.OwnProcess&&
                WaitForSingleObject(process,0)==258&&approved();
        }
        catch{return false;}
    }
    private static ServiceStatusProcess ReadState(ServiceHandle service)
    {
        if(!QueryServiceStatusEx(service,0,out var result,(uint)Marshal.SizeOf<ServiceStatusProcess>(),out _))throw Denied();
        return result;
    }
    private static (uint StartType,string? Command,string? AccountSid) ReadConfig(ServiceHandle service)
    {
        QueryServiceConfigW(service,IntPtr.Zero,0,out uint size);
        if(size<Marshal.SizeOf<QueryConfig>()||size>65536)throw Denied();
        IntPtr buffer=Marshal.AllocHGlobal((int)size);
        try
        {
            if(!QueryServiceConfigW(service,buffer,size,out _))throw Denied();
            var cfg=Marshal.PtrToStructure<QueryConfig>(buffer);
            if(cfg.Type!=ServiceRegistrationPlan.OwnProcess)throw Denied();
            string? account=Marshal.PtrToStringUni(cfg.Account);
            if(string.IsNullOrWhiteSpace(account))throw Denied();
            var sid=(SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
            return (cfg.StartType,Marshal.PtrToStringUni(cfg.BinaryPath),sid.Value);
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }
    public void Dispose()
    {
        if(disposed)return;disposed=true;
        image.Dispose();process.Dispose();service.Dispose();scm.Dispose();
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {public uint Type,State,Controls,Win32Exit,ServiceExit,Checkpoint,WaitHint,Pid,Flags;}
    [StructLayout(LayoutKind.Sequential)]
    private struct QueryConfig
    {
        public uint Type,StartType,ErrorControl;
        public IntPtr BinaryPath,LoadOrderGroup;
        public uint Tag;
        public IntPtr Dependencies,Account,DisplayName;
    }
    private sealed class ServiceHandle:SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle():base(true){}
        protected override bool ReleaseHandle()=>CloseServiceHandle(handle);
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern ServiceHandle OpenSCManagerW(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle scm,string name,uint access);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service,int level,out ServiceStatusProcess status,uint size,out uint needed);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceConfigW(ServiceHandle service,IntPtr buffer,uint size,out uint needed);
    [DllImport("advapi32.dll",ExactSpelling=true)]
    private static extern bool CloseServiceHandle(IntPtr service);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern SafeProcessHandle OpenProcess(uint access,[MarshalAs(UnmanagedType.Bool)] bool inherit,uint pid);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    private static extern uint GetProcessId(SafeProcessHandle process);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle,uint milliseconds);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,uint flags,StringBuilder path,ref uint length);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process,uint access,out SafeAccessTokenHandle token);
}
