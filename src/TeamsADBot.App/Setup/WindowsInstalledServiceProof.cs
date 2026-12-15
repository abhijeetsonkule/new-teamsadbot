using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;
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
    // Ordinary users need no access to the service account token or protected
    // program/config files. Pin the SCM object (query-status only), and bind
    // its live PID to the connected pipe's OS PID and exact owner/DACL.
    // Full process/image/token proof remains on the service side.
    internal static async Task<T> WithManagerStatusProofAsync<T>(ServiceRegistrationPlan plan,
        Func<bool> approved,Func<Func<uint,bool>,Task<T>> action)
    {
        if(!approved()||!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))throw Denied();
        using var scm=OpenSCManagerW(null,null,1);
        if(scm.IsInvalid)throw Denied();
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,4);
        if(service.IsInvalid)throw Denied();
        var first=ReadState(service);
        if(first.State!=4||first.Type!=ServiceRegistrationPlan.OwnProcess||first.Pid==0)throw Denied();
        bool Current(uint connectedPid)
        {
            try
            {
                if(!approved()||connectedPid!=first.Pid)return false;
                var s=ReadState(service);
                return s.State==4&&s.Type==ServiceRegistrationPlan.OwnProcess&&s.Pid==connectedPid&&approved();
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        return await action(Current).ConfigureAwait(false);
    }

    // Read-only stopped/disabled ownership proof, held for one synchronous
    // administrator maintenance transaction. This does not disable or stop
    // the service, attest running code, or prove effective external approvals.
    internal static T WithStoppedDisabled<T>(ServiceRegistrationPlan plan,Func<bool> approved,Func<Func<bool>,T> action)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(approved);ArgumentNullException.ThrowIfNull(action);
        if(!approved()||!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))throw Denied();
        using var scm=OpenSCManagerW(null,null,1);
        if(scm.IsInvalid)throw Denied();
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,5);
        if(service.IsInvalid)throw Denied();
        var paths=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
        if(!paths.IsApproved(plan.Layout.ProgramRoot,true)||!paths.IsApproved(plan.Layout.Executable,false))throw Denied();
        using var image=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(image.Length is <2 or >512*1024*1024||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(image),Convert.FromHexString(plan.ExecutableSha256)))throw Denied();
        bool Current()
        {
            try
            {
                if(!approved()||!paths.IsApproved(plan.Layout.ProgramRoot,true)||!paths.IsApproved(plan.Layout.Executable,false))return false;
                var first=ReadState(service);var cfg=ReadConfig(service);var last=ReadState(service);
                return LocalManagerServiceProof.MatchesStoppedDisabled(plan,first.Pid,first.Type,first.State,cfg.StartType,cfg.Command,cfg.AccountSid)&&
                    LocalManagerServiceProof.MatchesStoppedDisabled(plan,last.Pid,last.Type,last.State,cfg.StartType,cfg.Command,cfg.AccountSid)&&approved();
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        if(!Current())throw Denied();
        T result=action(Current);
        if(!Current())throw Denied();
        return result;
    }
    // Emergency marker ownership proof only: query fixed SCM registration
    // and pin exact protected disk artifact. No process manipulation and no
    // requirement that the service is stopped; transitions must not prevent
    // requesting STOP. Does not attest running code or service acknowledgement.
    internal static T WithRegisteredInstallation<T>(ServiceRegistrationPlan plan,Func<bool> approved,Func<Func<bool>,T> action)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(approved);ArgumentNullException.ThrowIfNull(action);
        if(!approved()||!plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))throw Denied();
        using var scm=OpenSCManagerW(null,null,1);
        if(scm.IsInvalid)throw Denied();
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,5);
        if(service.IsInvalid)throw Denied();
        var paths=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
        if(!paths.IsApproved(plan.Layout.ProgramRoot,true)||!paths.IsApproved(plan.Layout.Executable,false))throw Denied();
        using var image=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(image.Length is <2 or >512*1024*1024||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(image),Convert.FromHexString(plan.ExecutableSha256)))throw Denied();
        bool Current()
        {
            try
            {
                if(!approved()||!paths.IsApproved(plan.Layout.ProgramRoot,true)||!paths.IsApproved(plan.Layout.Executable,false))return false;
                var cfg=ReadConfig(service);
                return cfg.StartType is 2 or 3 or 4&&cfg.Command==plan.BinaryCommand&&cfg.AccountSid==plan.AccountSid&&approved();
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        if(!Current())throw Denied();
        // No post-action authorization exception may mask a confirmed STOP.
        // The caller separately reports persisted marker and audit evidence.
        return action(Current);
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
    // Fresh installer verification only, not a manager/ordinary-user API.
    // Same pinned native process handle is used for creation time, identity,
    // liveness and receipt. The caller must own the installer mutex.
    internal bool VerifyDisabledStartup(WindowsInstallerMutex mutex,ReadOnlyMemory<byte> approvedDraft)
    {
        ArgumentNullException.ThrowIfNull(mutex);
        if(disposed||approvedDraft.IsEmpty||approvedDraft.Length>256*1024)return false;
        try
        {
            bool Administrator()
            {
                using var impersonated=WindowsIdentity.GetCurrent(true);
                using var current=WindowsIdentity.GetCurrent();
                return impersonated is null&&new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator);
            }
            if(!mutex.IsHeld()||!Administrator()||!Verify(pid)||!TryReadCreationTime(out var start))return false;
            var stamp=new DisabledServiceStartupStamp(pid,start,plan.AccountSid);
            var audit=new AuditStorageFilePolicy(plan.AccountSid);
            var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
            var dirs=new InstallDirectoryAcl(plan.AccountSid);
            bool Current()
            {
                return mutex.IsHeld()&&Administrator()&&Verify(pid)&&TryReadCreationTime(out var actual)&&actual==start&&
                    plan.Layout.Directories.All(d=>dirs.VerifyDirectory(d.Path,d.Access))&&
                    paths.IsApproved(plan.Layout.Config,false)&&paths.IsApproved(plan.Layout.EmergencyMarker,false)&&
                    audit.VerifyExisting(plan.Layout);
            }
            if(!Current())return false;
            using var config=new FileStream(plan.Layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
            using var marker=new FileStream(plan.Layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(marker.Length!=1||marker.ReadByte()!=1)return false;
            FreshInstallConfiguration.Verify(config,approvedDraft,plan.AccountSid);
            var ledger=OperationLedger.ForRetainedStorage(plan.Layout.AuditDatabase,Current);
            return ledger.VerifyDisabledStartupReceipt(stamp,Current,()=>DateTimeOffset.UtcNow)&&Current();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    private bool TryReadCreationTime(out DateTimeOffset startedUtc)
    {
        startedUtc=default;
        if(disposed||!GetProcessTimes(process,out var created,out _,out _,out _))return false;
        long ticks=((long)created.High<<32)|created.Low;
        if(ticks<=0)return false;
        startedUtc=new DateTimeOffset(DateTime.FromFileTimeUtc(ticks));
        return true;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeFileTime {public uint Low,High;}
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool GetProcessTimes(SafeProcessHandle process,out NativeFileTime created,
        out NativeFileTime exited,out NativeFileTime kernel,out NativeFileTime user);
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
