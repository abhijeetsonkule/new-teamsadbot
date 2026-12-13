using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Read-only interactive diagnostic. No external calls, raw exception text,
// configuration decryption, credential access, service changes or AD activity.
internal static class LocalPreflight
{
    internal static InstallLayoutPlan Layout()=>InstallLayoutPlan.Create(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

    internal static bool HasInstallFootprint()
    {
        try
        {
            var plan=Layout();
            return System.IO.Directory.Exists(plan.ProgramRoot)||System.IO.Directory.Exists(plan.DataRoot);
        }
        catch{return false;}
    }
    internal static LocalPreflightReport Collect()
    {
        bool supported=OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)&&
            RuntimeInformation.OSArchitecture==Architecture.X64&&RuntimeInformation.ProcessArchitecture==Architecture.X64;
        using var identity=WindowsIdentity.GetCurrent();
        bool admin=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        bool? footprint=null,cache=null;
        var service=ObservedServiceState.AccessDenied;
        if(admin)
        {
            try
            {
                var plan=Layout();
                footprint=System.IO.Directory.Exists(plan.ProgramRoot)||System.IO.Directory.Exists(plan.DataRoot);
                cache=SafeDirectory(plan.ServiceCache)&&SafeDirectory(plan.ServiceTemp);
            }
            catch{/* withheld rather than invented */}
            try{service=ReadServiceState();}catch{service=ObservedServiceState.Unknown;}
        }
        return LocalPreflightReport.Create(new(supported,admin,footprint,service,cache),DateTimeOffset.UtcNow);
    }
    private static bool SafeDirectory(string path)
    {
        try
        {
            if(new DriveInfo(Path.GetPathRoot(path)!).DriveFormat!="NTFS")return false;
            for(DirectoryInfo? d=new(path);d is not null;d=d.Parent)
                if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)return false;
            return true;
        }
        catch{return false;}
    }
    internal static ObservedServiceState ReadServiceState()
    {
        using var scm=OpenSCManagerW(null,null,1); // CONNECT only
        if(scm.IsInvalid)return Marshal.GetLastWin32Error()==5?ObservedServiceState.AccessDenied:ObservedServiceState.Unknown;
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,4); // QUERY_STATUS only
        if(service.IsInvalid)return Marshal.GetLastWin32Error() switch
        {1060=>ObservedServiceState.Absent,5=>ObservedServiceState.AccessDenied,_=>ObservedServiceState.Unknown};
        if(!QueryServiceStatus(service,out ServiceStatus status))return ObservedServiceState.Unknown;
        return status.CurrentState switch
        {1=>ObservedServiceState.Stopped,4=>ObservedServiceState.Running,
            2 or 3 or 5 or 6 or 7=>ObservedServiceState.Transitioning,_=>ObservedServiceState.Unknown};
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {public uint Type,CurrentState,ControlsAccepted,Win32ExitCode,ServiceExitCode,CheckPoint,WaitHint;}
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
    private static extern bool QueryServiceStatus(ServiceHandle service,out ServiceStatus status);
    [DllImport("advapi32.dll",ExactSpelling=true)]
    private static extern bool CloseServiceHandle(IntPtr service);
}
