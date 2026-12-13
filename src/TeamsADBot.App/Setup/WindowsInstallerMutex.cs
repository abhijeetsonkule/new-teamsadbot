using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// A fresh named kernel object is mandatory: never open, wait on, repair or
// trust an existing mutex. A squatted name denies installation, not bypasses it.
[SupportedOSPlatform("windows")]
internal sealed class WindowsInstallerMutex:IDisposable
{
    private readonly SafeWaitHandle handle;
    private readonly uint ownerThread;
    private bool disposed;
    private WindowsInstallerMutex(SafeWaitHandle handle)
    {this.handle=handle;ownerThread=GetCurrentThreadId();}
    internal static WindowsInstallerMutex Acquire()
    {
        using var impersonated=WindowsIdentity.GetCurrent(true);
        using var identity=WindowsIdentity.GetCurrent();
        if(impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("INSTALL_MUTEX_ADMIN_REQUIRED");
        var sd=InstallerMutexPolicy.Build();
        byte[] bytes=new byte[sd.BinaryLength];sd.GetBinaryForm(bytes,0);
        var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
        SafeWaitHandle created;int error;
        try
        {
            var attributes=new SecurityAttributes{Length=Marshal.SizeOf<SecurityAttributes>(),Descriptor=pin.AddrOfPinnedObject()};
            created=CreateMutexW(ref attributes,true,InstallerMutexPolicy.Name);
            error=Marshal.GetLastWin32Error();
        }
        finally{pin.Free();}
        if(created.IsInvalid||error==183)
        {created.Dispose();throw new InvalidOperationException("INSTALL_MUTEX_UNAVAILABLE");}
        try
        {
            if(!VerifyAcl(created))throw new UnauthorizedAccessException("INSTALL_MUTEX_ACL_INVALID");
            return new(created);
        }
        catch{ReleaseMutex(created);created.Dispose();throw;}
    }
    private static bool VerifyAcl(SafeWaitHandle handle)
    {
        GetKernelObjectSecurity(handle,5,null,0,out uint size);
        if(size<20||size>65536)return false;
        byte[] buffer=new byte[size];
        return GetKernelObjectSecurity(handle,5,buffer,size,out _)&&
            InstallerMutexPolicy.Matches(new RawSecurityDescriptor(buffer,0));
    }
    internal bool IsHeld()
    {
        if(disposed||handle.IsClosed||handle.IsInvalid||GetCurrentThreadId()!=ownerThread)return false;
        try{return VerifyAcl(handle);}catch{return false;}
    }
    public void Dispose()
    {
        if(disposed)return;
        if(GetCurrentThreadId()!=ownerThread)throw new InvalidOperationException("INSTALL_MUTEX_WRONG_THREAD");
        disposed=true;
        try{if(!ReleaseMutex(handle))throw new InvalidOperationException("INSTALL_MUTEX_RELEASE_FAILED");}
        finally{handle.Dispose();}
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {public int Length;public IntPtr Descriptor;public int InheritHandle;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern SafeWaitHandle CreateMutexW(ref SecurityAttributes attributes,[MarshalAs(UnmanagedType.Bool)] bool initialOwner,string name);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool ReleaseMutex(SafeWaitHandle handle);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    private static extern uint GetCurrentThreadId();
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool GetKernelObjectSecurity(SafeWaitHandle handle,uint info,[Out] byte[]? descriptor,uint size,out uint needed);
}
