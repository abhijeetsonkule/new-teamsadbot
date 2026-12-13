using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Tunnel;

// Native ownership primitive only. Caller must verify protected binary/config,
// exclusive cross-process lease and provider approvals before invoking Start.
// No registration in the inactive host. No shell, inherited handles or raw logs.
[SupportedOSPlatform("windows")]
internal sealed class WindowsOwnedJob : IOwnedTunnel
{
    private readonly SafeFileHandle job,process;
    private readonly Func<CancellationToken,Task<bool>> probe;
    private int disposed;
    internal uint ProcessId {get;}
    internal bool CleanupVerified {get;private set;}
    private WindowsOwnedJob(SafeFileHandle job,SafeFileHandle process,uint pid,Func<CancellationToken,Task<bool>> probe)
    {this.job=job;this.process=process;ProcessId=pid;this.probe=probe;}

    internal static WindowsOwnedJob Start(ProcessStartInfo spec,Func<CancellationToken,Task<bool>> probe)
    {
        if(spec.UseShellExecute||!spec.CreateNoWindow||!Path.IsPathFullyQualified(spec.FileName)||
            spec.FileName.StartsWith(@"\\",StringComparison.Ordinal)||spec.Arguments.Length!=0||
            !File.Exists(spec.FileName))throw new InvalidOperationException("TUNNEL_PROCESS_SPEC_INVALID");
        ArgumentNullException.ThrowIfNull(probe);
        string command=string.Join(" ",new[]{Quote(spec.FileName)}.Concat(spec.ArgumentList.Select(Quote)));
        if(command.Length>=32767)throw new InvalidOperationException("TUNNEL_PROCESS_SPEC_INVALID");
        var job=CreateJobObjectW(IntPtr.Zero,null);
        if(job.IsInvalid){job.Dispose();throw new InvalidOperationException("TUNNEL_JOB_CREATE_FAILED");}
        SafeFileHandle? process=null;
        IntPtr attributes=IntPtr.Zero,jobList=IntPtr.Zero,environment=IntPtr.Zero;
        bool initialized=false,success=false;
        char[]? env=null;
        ProcessInformation pi=default;
        try
        {
            var limits=new ExtendedLimits{Basic=new BasicLimits{LimitFlags=0x2000}}; // KILL_ON_JOB_CLOSE; no breakaway
            if(!SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf<ExtendedLimits>()))
                throw new InvalidOperationException("TUNNEL_JOB_LIMIT_FAILED");
            nuint bytes=0;
            InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref bytes);
            if(bytes==0||bytes>1024*1024)throw new InvalidOperationException("TUNNEL_JOB_ATTRIBUTE_FAILED");
            attributes=Marshal.AllocHGlobal((int)bytes);
            if(!InitializeProcThreadAttributeList(attributes,1,0,ref bytes))
                throw new InvalidOperationException("TUNNEL_JOB_ATTRIBUTE_FAILED");
            initialized=true;
            jobList=Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.WriteIntPtr(jobList,job.DangerousGetHandle());
            // JOB_LIST associates the child at creation, not after it has executed.
            if(!UpdateProcThreadAttribute(attributes,0,(nuint)0x0002000D,jobList,(nuint)IntPtr.Size,IntPtr.Zero,IntPtr.Zero))
                throw new InvalidOperationException("TUNNEL_JOB_ATTRIBUTE_FAILED");
            var start=new StartupInfoEx{Info=new StartupInfo{Size=(uint)Marshal.SizeOf<StartupInfoEx>()},Attributes=attributes};
            env=(string.Join("\0",spec.Environment.OrderBy(x=>x.Key,StringComparer.OrdinalIgnoreCase)
                .Select(x=>x.Key+"="+x.Value))+"\0\0").ToCharArray();
            environment=Marshal.AllocHGlobal(checked(env.Length*2));
            Marshal.Copy(env,0,environment,env.Length);
            // EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT |
            // CREATE_NO_WINDOW | CREATE_SUSPENDED. No handle inheritance.
            if(!CreateProcessW(spec.FileName,new StringBuilder(command),IntPtr.Zero,IntPtr.Zero,false,
                0x00080000|0x00000400|0x08000000|0x00000004,environment,Path.GetDirectoryName(spec.FileName)!,
                ref start,out pi))throw new InvalidOperationException("TUNNEL_PROCESS_CREATE_FAILED");
            process=new SafeFileHandle(pi.Process,true);
            pi.Process=IntPtr.Zero;
            if(!IsProcessInJob(process,job,out bool member)||!member)
                throw new InvalidOperationException("TUNNEL_JOB_MEMBERSHIP_FAILED");
            if(ResumeThread(pi.Thread)==uint.MaxValue)throw new InvalidOperationException("TUNNEL_PROCESS_RESUME_FAILED");
            var result=new WindowsOwnedJob(job,process,pi.ProcessId,probe);
            success=true;return result;
        }
        finally
        {
            if(!success&&process is not null)
            {
                // Failed launch stays uncertain to the supervisor, never retried.
                TerminateProcess(process,1);process.Dispose();
            }
            if(pi.Process!=IntPtr.Zero)CloseHandle(pi.Process);
            if(pi.Thread!=IntPtr.Zero)CloseHandle(pi.Thread);
            if(initialized)DeleteProcThreadAttributeList(attributes);
            if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);
            if(jobList!=IntPtr.Zero)Marshal.FreeHGlobal(jobList);
            if(env is not null)
            {
                Array.Clear(env);
                if(environment!=IntPtr.Zero)Marshal.Copy(env,0,environment,env.Length);
            }
            if(environment!=IntPtr.Zero)Marshal.FreeHGlobal(environment);
            spec.Environment.Remove("NGROK_AUTHTOKEN");
            if(!success)job.Dispose();
        }
    }

    internal static string Quote(string arg)
    {
        if(arg.IndexOf('\0')>=0)throw new InvalidOperationException("TUNNEL_PROCESS_SPEC_INVALID");
        var b=new StringBuilder("\"");int slash=0;
        foreach(char c in arg)
        {
            if(c=='\\'){slash++;continue;}
            if(c=='"'){b.Append('\\',slash*2+1);b.Append(c);}
            else{b.Append('\\',slash);b.Append(c);}
            slash=0;
        }
        b.Append('\\',slash*2);return b.Append('"').ToString();
    }

    private bool RootExited()
    {
        uint result=WaitForSingleObject(process,0);
        return result switch{0=>true,258=>false,_=>throw new InvalidOperationException("TUNNEL_PROCESS_WAIT_FAILED")};
    }
    internal uint ActiveCount()
    {
        if(!QueryInformationJobObject(job,1,out Accounting info,(uint)Marshal.SizeOf<Accounting>(),IntPtr.Zero))
            throw new InvalidOperationException("TUNNEL_JOB_QUERY_FAILED");
        return info.ActiveProcesses;
    }
    public async Task<TunnelObservation> ObserveAsync(CancellationToken ct)
    {
        if(Volatile.Read(ref disposed)!=0)throw new ObjectDisposedException(nameof(WindowsOwnedJob));
        ct.ThrowIfCancellationRequested();
        if(RootExited())return TunnelObservation.Exited;
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        bool healthy=await probe(timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
        if(RootExited())return TunnelObservation.Exited;
        return healthy?TunnelObservation.Healthy:TunnelObservation.Unhealthy;
    }
    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        try
        {
            if(ActiveCount()!=0&&!TerminateJobObject(job,1))
                throw new InvalidOperationException("TUNNEL_JOB_TERMINATE_FAILED");
            var elapsed=Stopwatch.StartNew();
            while(ActiveCount()!=0||!RootExited())
            {
                if(elapsed.Elapsed>=TimeSpan.FromSeconds(8))
                    throw new InvalidOperationException("TUNNEL_JOB_CLEANUP_UNCERTAIN");
                await Task.Delay(50).ConfigureAwait(false);
            }
            CleanupVerified=true;
        }
        finally{process.Dispose();job.Dispose();} // kill-on-close is a fallback, not proof of cleanup
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        public long PerProcessTime,PerJobTime;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSet,MaximumWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass,SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters {public ulong ReadOperations,WriteOperations,OtherOperations,ReadBytes,WriteBytes,OtherBytes;}
    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        public BasicLimits Basic;
        public IoCounters Io;
        public UIntPtr ProcessMemoryLimit,JobMemoryLimit,PeakProcessMemory,PeakJobMemory;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Accounting
    {
        public long TotalUserTime,TotalKernelTime,PeriodUserTime,PeriodKernelTime;
        public uint TotalPageFaultCount,TotalProcesses,ActiveProcesses,TotalTerminatedProcesses;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint Size;
        public IntPtr Reserved,Desktop,Title;
        public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
        public ushort ShowWindow,Reserved2Size;
        public IntPtr Reserved2,StdIn,StdOut,StdErr;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx {public StartupInfo Info;public IntPtr Attributes;}
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation {public IntPtr Process,Thread;public uint ProcessId,ThreadId;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes,string? name);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job,int infoClass,ref ExtendedLimits info,uint length);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job,int infoClass,out Accounting info,uint length,IntPtr returned);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref nuint size);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,nuint attribute,IntPtr value,nuint size,IntPtr previous,IntPtr returned);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern bool CreateProcessW(string application,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,
        bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfoEx startup,out ProcessInformation info);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool IsProcessInJob(SafeFileHandle process,SafeFileHandle job,out bool member);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern uint WaitForSingleObject(SafeFileHandle handle,uint milliseconds);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool TerminateJobObject(SafeFileHandle job,uint exitCode);
    [DllImport("kernel32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool TerminateProcess(SafeFileHandle process,uint exitCode);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    private static extern bool CloseHandle(IntPtr handle);
}
