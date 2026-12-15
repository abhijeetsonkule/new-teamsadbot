using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Fresh registration and separately approved write-disabled first-start trial.
// Optional separately approved auto-start acceptance; never enables AD writes.
// A successful result is a newly registered disabled service, not installation
// or service-context acceptance. The connected installer calls this under its mutex.
internal static class WindowsServiceRegistration
{
    internal static void RegisterDisabled(ServiceRegistrationPlan plan,SecureString password,
        WindowsInstallerMutex mutex,Func<ServiceRegistrationEvidence> current,
        Func<bool>? startupTrialApproved=null,ReadOnlyMemory<byte> approvedDraft=default,Func<bool>? autoStartApproved=null,Action? recordAcceptance=null)
    {
        ArgumentNullException.ThrowIfNull(mutex);ArgumentNullException.ThrowIfNull(current);
        ValidatePassword(password);
        if(autoStartApproved is not null&&(startupTrialApproved is null||!autoStartApproved()))
            throw new UnauthorizedAccessException("SCM_AUTOSTART_UNAPPROVED");
        if(startupTrialApproved is not null&&(approvedDraft.IsEmpty||approvedDraft.Length>256*1024||!startupTrialApproved()))
            throw new UnauthorizedAccessException("SCM_STARTUP_TRIAL_UNAPPROVED");
        bool Current()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return mutex.IsHeld()&&impersonated is null&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)&&current().Ready;
        }
        if(!Current())
            throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
        var expected=InstallLayoutPlan.Create(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if(!plan.Layout.Directories.SequenceEqual(expected.Directories)||
            !string.Equals(ResolveSid(plan.Account),plan.AccountSid,StringComparison.Ordinal))
            throw new InvalidOperationException("SCM_IDENTITY_OR_LAYOUT_MISMATCH");

        var acl=new InstallDirectoryAcl(plan.AccountSid);
        if(plan.Layout.Directories.Any(d=>!acl.VerifyDirectory(d.Path,d.Access)))
            throw new InvalidOperationException("SCM_DIRECTORY_ACL_MISMATCH");
        var configPaths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        var programPaths=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
        if(!configPaths.IsApproved(plan.Layout.Config,false)||!programPaths.IsApproved(plan.Layout.Executable,false))
            throw new InvalidOperationException("SCM_FILE_ACL_MISMATCH");

        var auditPolicy=new AuditStorageFilePolicy(plan.AccountSid);
        if(!auditPolicy.VerifyExisting(plan.Layout))throw new InvalidOperationException("SCM_AUDIT_STORAGE_ACL_BLOCKED");

        // Independent disabled-config approval is required. Hold the binary
        // read handle through registration to deny ordinary write/delete races.
        using var image=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(image.Length is <2 or >512*1024*1024||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(image),Convert.FromHexString(plan.ExecutableSha256)))
            throw new InvalidOperationException("SCM_ARTIFACT_MISMATCH");
        using var scm=OpenSCManagerW(null,null,0x0003); // CONNECT | CREATE_SERVICE
        if(scm.IsInvalid)throw new InvalidOperationException("SCM_OPEN_FAILED");
        if(!Current()||!auditPolicy.VerifyExisting(plan.Layout))throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
        IntPtr secret=IntPtr.Zero;
        ServiceHandle created;
        try
        {
            secret=Marshal.SecureStringToGlobalAllocUnicode(password);
            // Do not accept an embedded NUL that would truncate the password.
            for(int i=0;i<password.Length;i++)
                if(Marshal.ReadInt16(secret,i*2)==0)throw new InvalidOperationException("SCM_PASSWORD_INVALID");
            // CreateService fails when the name exists; never open or modify
            // a pre-existing service. Own process, disabled, normal error control.
            created=CreateServiceW(scm,ServiceRegistrationPlan.Name,"Teams AD Bot",
                0x000F0037,ServiceRegistrationPlan.OwnProcess,ServiceRegistrationPlan.Disabled,1,
                plan.BinaryCommand,null,IntPtr.Zero,null,plan.Account,secret);
        }
        finally{if(secret!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(secret);}
        using(created)
        {
            if(created.IsInvalid)throw new InvalidOperationException("SCM_CREATE_FAILED_OR_EXISTS");
            try
            {
                uint sidType=1; // SERVICE_SID_TYPE_UNRESTRICTED; actual token still unverified.
                if(!ChangeServiceConfig2W(created,5,ref sidType)||
                    !QueryServiceConfig2W(created,5,out uint actualSidType,4,out uint needed)||
                    actualSidType!=1||needed>4)
                    throw new InvalidOperationException("SCM_SERVICE_SID_MISMATCH");
                ApplyRestrictedServiceDacl(created);
                VerifyConfiguration(created,plan);
                ApplyEnvironment(plan.Layout);
                if(!Current())throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
                if(startupTrialApproved is not null)
                {
                    if(!Current())throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
                    RunStartupTrial(created,plan,mutex,startupTrialApproved,approvedDraft);
                }
                ApplyRecovery(created);
                if(!(startupTrialApproved is null?Current():TrialAuthority(mutex,startupTrialApproved))||!auditPolicy.VerifyExisting(plan.Layout))
                    throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
                VerifyConfiguration(created,plan);
                VerifyRecovery(created);
                if(!QueryServiceStatus(created,out var status)||status.CurrentState!=1)
                    throw new InvalidOperationException("SCM_NOT_STOPPED");
                if(autoStartApproved is not null)
                {
                    bool FinalApproved()=>startupTrialApproved is not null&&startupTrialApproved()&&autoStartApproved();
                    RunFinalStart(created,plan,mutex,FinalApproved,approvedDraft);
                }
                // Durable acceptance is inside the newly created handle rollback boundary.
                recordAcceptance?.Invoke();
            }
            catch
            {
                // Only the handle obtained from this successful create is used.
                // Never delete a service that has not been proven stopped.
                // Trial cleanup is attempted even when approval was revoked.
                if(startupTrialApproved is not null&&!DisableAndStop(created,plan))
                    throw new InvalidOperationException("SCM_ROLLBACK_UNCERTAIN");
                if(!QueryServiceStatus(created,out var failedState)||failedState.CurrentState!=1||!DeleteService(created))throw new InvalidOperationException("SCM_ROLLBACK_UNCERTAIN");
                throw;
            }
        }
    }
    // Offline lifecycle proof deliberately does not require a working image:
    // a corrupt/missing binary is the reason for repair. Scope is instead
    // exact protected roots, current approvals, applied role, SCM registration
    // and zero PID. Deletion is only allowed through this already-open handle.
    internal static T WithStoppedLifecycle<T>(ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        Func<bool> approved,Func<Func<bool>,Action,T> action)
    {
        if(!TrialAuthority(mutex,approved))throw new UnauthorizedAccessException("SCM_LIFECYCLE_DENIED");
        using var scm=OpenSCManagerW(null,null,1);
        if(scm.IsInvalid)throw new InvalidOperationException("SCM_LIFECYCLE_OPEN");
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,0x00010005);
        if(service.IsInvalid)throw new InvalidOperationException("SCM_LIFECYCLE_OPEN");
        bool Current()
        {
            try
            {
                if(!TrialAuthority(mutex,approved))return false;
                VerifyConfiguration(service,plan);
                var state=ObserveTrial(service);
                return state.State==DisabledServiceTrialState.Stopped&&state.Pid==0&&TrialAuthority(mutex,approved);
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        }
        if(!Current())throw new UnauthorizedAccessException("SCM_LIFECYCLE_NOT_STOPPED");
        void Remove()
        {
            if(!Current()||!DeleteService(service))throw new InvalidOperationException("SCM_REMOVE_UNCERTAIN");
        }
        return action(Current,Remove);
    }

    // Existing installation control, never create/delete or change account.
    // STOP marker and disabled configuration are held by the caller.
    internal static void ControlExisting(ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        Func<bool> approved,ReadOnlyMemory<byte> draft,string action)
    {
        if(action is not ("START" or "STOP" or "RESTART")||!TrialAuthority(mutex,approved))
            throw new UnauthorizedAccessException("SCM_CONTROL_DENIED");
        using var scm=OpenSCManagerW(null,null,1);
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,0x37);
        if(scm.IsInvalid||service.IsInvalid)throw new InvalidOperationException("SCM_CONTROL_OPEN");
        // Verify exact identity and command irrespective of current start mode.
        void Check()
        {
            if(!TrialAuthority(mutex,approved))throw new UnauthorizedAccessException("SCM_CONTROL_DENIED");
            bool matched=false;
            foreach(uint type in new uint[]{2,3,4})
            {
                try{VerifyConfiguration(service,plan,type);matched=true;break;}
                catch(InvalidOperationException){ }
            }
            if(!matched)throw new InvalidOperationException("SCM_CONTROL_SCOPE");
        }
        Check();
        var initial=ObserveTrial(service);
        if(action=="START"&&initial.State!=DisabledServiceTrialState.Stopped||
            action=="RESTART"&&initial.State!=DisabledServiceTrialState.Running||
            action=="STOP"&&initial.State is not (DisabledServiceTrialState.Running or DisabledServiceTrialState.Stopped))
            throw new InvalidOperationException("SCM_CONTROL_STATE");
        // Disable first to prevent crash recovery restart; graceful SCM stop
        // joins installed host workers. No forced process kill.
        Check();
        if(!DisableAndStop(service,plan))throw new InvalidOperationException("SCM_STOP_UNCERTAIN");
        if(action=="STOP")return;
        Check();
        // Existing verified bounded startup sequence checks process token,
        // exact disabled config, recovery policy and fresh readiness receipt.
        RunFinalStart(service,plan,mutex,approved,draft);
    }

    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle scm,string name,uint access);

    private static bool TrialAuthority(WindowsInstallerMutex mutex,Func<bool> approved)
    {
        using var impersonated=WindowsIdentity.GetCurrent(true);
        using var identity=WindowsIdentity.GetCurrent();
        return mutex.IsHeld()&&impersonated is null&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)&&approved();
    }
    private static void RunStartupTrial(ServiceHandle service,ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        Func<bool> approved,ReadOnlyMemory<byte> draft)
    {
        WindowsInstalledServiceProof? proof=null;
        var timer=Stopwatch.StartNew();
        bool Current()=>timer.Elapsed<TimeSpan.FromSeconds(60)&&TrialAuthority(mutex,approved);
        try
        {
            if(!DisabledServiceTrial.Run(Current,
                ()=>
                {
                    VerifyConfiguration(service,plan);
                    if(!QueryServiceStatus(service,out var state)||state.CurrentState!=1)
                        throw new InvalidOperationException("SCM_TRIAL_NOT_STOPPED");
                    // Fresh SCM registration has no configured restart actions.
                    // Prove this before enabling demand-start for the trial.
                    RequireNoRecovery(service);
                    SetStartType(service,3);
                    VerifyConfiguration(service,plan,3);
                },
                ()=>
                {
                    if(!StartServiceW(service,0,IntPtr.Zero))throw new InvalidOperationException("SCM_TRIAL_START_FAILED");
                },
                ()=>ObserveTrial(service),
                pid=>
                {
                    proof??=WindowsInstalledServiceProof.Open(plan,Current);
                    if(!proof.Verify(pid))throw new InvalidOperationException("SCM_TRIAL_PROCESS_CHANGED");
                    return proof.VerifyDisabledStartup(mutex,draft);
                },
                ()=>Thread.Sleep(250),
                ()=>DisableAndStop(service,plan)))
                throw new InvalidOperationException("SCM_TRIAL_UNVERIFIED");
        }
        finally{proof?.Dispose();}
    }
    private static void RunFinalStart(ServiceHandle service,ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        Func<bool> approved,ReadOnlyMemory<byte> draft)
    {
        WindowsInstalledServiceProof? proof=null;
        var timer=Stopwatch.StartNew();
        bool Current()=>timer.Elapsed<TimeSpan.FromSeconds(60)&&TrialAuthority(mutex,approved);
        var data=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        var audit=new AuditStorageFilePolicy(plan.AccountSid);
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        if(!Current()||!data.IsApproved(plan.Layout.Config,false)||!data.IsApproved(plan.Layout.EmergencyMarker,false)||
            !audit.VerifyExisting(plan.Layout)||plan.Layout.Directories.Any(d=>!dirs.VerifyDirectory(d.Path,d.Access)))
            throw new UnauthorizedAccessException("SCM_FINAL_PREREQUISITES_BLOCKED");
        // Keep immutable disabled draft and STOP marker pinned for the entire
        // final start/acceptance transaction. Do not require an empty audit:
        // the first-start trial already committed a startup receipt.
        using var config=new FileStream(plan.Layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var marker=new FileStream(plan.Layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(marker.Length!=1||marker.ReadByte()!=1)throw new InvalidOperationException("SCM_FINAL_STOP_MARKER_INVALID");
        FreshInstallConfiguration.Verify(config,draft,plan.AccountSid);
        try
        {
            if(!WriteDisabledAutoStart.Run(Current,
                ()=>
                {
                    VerifyConfiguration(service,plan);
                    VerifyRecovery(service);
                    if(!QueryServiceStatus(service,out var state)||state.CurrentState!=1)
                        throw new InvalidOperationException("SCM_FINAL_NOT_STOPPED");
                    SetStartType(service,3);
                    VerifyConfiguration(service,plan,3);
                },
                ()=>
                {
                    if(!StartServiceW(service,0,IntPtr.Zero))throw new InvalidOperationException("SCM_FINAL_START_FAILED");
                },
                ()=>ObserveTrial(service),
                pid=>
                {
                    proof??=WindowsInstalledServiceProof.Open(plan,Current);
                    if(!proof.Verify(pid))throw new InvalidOperationException("SCM_FINAL_PROCESS_CHANGED");
                    return proof.VerifyDisabledStartup(mutex,draft);
                },
                ()=>{VerifyConfiguration(service,plan,3);SetStartType(service,2);},
                pid=>
                {
                    VerifyConfiguration(service,plan,2);
                    VerifyRecovery(service);
                    return proof is not null&&proof.Verify(pid)&&proof.VerifyDisabledStartup(mutex,draft);
                },
                ()=>Thread.Sleep(250),
                ()=>DisableAndStop(service,plan)))
                throw new InvalidOperationException("SCM_FINAL_UNVERIFIED");
        }
        finally{proof?.Dispose();}
    }
    private static void RequireNoRecovery(ServiceHandle service)
    {
        QueryRecovery(service,2,IntPtr.Zero,0,out uint size);
        if(size<(uint)Marshal.SizeOf<NativeRecovery>()||size>65536)
            throw new InvalidOperationException("SCM_TRIAL_RECOVERY_UNKNOWN");
        IntPtr buffer=Marshal.AllocHGlobal((int)size);
        try
        {
            if(!QueryRecovery(service,2,buffer,size,out _)||
                Marshal.PtrToStructure<NativeRecovery>(buffer).Count!=0)
                throw new InvalidOperationException("SCM_TRIAL_RECOVERY_CONFIGURED");
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }
    private static void SetStartType(ServiceHandle service,uint type)
    {
        if(!ChangeServiceConfigW(service,uint.MaxValue,type,uint.MaxValue,null,null,IntPtr.Zero,null,null,IntPtr.Zero,null))
            throw new InvalidOperationException("SCM_START_TYPE_FAILED");
    }
    private static DisabledServiceTrialObservation ObserveTrial(ServiceHandle service)
    {
        if(!QueryServiceStatusEx(service,0,out var state,(uint)Marshal.SizeOf<ServiceStatusProcess>(),out _)||
            state.ServiceType!=ServiceRegistrationPlan.OwnProcess)
            throw new InvalidOperationException("SCM_TRIAL_STATUS_FAILED");
        return new(state.CurrentState switch
        {1=>DisabledServiceTrialState.Stopped,2=>DisabledServiceTrialState.StartPending,4=>DisabledServiceTrialState.Running,
            _=>DisabledServiceTrialState.Other},state.Pid);
    }
    // Disable before stop so a queued recovery action cannot restart it.
    // No forced kill, no reopening a service by name, no unsafe deletion.
    private static bool DisableAndStop(ServiceHandle service,ServiceRegistrationPlan plan)
    {
        try
        {
            SetStartType(service,ServiceRegistrationPlan.Disabled);
            VerifyConfiguration(service,plan);
            bool stopSent=false;
            var timer=Stopwatch.StartNew();
            for(int i=0;i<120&&timer.Elapsed<TimeSpan.FromSeconds(30);i++)
            {
                if(!QueryServiceStatus(service,out var state)||state.ServiceType!=ServiceRegistrationPlan.OwnProcess)return false;
                if(state.CurrentState==1){VerifyConfiguration(service,plan);return true;}
                if(!stopSent&&state.CurrentState!=2&&state.CurrentState!=3&&(state.ControlsAccepted&1)!=0)
                {
                    if(!ControlService(service,1,out _))return false;
                    stopSent=true;
                }
                Thread.Sleep(250);
            }
            return false;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {public uint ServiceType,CurrentState,ControlsAccepted,Win32ExitCode,ServiceSpecificExitCode,CheckPoint,WaitHint,Pid,Flags;}
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service,int level,out ServiceStatusProcess status,uint size,out uint needed);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool StartServiceW(ServiceHandle service,uint argc,IntPtr argv);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool ControlService(ServiceHandle service,uint control,out ServiceStatus status);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern bool ChangeServiceConfigW(ServiceHandle service,uint serviceType,uint startType,uint errorControl,
        string? binaryPath,string? loadGroup,IntPtr tag,string? dependencies,string? account,IntPtr password,string? displayName);
    internal static void ValidatePassword(SecureString password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if(password.Length is <1 or >1024||!password.IsReadOnly())
            throw new InvalidOperationException("SCM_PASSWORD_INVALID");
        IntPtr secret=IntPtr.Zero;
        try
        {
            secret=Marshal.SecureStringToGlobalAllocUnicode(password);
            for(int i=0;i<password.Length;i++)
                if(Marshal.ReadInt16(secret,i*2)==0)throw new InvalidOperationException("SCM_PASSWORD_INVALID");
        }
        finally{if(secret!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(secret);}
    }
    private static string ResolveSid(string account)=>
        ((SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier))).Value;
    private static void VerifyConfiguration(ServiceHandle service,ServiceRegistrationPlan plan,uint expectedStart=ServiceRegistrationPlan.Disabled)
    {
        QueryServiceConfigW(service,IntPtr.Zero,0,out uint size);
        if(size<Marshal.SizeOf<QueryConfig>()||size>65536)
            throw new InvalidOperationException("SCM_READBACK_FAILED");
        IntPtr buffer=Marshal.AllocHGlobal((int)size);
        try
        {
            if(!QueryServiceConfigW(service,buffer,size,out _))throw new InvalidOperationException("SCM_READBACK_FAILED");
            var cfg=Marshal.PtrToStructure<QueryConfig>(buffer);
            string? account=Marshal.PtrToStringUni(cfg.Account);
            if(account is null||(cfg.ServiceType!=ServiceRegistrationPlan.OwnProcess||cfg.StartType!=expectedStart||
                !string.Equals(Marshal.PtrToStringUni(cfg.BinaryPath),plan.BinaryCommand,StringComparison.Ordinal)||
                !string.Equals(ResolveSid(account),plan.AccountSid,StringComparison.Ordinal)))
                throw new InvalidOperationException("SCM_READBACK_MISMATCH");
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }
    private static string ManagerServiceSid()=>((SecurityIdentifier)new NTAccount("NT SERVICE",ServiceRegistrationPlan.Name)
        .Translate(typeof(SecurityIdentifier))).Value;
    private static RawSecurityDescriptor ReadServiceDacl(ServiceHandle service)
    {
        QueryServiceObjectSecurity(service,4,null,0,out uint size);
        if(size<20||size>65536)throw new InvalidOperationException("SCM_DACL_READBACK_FAILED");
        byte[] actual=new byte[size];
        if(!QueryServiceObjectSecurity(service,4,actual,size,out _))throw new InvalidOperationException("SCM_DACL_READBACK_FAILED");
        return new RawSecurityDescriptor(actual,0);
    }
    private static void WriteManagerDacl(ServiceHandle service,string serviceSid,string[] grants)
    {
        var sd=ManagerScmAccessPolicy.Build(serviceSid,grants);
        byte[] bytes=new byte[sd.BinaryLength];sd.GetBinaryForm(bytes,0);
        if(!SetServiceObjectSecurity(service,4,bytes)||!ManagerScmAccessPolicy.Matches(ReadServiceDacl(service),serviceSid,grants))
            throw new InvalidOperationException("SCM_DACL_READBACK_FAILED");
    }
    private static void ApplyRestrictedServiceDacl(ServiceHandle service)=>
        WriteManagerDacl(service,ManagerServiceSid(),[]);

    // Explicit elevated maintenance only: accept only the old exact
    // administrator-only ACL, the new service-query baseline, or the exact
    // requested mapping. Unknown ACLs are not overwritten. No broad grants.
    internal static string ProvisionManagerQuery(ServiceRegistrationPlan plan,LocalManagerRoleSnapshot snapshot,
        Func<bool> authorized,Func<string,string,bool,string> receipt)
    {
        if(!authorized()||snapshot.ServiceSid!=plan.AccountSid)throw new UnauthorizedAccessException("SCM_MANAGER_DENIED");
        using var scm=OpenSCManagerW(null,null,1);
        if(scm.IsInvalid)throw new InvalidOperationException("SCM_MANAGER_OPEN");
        using var service=OpenServiceW(scm,ServiceRegistrationPlan.Name,0x00060005); // READ_CONTROL | WRITE_DAC | QUERY_CONFIG | QUERY_STATUS
        if(service.IsInvalid)throw new InvalidOperationException("SCM_MANAGER_OPEN");
        string serviceSid=ManagerServiceSid();
        string[] grants=snapshot.Grants.Keys.OrderBy(x=>x,StringComparer.Ordinal).ToArray();
        bool Current()
        {
            if(!authorized())return false;
            VerifyConfiguration(service,plan);
            var state=ObserveTrial(service);
            return state.State==DisabledServiceTrialState.Stopped&&state.Pid==0&&
                QueryServiceConfig2W(service,5,out uint type,4,out uint needed)&&type==1&&needed<=4&&authorized();
        }
        if(!Current())throw new UnauthorizedAccessException("SCM_MANAGER_DENIED");
        var prior=ReadServiceDacl(service);
        if(ManagerScmAccessPolicy.Matches(prior,serviceSid,grants))return "Exact query-only ACL already verified; no change.";
        if(!ManagerScmAccessPolicy.Matches(prior,null,[])&&!ManagerScmAccessPolicy.Matches(prior,serviceSid,[]))
            throw new UnauthorizedAccessException("SCM_MANAGER_UNKNOWN_ACL");
        string oldHash=ManagerScmAccessPolicy.Digest(prior),newHash=ManagerScmAccessPolicy.Digest(ManagerScmAccessPolicy.Build(serviceSid,grants));
        receipt(oldHash,newHash,false);
        if(!Current()||ManagerScmAccessPolicy.Digest(ReadServiceDacl(service))!=oldHash)
            throw new UnauthorizedAccessException("SCM_MANAGER_ACL_CHANGED");
        WriteManagerDacl(service,serviceSid,grants);
        if(!Current()||!ManagerScmAccessPolicy.Matches(ReadServiceDacl(service),serviceSid,grants))
            throw new InvalidOperationException("SCM_MANAGER_ACL_UNCERTAIN");
        return "Verified query-only ACL; receipt "+receipt(oldHash,newHash,true);
    }
    // SERVICE_START on the newly created handle is required by Windows for
    // SC_ACTION_RESTART configuration; applied only after any startup trial stops.
    private static void ApplyRecovery(ServiceHandle service)
    {
        int stride=Marshal.SizeOf<NativeRecoveryAction>();
        IntPtr actions=Marshal.AllocHGlobal(stride*ServiceRecoveryPolicy.Actions.Count);
        IntPtr empty=IntPtr.Zero;
        try
        {
            empty=Marshal.StringToHGlobalUni(string.Empty);
            for(int i=0;i<ServiceRecoveryPolicy.Actions.Count;i++)
            {
                var action=ServiceRecoveryPolicy.Actions[i];
                Marshal.StructureToPtr(new NativeRecoveryAction{Type=action.Type,Delay=action.DelayMilliseconds},
                    IntPtr.Add(actions,i*stride),false);
            }
            var config=new NativeRecovery{ResetSeconds=ServiceRecoveryPolicy.ResetSeconds,
                RebootMessage=empty,Command=empty,Count=(uint)ServiceRecoveryPolicy.Actions.Count,Actions=actions};
            uint crashOnly=0;
            if(!ChangeRecovery(service,2,ref config)||!ChangeServiceConfig2W(service,4,ref crashOnly))
                throw new InvalidOperationException("SCM_RECOVERY_SET_FAILED");
            VerifyRecovery(service);
        }
        finally
        {
            if(empty!=IntPtr.Zero)Marshal.FreeHGlobal(empty);
            Marshal.FreeHGlobal(actions);
        }
    }
    private static void VerifyRecovery(ServiceHandle service)
    {
        QueryRecovery(service,2,IntPtr.Zero,0,out uint size);
        if(size<(uint)Marshal.SizeOf<NativeRecovery>()||size>65536)
            throw new InvalidOperationException("SCM_RECOVERY_READBACK_FAILED");
        IntPtr buffer=Marshal.AllocHGlobal((int)size);
        try
        {
            if(!QueryRecovery(service,2,buffer,size,out _)||
                !QueryServiceConfig2W(service,4,out uint nonCrash,4,out uint needed)||needed>4||nonCrash>1)
                throw new InvalidOperationException("SCM_RECOVERY_READBACK_FAILED");
            var config=Marshal.PtrToStructure<NativeRecovery>(buffer);
            int stride=Marshal.SizeOf<NativeRecoveryAction>();
            bool InBuffer(IntPtr ptr,int bytes)
            {
                long start=buffer.ToInt64(),address=ptr.ToInt64();
                return address>=start&&bytes>=0&&(ulong)(address-start)+(uint)bytes<=size;
            }
            bool NonEmptyOrInvalid(IntPtr ptr)=>ptr!=IntPtr.Zero&&
                (!InBuffer(ptr,2)||Marshal.ReadInt16(ptr)!=0);
            if(config.Count!=ServiceRecoveryPolicy.Actions.Count||!InBuffer(config.Actions,stride*(int)config.Count))
                throw new InvalidOperationException("SCM_RECOVERY_READBACK_MISMATCH");
            var actual=new List<ServiceRecoveryAction>();
            for(int i=0;i<(int)config.Count;i++)
            {
                var action=Marshal.PtrToStructure<NativeRecoveryAction>(IntPtr.Add(config.Actions,i*stride));
                actual.Add(new(action.Type,action.Delay));
            }
            if(!ServiceRecoveryPolicy.Matches(config.ResetSeconds,nonCrash!=0,
                NonEmptyOrInvalid(config.RebootMessage),NonEmptyOrInvalid(config.Command),actual))
                throw new InvalidOperationException("SCM_RECOVERY_READBACK_MISMATCH");
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRecoveryAction {public uint Type,Delay;}
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRecovery
    {
        public uint ResetSeconds;
        public IntPtr RebootMessage,Command;
        public uint Count;
        public IntPtr Actions;
    }
    [DllImport("advapi32.dll",EntryPoint="ChangeServiceConfig2W",ExactSpelling=true,SetLastError=true)]
    private static extern bool ChangeRecovery(ServiceHandle service,uint level,ref NativeRecovery config);
    [DllImport("advapi32.dll",EntryPoint="QueryServiceConfig2W",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryRecovery(ServiceHandle service,uint level,IntPtr buffer,uint size,out uint needed);
    private static void ApplyEnvironment(InstallLayoutPlan layout)
    {
        using var machine=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64);
        using var key=machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\TeamsADBot",true)
            ??throw new InvalidOperationException("SCM_ENVIRONMENT_KEY_MISSING");
        object? prior=key.GetValue("Environment",null,RegistryValueOptions.DoNotExpandEnvironmentNames);
        if(prior is not null&&(prior is not string[]||key.GetValueKind("Environment")!=RegistryValueKind.MultiString))
            throw new InvalidOperationException("SCM_ENVIRONMENT_INVALID");
        string[] merged=layout.MergeServiceEnvironment(prior as string[]??[]);
        key.SetValue("Environment",merged,RegistryValueKind.MultiString);key.Flush();
        if(key.GetValueKind("Environment")!=RegistryValueKind.MultiString||
            key.GetValue("Environment",null,RegistryValueOptions.DoNotExpandEnvironmentNames) is not string[] actual||
            !merged.SequenceEqual(actual,StringComparer.Ordinal))
            throw new InvalidOperationException("SCM_ENVIRONMENT_READBACK_FAILED");
    }
    private sealed class ServiceHandle:SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle():base(true){}
        protected override bool ReleaseHandle()=>CloseServiceHandle(handle);
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {public uint ServiceType,CurrentState,ControlsAccepted,Win32ExitCode,ServiceSpecificExitCode,CheckPoint,WaitHint;}
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceStatus(ServiceHandle service,out ServiceStatus status);
    [StructLayout(LayoutKind.Sequential)]
    private struct QueryConfig
    {
        public uint ServiceType,StartType,ErrorControl;
        public IntPtr BinaryPath,LoadOrderGroup;
        public uint Tag;
        public IntPtr Dependencies,Account,DisplayName;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern ServiceHandle OpenSCManagerW(string? machine,string? database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern ServiceHandle CreateServiceW(ServiceHandle scm,string name,string display,uint access,
        uint serviceType,uint startType,uint errorControl,string binaryPath,string? loadGroup,IntPtr tag,
        string? dependencies,string account,IntPtr password);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceConfigW(ServiceHandle service,IntPtr buffer,uint size,out uint needed);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool ChangeServiceConfig2W(ServiceHandle service,uint level,ref uint value);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceConfig2W(ServiceHandle service,uint level,out uint value,uint size,out uint needed);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool SetServiceObjectSecurity(ServiceHandle service,uint info,byte[] descriptor);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool QueryServiceObjectSecurity(ServiceHandle service,uint info,[Out] byte[]? descriptor,uint size,out uint needed);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool DeleteService(ServiceHandle service);
    [DllImport("advapi32.dll",ExactSpelling=true,SetLastError=true)]
    private static extern bool CloseServiceHandle(IntPtr service);
}
