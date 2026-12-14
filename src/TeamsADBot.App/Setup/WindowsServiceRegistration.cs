using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;

namespace TeamsADBot.App.Setup;

// Registration ONLY. No StartService or enable API; an inactive host stays
// inactive. Never call this until all independent installer gates are verified.
// A successful result is a newly registered disabled service, not installation
// or service-context acceptance. The connected installer calls this under its mutex.
internal static class WindowsServiceRegistration
{
    internal static void RegisterDisabled(ServiceRegistrationPlan plan,SecureString password,
        WindowsInstallerMutex mutex,Func<ServiceRegistrationEvidence> current)
    {
        ArgumentNullException.ThrowIfNull(mutex);ArgumentNullException.ThrowIfNull(current);
        ValidatePassword(password);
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
                0x000F0017,ServiceRegistrationPlan.OwnProcess,ServiceRegistrationPlan.Disabled,1,
                plan.BinaryCommand,null,IntPtr.Zero,null,plan.Account,secret);
        }
        finally{if(secret!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(secret);}
        using(created)
        {
            if(created.IsInvalid)throw new InvalidOperationException("SCM_CREATE_FAILED_OR_EXISTS");
            try
            {
                ApplyRestrictedServiceDacl(created);
                uint sidType=1; // SERVICE_SID_TYPE_UNRESTRICTED; actual token still unverified.
                if(!ChangeServiceConfig2W(created,5,ref sidType)||
                    !QueryServiceConfig2W(created,5,out uint actualSidType,4,out uint needed)||
                    actualSidType!=1||needed>4)
                    throw new InvalidOperationException("SCM_SERVICE_SID_MISMATCH");
                VerifyConfiguration(created,plan);
                ApplyEnvironment(plan.Layout);
                if(!Current())throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
                ApplyRecovery(created);
                if(!Current()||!auditPolicy.VerifyExisting(plan.Layout))throw new InvalidOperationException("SCM_PREREQUISITES_BLOCKED");
                VerifyConfiguration(created,plan);
                VerifyRecovery(created);
                if(!QueryServiceStatus(created,out var status)||status.CurrentState!=1)
                    throw new InvalidOperationException("SCM_NOT_STOPPED");
            }
            catch
            {
                // Only the handle obtained from this successful create is used.
                // No start, existing-service deletion or destructive data rollback.
                if(!DeleteService(created))throw new InvalidOperationException("SCM_ROLLBACK_UNCERTAIN");
                throw;
            }
        }
    }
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
    private static void VerifyConfiguration(ServiceHandle service,ServiceRegistrationPlan plan)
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
            if(account is null||!plan.Matches(cfg.ServiceType,cfg.StartType,Marshal.PtrToStringUni(cfg.BinaryPath),ResolveSid(account)))
                throw new InvalidOperationException("SCM_READBACK_MISMATCH");
        }
        finally{Marshal.FreeHGlobal(buffer);}
    }
    private static void ApplyRestrictedServiceDacl(ServiceHandle service)
    {
        // Only SYSTEM and elevated Administrators control the service.
        var sd=new RawSecurityDescriptor("D:P(A;;0xF01FF;;;SY)(A;;0xF01FF;;;BA)");
        byte[] bytes=new byte[sd.BinaryLength];sd.GetBinaryForm(bytes,0);
        if(!SetServiceObjectSecurity(service,4,bytes))throw new InvalidOperationException("SCM_DACL_SET_FAILED");
        QueryServiceObjectSecurity(service,4,null,0,out uint size);
        if(size<20||size>65536)throw new InvalidOperationException("SCM_DACL_READBACK_FAILED");
        byte[] actual=new byte[size];
        if(!QueryServiceObjectSecurity(service,4,actual,size,out _))
            throw new InvalidOperationException("SCM_DACL_READBACK_FAILED");
        var got=new RawSecurityDescriptor(actual,0);
        if(got.DiscretionaryAcl is not RawAcl acl||acl.Count!=2)throw new InvalidOperationException("SCM_DACL_MISMATCH");
        var allowed=new HashSet<string>(StringComparer.Ordinal){"S-1-5-18","S-1-5-32-544"};
        foreach(GenericAce raw in acl)
            if(raw is not CommonAce ace||ace.IsCallback||ace.AceQualifier!=AceQualifier.AccessAllowed||
                ace.AceFlags!=AceFlags.None||ace.AccessMask!=0xF01FF||!allowed.Remove(ace.SecurityIdentifier.Value))
                throw new InvalidOperationException("SCM_DACL_MISMATCH");
    }
    // SERVICE_START on the newly created handle is required by Windows for
    // SC_ACTION_RESTART configuration; no actual StartService call exists.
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
