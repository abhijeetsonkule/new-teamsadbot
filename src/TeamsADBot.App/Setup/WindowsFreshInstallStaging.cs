using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Concrete first stage of §16.1, not a completed install. No GUI caller yet.
// All native staging steps, including configuration, share the thread-owned mutex.
[SupportedOSPlatform("windows")]
internal static class WindowsFreshInstallStaging
{
    internal static FreshStagingResult Stage(ServiceRegistrationPlan plan,Func<bool> installationApproved,
        Func<string,bool> effectiveParentApproved,Func<bool> artifactApproved,ReadOnlyMemory<byte> disabledDraft,
        Func<bool> configurationApproved,Func<bool> retainedAuditProvisioningApproved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(installationApproved);
        ArgumentNullException.ThrowIfNull(effectiveParentApproved);ArgumentNullException.ThrowIfNull(artifactApproved);
        ArgumentNullException.ThrowIfNull(configurationApproved);ArgumentNullException.ThrowIfNull(retainedAuditProvisioningApproved);
        if(disabledDraft.IsEmpty||disabledDraft.Length>256*1024)throw new InvalidDataException("INSTALL_CONFIG_SIZE");
        byte[] draft=disabledDraft.ToArray();
        try{return StageOwned(plan,installationApproved,effectiveParentApproved,artifactApproved,draft,configurationApproved,retainedAuditProvisioningApproved);}
        finally{CryptographicOperations.ZeroMemory(draft);}
    }
    private static FreshStagingResult StageOwned(ServiceRegistrationPlan plan,Func<bool> installationApproved,
        Func<string,bool> effectiveParentApproved,Func<bool> artifactApproved,ReadOnlyMemory<byte> draft,
        Func<bool> configurationApproved,Func<bool> retainedAuditProvisioningApproved)
    {
        using var mutex=WindowsInstallerMutex.Acquire();
        bool Current()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return mutex.IsHeld()&&impersonated is null&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)&&
                installationApproved()&&artifactApproved()&&configurationApproved()&&retainedAuditProvisioningApproved()&&LocalPreflight.ReadServiceState()==ObservedServiceState.Absent;
        }
        void Precheck()
        {
            if(!OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)||
                RuntimeInformation.OSArchitecture!=Architecture.X64||RuntimeInformation.ProcessArchitecture!=Architecture.X64||
                !plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))
                throw new InvalidOperationException("INSTALL_PLATFORM_OR_LAYOUT_INVALID");
            WindowsFreshInstallConfiguration.VerifyIdentity(plan,draft);
            string sourcePath=Environment.ProcessPath??throw new InvalidOperationException("INSTALL_SOURCE_UNAVAILABLE");
            using var source=new FileStream(sourcePath,FileMode.Open,FileAccess.Read,FileShare.Read);
            InstallArtifactCopy.Verify(source,plan.ExecutableSha256);
            foreach(string root in new[]{plan.Layout.ProgramRoot,plan.Layout.DataRoot})
            {
                if(File.Exists(root)||System.IO.Directory.Exists(root)||!effectiveParentApproved(Path.GetDirectoryName(root)!))
                    throw new InvalidOperationException("INSTALL_EXISTING_OR_PARENT_UNAPPROVED");
                var drive=new DriveInfo(Path.GetPathRoot(root)!);
                if(drive.DriveFormat!="NTFS"||drive.AvailableFreeSpace<source.Length+128L*1024*1024)
                    throw new InvalidOperationException("INSTALL_STORAGE_UNAVAILABLE");
            }
        }
        void Verify()
        {
            var acl=new InstallDirectoryAcl(plan.AccountSid);
            if(plan.Layout.Directories.Any(d=>!acl.VerifyDirectory(d.Path,d.Access)))
                throw new InvalidOperationException("INSTALL_DIRECTORY_ACL_MISMATCH");
            var program=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
            var data=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
            if(!program.IsApproved(plan.Layout.Executable,false)||!data.IsApproved(plan.Layout.EmergencyMarker,false)||!data.IsApproved(plan.Layout.Config,false))
                throw new InvalidOperationException("INSTALL_FILE_ACL_MISMATCH");
            using var image=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
            InstallArtifactCopy.Verify(image,plan.ExecutableSha256);
            using var marker=new FileStream(plan.Layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(marker.Length!=1||marker.ReadByte()!=1)throw new InvalidOperationException("INSTALL_STOP_MARKER_INVALID");
            using var config=new FileStream(plan.Layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
            FreshInstallConfiguration.Verify(config,draft,plan.AccountSid);
            WindowsFreshInstallAudit.VerifyRetained(plan);
        }
        return FreshInstallStaging.Run(Current,Precheck,
            ()=>WindowsInstallDirectories.CreateFresh(plan.Layout,plan.AccountSid,effectiveParentApproved,Current()),
            ()=>WindowsEmergencyMarkerProvisioning.CreateFresh(plan.Layout,plan.AccountSid,Current(),effectiveParentApproved),
            ()=>WindowsInstallArtifact.CopyCurrentExecutable(plan,Current,effectiveParentApproved,artifactApproved),Verify,
            ()=>WindowsFreshInstallConfiguration.WriteFresh(plan,draft,Current,effectiveParentApproved),
            ()=>WindowsFreshInstallAudit.CreateFresh(plan,Current,effectiveParentApproved),
            ()=>WindowsFreshInstallAudit.PrepareRetainedServiceFiles(plan,mutex,Current,effectiveParentApproved));
    }
}
