using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Fresh installation candidate only. No repair/overwrite, launch, SCM change
// or automatic rollback of unverified paths. No setup caller registered.
[SupportedOSPlatform("windows")]
internal static class WindowsInstallArtifact
{
    internal static void CopyCurrentExecutable(ServiceRegistrationPlan plan,Func<bool> exclusiveApproved,
        Func<string,bool> effectiveParentApproved,Func<bool> artifactApproved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(exclusiveApproved);
        ArgumentNullException.ThrowIfNull(effectiveParentApproved);ArgumentNullException.ThrowIfNull(artifactApproved);
        var expected=LocalPreflight.Layout();
        if(!plan.Layout.Directories.SequenceEqual(expected.Directories))
            throw new InvalidOperationException("INSTALL_LAYOUT_INVALID");
        var paths=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
        void Recheck()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                !exclusiveApproved()||!artifactApproved()||!effectiveParentApproved(plan.Layout.ProgramRoot)||
                !paths.IsApproved(plan.Layout.ProgramRoot,true))
                throw new UnauthorizedAccessException("INSTALL_ARTIFACT_UNAPPROVED");
        }
        Recheck();
        string sourcePath=Environment.ProcessPath??throw new InvalidOperationException("INSTALL_SOURCE_UNAVAILABLE");
        if(!Path.IsPathFullyQualified(sourcePath)||sourcePath.StartsWith(@"\\",StringComparison.Ordinal)||
            !string.Equals(Path.GetFileName(sourcePath),"TeamsADBot.exe",StringComparison.OrdinalIgnoreCase)||
            string.Equals(Path.GetFullPath(sourcePath),plan.Layout.Executable,StringComparison.OrdinalIgnoreCase)||
            (File.GetAttributes(sourcePath)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new InvalidOperationException("INSTALL_SOURCE_INVALID");
        for(DirectoryInfo? parent=new(Path.GetDirectoryName(sourcePath)!);parent is not null;parent=parent.Parent)
            if(!parent.Exists||(parent.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("INSTALL_SOURCE_INVALID");
        // Hold source handle; compare actual bytes to independently approved hash.
        using var source=new FileStream(sourcePath,FileMode.Open,FileAccess.Read,FileShare.Read);
        InstallArtifactCopy.Verify(source,plan.ExecutableSha256);
        Recheck();
        if(File.Exists(plan.Layout.Executable)||System.IO.Directory.Exists(plan.Layout.Executable))
            throw new InvalidOperationException("INSTALL_ARTIFACT_EXISTS");
        string staged=Path.Combine(plan.Layout.ProgramRoot,"TeamsADBot-"+Guid.NewGuid().ToString("N")+".pending");
        // Same administrator/SYSTEM full and dedicated service RX file policy.
        var security=EmergencyMarkerProvisioning.BuildSecurity(plan.AccountSid);
        using(var destination=new FileInfo(staged).Create(FileMode.CreateNew,FileSystemRights.FullControl,
            FileShare.None,65536,FileOptions.WriteThrough,security))
            InstallArtifactCopy.CopyNew(source,destination,plan.ExecutableSha256);
        if(!paths.IsApproved(staged,false))throw new UnauthorizedAccessException("INSTALL_ARTIFACT_ACL_MISMATCH");
        Recheck();
        // Same directory, no overwrite even if an existing path appears.
        File.Move(staged,plan.Layout.Executable,false);
        if(!paths.IsApproved(plan.Layout.Executable,false))
            throw new UnauthorizedAccessException("INSTALL_ARTIFACT_ACL_MISMATCH");
        using var installed=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
        InstallArtifactCopy.Verify(installed,plan.ExecutableSha256);
        Recheck();
        // Failure can leave protected staging/final files for explicit reconciliation.
        // The caller must not infer a completed install or start service from a file alone.
    }
}
