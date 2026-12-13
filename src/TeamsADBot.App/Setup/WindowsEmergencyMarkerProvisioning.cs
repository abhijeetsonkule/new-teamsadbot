using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Candidate installer step, not a standalone command. Actual installer must
// hold its exclusive lock and establish approved effective parent protection.
// Failure leaves absent/empty/stopped state; never deletes or repairs an
// existing marker or changes the service or configuration activation flags.
internal static class WindowsEmergencyMarkerProvisioning
{
    internal static void CreateFresh(InstallLayoutPlan plan,string serviceSid,
        bool exclusiveInstallerApproved,Func<string,bool> approvedEffectiveParent)
    {
        using var identity=WindowsIdentity.GetCurrent();
        if(!exclusiveInstallerApproved||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("INSTALL_ADMIN_OR_OWNERSHIP_REQUIRED");
        var expected=InstallLayoutPlan.Create(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if(!plan.Directories.SequenceEqual(expected.Directories))
            throw new InvalidOperationException("INSTALL_LAYOUT_INVALID");
        var paths=new WindowsConfigPathVerifier(plan.DataRoot,serviceSid);
        if(!approvedEffectiveParent(plan.DataRoot)||!paths.IsApproved(plan.DataRoot,true))
            throw new InvalidOperationException("EMERGENCY_PARENT_UNAPPROVED");
        var descriptor=EmergencyMarkerProvisioning.BuildSecurity(serviceSid);
        // CreateNew is atomic with respect to an existing name. Apply the
        // explicit protected ACL at creation, never as a later correction.
        using(var file=new FileInfo(plan.EmergencyMarker).Create(FileMode.CreateNew,
            FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,descriptor))
            EmergencyMarkerProvisioning.InitializeStopped(file);
        if(!paths.IsApproved(plan.EmergencyMarker,false))
            throw new InvalidOperationException("EMERGENCY_MARKER_ACL_MISMATCH");
        using var readback=new FileStream(plan.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(readback.Length!=1||readback.ReadByte()!=1)
            throw new InvalidOperationException("EMERGENCY_MARKER_READBACK_FAILED");
    }
}
