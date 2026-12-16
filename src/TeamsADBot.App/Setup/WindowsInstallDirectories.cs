using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Empty-directory staging only. Does not copy binaries, store secrets, modify
// SCM/registry, or start a service. No caller is wired into the GUI yet.
// An installer must hold exclusive ownership and independently verify parent
// paths, dedicated identity/privileges and artifact integrity first.
internal static class WindowsInstallDirectories
{
    internal static void CreateFresh(InstallLayoutPlan plan,string serviceSid,
        Func<string,bool> approvedExistingParent,bool exclusiveInstallerApproved)
    {
        using var identity=WindowsIdentity.GetCurrent();
        if(!exclusiveInstallerApproved||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("INSTALL_ADMIN_OR_OWNERSHIP_REQUIRED");
        var expected=InstallLayoutPlan.Create(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        if(!plan.Directories.SequenceEqual(expected.Directories))
            throw new InvalidOperationException("INSTALL_LAYOUT_INVALID");
        var acl=new InstallDirectoryAcl(serviceSid);
        // Never change existing installation ACLs or assume ownership. Validate
        // all pre-existing system parents before creating any new paths.
        foreach(string root in new[]{plan.ProgramRoot,plan.DataRoot})
        {
            string parent=Path.GetDirectoryName(root)!;
            RequireLocalParent(parent);
            if(!approvedExistingParent(parent))throw new InvalidOperationException("INSTALL_PARENT_UNAPPROVED");
            if(System.IO.Directory.Exists(root)||File.Exists(root))throw new InvalidOperationException("INSTALL_EXISTS");
        }
        foreach(var entry in plan.Directories)
        {
            string parent=Path.GetDirectoryName(entry.Path)!;
            RequireLocalParent(parent);
            var stagedParent=plan.Directories.FirstOrDefault(d=>d.Path==parent);
            if(stagedParent is not null)
            {
                if(!acl.VerifyDirectory(parent,stagedParent.Access))throw new InvalidOperationException("INSTALL_PARENT_UNAPPROVED");
            }
            else if(!approvedExistingParent(parent))throw new InvalidOperationException("INSTALL_PARENT_UNAPPROVED");
            // Native create returns failure if the path already exists. Supply
            // the protected descriptor at creation, not in a later ACL update.
            CreateProtectedNew(entry.Path,acl,entry.Access);
        }
        // Failure may leave empty protected directories for administrator
        // reconciliation. No deletion/recursive rollback of unknown paths.
    }
    // Caller owns the installer mutex and has independently approved parent
    // access. CreateDirectoryW fails on existing paths, including junctions.
    internal static void CreateProtectedNew(string path,InstallDirectoryAcl acl,InstallDirectoryAccess access)
    {
        RequireLocalParent(Path.GetDirectoryName(path)!);
        byte[] bytes=acl.Build(access).GetSecurityDescriptorBinaryForm();
        var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
        try
        {
            var attributes=new SecurityAttributes{Length=(uint)Marshal.SizeOf<SecurityAttributes>(),
                Descriptor=pin.AddrOfPinnedObject(),InheritHandle=0};
            if(!CreateDirectoryW(path,ref attributes))throw new InvalidOperationException("INSTALL_DIRECTORY_CREATE_FAILED");
        }
        finally{pin.Free();}
        if(!acl.VerifyDirectory(path,access))throw new InvalidOperationException("INSTALL_DIRECTORY_ACL_MISMATCH");
    }
    private static void RequireLocalParent(string parent)
    {
        if(!Path.IsPathFullyQualified(parent)||parent.StartsWith(@"\\",StringComparison.Ordinal)||
            new DriveInfo(Path.GetPathRoot(parent)!).DriveFormat!="NTFS")
            throw new InvalidOperationException("INSTALL_PARENT_UNAPPROVED");
        for(DirectoryInfo? d=new(parent);d is not null;d=d.Parent)
            if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidOperationException("INSTALL_PARENT_UNAPPROVED");
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public uint Length;
        public IntPtr Descriptor;
        public int InheritHandle;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern bool CreateDirectoryW(string path,ref SecurityAttributes attributes);
}
