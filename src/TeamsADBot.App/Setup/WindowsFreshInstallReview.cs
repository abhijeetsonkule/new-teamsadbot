using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Read-only interactive review. No password collection, SCM mutation,
// ACL change, disk creation, credential persistence or approval synthesis.
[SupportedOSPlatform("windows")]
internal static class WindowsFreshInstallReview
{
    internal static FreshInstallReviewReport Collect(ReadOnlyMemory<byte> draft,string account,string sid,string expectedHash)
    {
        bool platform=OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)&&
            RuntimeInformation.OSArchitecture==Architecture.X64&&RuntimeInformation.ProcessArchitecture==Architecture.X64;
        using var impersonated=WindowsIdentity.GetCurrent(true);
        using var identity=WindowsIdentity.GetCurrent();
        bool admin=impersonated is null&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        if(!platform||!admin)return FreshInstallReviewReport.Create(new(platform,admin,null,null,null,null,ObservedServiceState.AccessDenied));
        bool Test(Func<bool> check){try{return check();}catch(Exception ex) when(ex is not OutOfMemoryException){return false;}}
        var layout=LocalPreflight.Layout();
        bool identityMatches=Test(()=>
        {
            // Use a syntax-only hash for plan construction here so artifact
            // failure cannot disguise the independent identity check.
            var plan=ServiceRegistrationPlan.Create(layout,account,sid,new string('0',64));
            WindowsFreshInstallConfiguration.VerifyIdentity(plan,draft);
            return true;
        });
        string? source=Environment.ProcessPath;
        bool artifact=Test(()=>
        {
            if(source is null||!Path.IsPathFullyQualified(source)||source.StartsWith(@"\\",StringComparison.Ordinal)||
                !string.Equals(Path.GetFileName(source),"TeamsADBot.exe",StringComparison.OrdinalIgnoreCase)||
                (File.GetAttributes(source)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||
                !SafeParent(Path.GetDirectoryName(source)!))return false;
            using var file=new FileStream(source,FileMode.Open,FileAccess.Read,FileShare.Read);
            InstallArtifactCopy.Verify(file,expectedHash);
            return true;
        });
        bool fresh=Test(()=>Absent(layout.ProgramRoot)&&Absent(layout.DataRoot));
        bool space=Test(()=>
        {
            if(source is null)return false;
            long bytes=new FileInfo(source).Length;
            if(bytes is <2 or >InstallArtifactCopy.MaximumBytes)return false;
            foreach(string root in new[]{layout.ProgramRoot,layout.DataRoot})
            {
                if(!SafeParent(Path.GetDirectoryName(root)!))return false;
                var drive=new DriveInfo(Path.GetPathRoot(root)!);
                // Conservative preliminary budget, not a reservation or quota.
                if(drive.AvailableFreeSpace<bytes+128L*1024*1024)return false;
            }
            return true;
        });
        ObservedServiceState service;
        try{service=LocalPreflight.ReadServiceState();}catch{service=ObservedServiceState.Unknown;}
        return FreshInstallReviewReport.Create(new(platform,admin,identityMatches,artifact,fresh,space,service));
    }
    private static bool Absent(string path)
    {
        try{_=File.GetAttributes(path);return false;}
        catch(FileNotFoundException){return true;}
        catch(DirectoryNotFoundException){return true;}
    }
    private static bool SafeParent(string path)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal)||
            new DriveInfo(Path.GetPathRoot(path)!).DriveFormat!="NTFS")return false;
        for(DirectoryInfo? dir=new(path);dir is not null;dir=dir.Parent)
            if(!dir.Exists||(dir.Attributes&FileAttributes.ReparsePoint)!=0)return false;
        return true;
    }
}
