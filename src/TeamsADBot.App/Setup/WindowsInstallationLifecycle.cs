using System.IO;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text.Json;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

[SupportedOSPlatform("windows")]
internal static class WindowsInstallationLifecycle
{
    // Run from a separately distributed, exact approved copy. Never delete the
    // running manager image or touch external vendor files / ProgramData.
    internal static string Execute(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,
        Func<bool> installationApproved,Func<string,bool> parent,string action)
    {
        if(action is not ("REPAIR" or "UNINSTALL"))throw new ArgumentException("LIFECYCLE_ACTION");
        var layout=plan.Layout;
        string sourcePath=Environment.ProcessPath??throw new InvalidOperationException("LIFECYCLE_SOURCE");
        if(!Path.IsPathFullyQualified(sourcePath)||sourcePath.StartsWith(@"\\",StringComparison.Ordinal)||
            sourcePath.StartsWith(layout.ProgramRoot+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase)||
            sourcePath.StartsWith(layout.DataRoot+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase)||
            (File.GetAttributes(sourcePath)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new InvalidOperationException("LIFECYCLE_EXTERNAL_COPY_REQUIRED");
        for(DirectoryInfo? d=new(Path.GetDirectoryName(sourcePath)!);d is not null;d=d.Parent)
            if((d.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("LIFECYCLE_SOURCE_PATH");
        using var source=new FileStream(sourcePath,FileMode.Open,FileAccess.Read,FileShare.Read);
        InstallArtifactCopy.Verify(source,plan.ExecutableSha256);
        using var mutex=WindowsInstallerMutex.Acquire();
        using var identity=WindowsIdentity.GetCurrent();
        string sid=identity.User?.Value??throw new UnauthorizedAccessException("LIFECYCLE_ADMIN");
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var data=new WindowsConfigPathVerifier(layout.DataRoot,plan.AccountSid);
        var program=new WindowsConfigPathVerifier(layout.ProgramRoot,plan.AccountSid);
        var runtime=new WindowsConfigPathVerifier(layout.AgentFolder,plan.AccountSid);
        var audit=new AuditStorageFilePolicy(plan.AccountSid);
        bool DataCurrent()=>mutex.IsHeld()&&WindowsManagerRoleBootstrap.IsElevated()&&installationApproved()&&
            expected.SameAs(WindowsLocalRoleApproval.Read(plan))&&parent(layout.DataRoot)&&audit.VerifyExisting(layout)&&
            layout.Directories.Where(d=>d.Path==layout.DataRoot||d.Path.StartsWith(layout.DataRoot+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
                .All(d=>dirs.VerifyDirectory(d.Path,d.Access))&&data.IsApproved(layout.Config,false)&&data.IsApproved(layout.EmergencyMarker,false);
        bool Before()=>DataCurrent()&&parent(layout.ProgramRoot)&&program.IsApproved(layout.ProgramRoot,true)&&runtime.IsApproved(layout.AgentFolder,true);
        if(!Before())throw new UnauthorizedAccessException("LIFECYCLE_BLOCKED");
        using var marker=new FileStream(layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(marker.Length!=1||marker.ReadByte()!=1)throw new UnauthorizedAccessException("LIFECYCLE_STOP_REQUIRED");
        // Current development runtime never launches a tunnel. Any lease or
        // named agent process is uncertain: leave it untouched, deny removal.
        bool Quiet()
        {
            if(!Absent(layout.TunnelLease)||IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e=>e.Port is 3978 or 4040))return false;
            var children=Process.GetProcessesByName("ngrok");
            try{return children.Length==0;}
            finally{foreach(var child in children)child.Dispose();}
        }
        if(!Quiet())throw new InvalidOperationException("LIFECYCLE_TUNNEL_OR_LISTENER_PRESENT");
        bool removed=false;Func<bool> registered=()=>false;
        bool Storage()=>DataCurrent()&&(removed?LocalPreflight.ReadServiceState()==ObservedServiceState.Absent:registered());
        bool Authorized()=>Storage()&&WindowsLocalRoleRecordStore.ReadCurrentInitialForMaintenance(plan,Storage,
            parent,(r,_)=>expected.Matches(r,DateTimeOffset.UtcNow),sid)?.RoleFor(sid)==LocalManagerRole.Administrator;
        string? Admin()=>Authorized()?sid:null;
        Guid key=Guid.NewGuid();OperationLedger? ledger=null;bool intent=false;
        string agent=Path.Combine(layout.AgentFolder,"ngrok.exe");
        string? agentHash=null;
        using(var doc=JsonDocument.Parse(draft))
        {
            var tunnel=doc.RootElement.GetProperty("tunnel");
            if(string.Equals(tunnel.GetProperty("agentPath").GetString(),agent,StringComparison.OrdinalIgnoreCase))
                agentHash=tunnel.GetProperty("agentSha256").GetString();
        }
        void VerifyOwned(string file,WindowsConfigPathVerifier verifier,string hash)
        {
            if(!verifier.IsApproved(file,false)||!WindowsLocalRoleRecordStore.ExactFileAcl(file,plan.AccountSid))
                throw new UnauthorizedAccessException("LIFECYCLE_FILE_ACL");
            using var read=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
            InstallArtifactCopy.Verify(read,hash);
        }
        void Inventory()
        {
            if(!Before()||!Quiet())throw new UnauthorizedAccessException("LIFECYCLE_INVENTORY");
            if(System.IO.Directory.EnumerateFileSystemEntries(layout.ProgramRoot).Any(x=>
                !string.Equals(x,layout.Executable,StringComparison.OrdinalIgnoreCase)&&!string.Equals(x,layout.AgentFolder,StringComparison.OrdinalIgnoreCase))||
                System.IO.Directory.EnumerateFileSystemEntries(layout.AgentFolder).Any(x=>!string.Equals(x,agent,StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("LIFECYCLE_UNKNOWN_FILES");
            VerifyOwned(layout.Executable,program,plan.ExecutableSha256);
            if(!Absent(agent))
            {
                if(agentHash is null)throw new InvalidOperationException("LIFECYCLE_AGENT_UNAPPROVED");
                VerifyOwned(agent,runtime,agentHash);
            }
        }
        try
        {
            string? repairReceipt=WindowsServiceRegistration.WithStoppedLifecycle<string?>(plan,mutex,Before,(current,delete)=>{
                registered=current;
                if(!Authorized()||!Quiet())throw new UnauthorizedAccessException("LIFECYCLE_BLOCKED");
                if(action=="UNINSTALL")Inventory();
                else if(!Absent(layout.Executable)&&(!program.IsApproved(layout.Executable,false)||
                    !WindowsLocalRoleRecordStore.ExactFileAcl(layout.Executable,plan.AccountSid)))
                    throw new UnauthorizedAccessException("LIFECYCLE_REPAIR_PATH");
                ledger=OperationLedger.ForRetainedStorage(layout.AuditDatabase,Storage);
                ledger.RecordManagerChange(key,action,"PREPARED",null,null,Admin,Authorized,DateTimeOffset.UtcNow);intent=true;
                if(action=="UNINSTALL")
                {
                    if(!Authorized())throw new UnauthorizedAccessException();
                    Inventory();delete();return null;
                }
                string staged=Path.Combine(layout.ProgramRoot,"TeamsADBot-"+key.ToString("N")+".repair.pending");
                string prior=Path.Combine(layout.ProgramRoot,"TeamsADBot-"+key.ToString("N")+".repair.bak");
                if(!Authorized()||!Before())throw new UnauthorizedAccessException();
                using(var file=new FileInfo(staged).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,65536,
                    FileOptions.WriteThrough,EmergencyMarkerProvisioning.BuildSecurity(plan.AccountSid)))
                    InstallArtifactCopy.CopyNew(source,file,plan.ExecutableSha256);
                VerifyOwned(staged,program,plan.ExecutableSha256);
                if(!Authorized()||!Before()||!Quiet())throw new UnauthorizedAccessException();
                if(Absent(layout.Executable))File.Move(staged,layout.Executable,false);
                else
                {
                    if(!program.IsApproved(layout.Executable,false)||!WindowsLocalRoleRecordStore.ExactFileAcl(layout.Executable,plan.AccountSid)||
                        !Absent(prior))throw new UnauthorizedAccessException();
                    File.Replace(staged,layout.Executable,prior,false);
                    // Retain previous image for explicit incident review.
                }
                VerifyOwned(layout.Executable,program,plan.ExecutableSha256);
                return ledger.RecordManagerChange(key,action,"APPLIED",null,null,Admin,Authorized,DateTimeOffset.UtcNow);
            });
            if(action=="REPAIR")return "Verified repair receipt: "+repairReceipt+". Service remains stopped/disabled. Previous image, if present, retained for review.";
            // Close the SCM handle before demanding actual disappearance.
            if(LocalPreflight.ReadServiceState()!=ObservedServiceState.Absent)throw new InvalidOperationException("LIFECYCLE_SCM_DELETE_PENDING");
            removed=true;
            if(!Authorized()||!Quiet())throw new UnauthorizedAccessException();
            Inventory();
            if(!Absent(agent))
            {
                if(!Authorized()||!Quiet()||agentHash is null)throw new UnauthorizedAccessException();
                VerifyOwned(agent,runtime,agentHash);File.Delete(agent);
                if(!Absent(agent))throw new IOException("LIFECYCLE_AGENT_REMOVE");
            }
            if(!Authorized()||!Quiet())throw new UnauthorizedAccessException();
            VerifyOwned(layout.Executable,program,plan.ExecutableSha256);File.Delete(layout.Executable);
            if(!Absent(layout.Executable)||!Authorized()||!runtime.IsApproved(layout.AgentFolder,true))throw new IOException("LIFECYCLE_IMAGE_REMOVE");
            System.IO.Directory.Delete(layout.AgentFolder,false);
            if(!Authorized()||!program.IsApproved(layout.ProgramRoot,true))throw new UnauthorizedAccessException();
            System.IO.Directory.Delete(layout.ProgramRoot,false);
            if(!Absent(layout.ProgramRoot)||!Quiet()||!Authorized())throw new IOException("LIFECYCLE_FINAL_VERIFY");
            string receipt=ledger!.RecordManagerChange(key,action,"APPLIED",null,null,Admin,Authorized,DateTimeOffset.UtcNow);
            return "Verified service and known program files removed. ProgramData retained. Receipt: "+receipt;
        }
        catch
        {
            if(intent&&ledger is not null)
                try{ledger.RecordManagerChange(key,action,"OUTCOME_UNKNOWN",null,null,Admin,Authorized,DateTimeOffset.UtcNow);}catch{}
            throw;
        }
    }
    private static bool Absent(string path)
    {
        try{_=File.GetAttributes(path);return false;}
        catch(FileNotFoundException){return true;}
        catch(DirectoryNotFoundException){return true;}
    }
}
