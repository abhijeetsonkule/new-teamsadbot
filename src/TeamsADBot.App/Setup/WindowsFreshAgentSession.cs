using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text.Json;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Setup;

// Pinned local release approval for the single-threaded fresh installer.
// No download occurs until the install intent and agent intent are durable.
// This is not a provider approval, process launch, or live activation.
[SupportedOSPlatform("windows")]
internal sealed class WindowsFreshAgentSession:IDisposable
{
    private readonly ServiceRegistrationPlan plan;
    private readonly Guid installation;
    private readonly string approvalPath,version,hash;
    private readonly FileStream approvalFile;
    private readonly byte[] approvalDigest;
    private readonly AgentAcquisitionApproval approval;
    private readonly Func<bool> installCurrent;
    private FileStream? installed;
    private WindowsFreshAgentSession(ServiceRegistrationPlan plan,Guid installation,string path,string version,string hash,
        FileStream file,byte[] digest,AgentAcquisitionApproval approval,Func<bool> installCurrent)
    {
        this.plan=plan;this.installation=installation;approvalPath=path;this.version=version;this.hash=hash;
        approvalFile=file;approvalDigest=digest;this.approval=approval;this.installCurrent=installCurrent;
    }
    private string AgentPath=>Path.Combine(plan.Layout.AgentFolder,"ngrok.exe");
    internal static WindowsFreshAgentSession Open(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,Guid installation,
        string path,Func<bool> installCurrent)
    {
        using var doc=JsonDocument.Parse(draft);
        var tunnel=doc.RootElement.GetProperty("tunnel");
        var expected=Path.Combine(plan.Layout.AgentFolder,"ngrok.exe");
        string version=tunnel.GetProperty("agentVersion").GetString()??"";
        string hash=tunnel.GetProperty("agentSha256").GetString()??"";
        if(tunnel.GetProperty("agentPath").GetString()!=expected||!installCurrent()||
            !WindowsLocalInstallApproval.ProtectedPath(path,plan.AccountSid))
            throw new UnauthorizedAccessException("AGENT_INSTALL_APPROVAL_SCOPE");
        var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        try
        {
            if(file.Length is <1 or >16384)throw new InvalidDataException("AGENT_APPROVAL_SIZE");
            byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
            var approval=AgentAcquisitionApproval.Parse(bytes,Environment.MachineName,installation,version,hash,DateTimeOffset.UtcNow);
            var session=new WindowsFreshAgentSession(plan,installation,path,version,hash,file,SHA256.HashData(bytes),approval,installCurrent);
            if(!session.Current())throw new UnauthorizedAccessException("AGENT_APPROVAL_REVOKED");
            return session;
        }
        catch{file.Dispose();throw;}
    }
    internal bool Current()
    {
        try
        {
            if(!installCurrent()||!approval.Current(Environment.MachineName,installation,version,hash,DateTimeOffset.UtcNow)||
                !WindowsLocalInstallApproval.ProtectedPath(approvalPath,plan.AccountSid)||approvalFile.Length is <1 or >16384)return false;
            approvalFile.Position=0;
            return CryptographicOperations.FixedTimeEquals(approvalDigest,SHA256.HashData(approvalFile));
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    internal static FileStream CreateProtectedFile(string path,string sid)=>
        new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,65536,
            FileOptions.WriteThrough,EmergencyMarkerProvisioning.BuildSecurity(sid));

    internal void Acquire(OperationLedger ledger,Func<bool> exclusive,string adminSid)
    {
        if(installed is not null)throw new InvalidOperationException("AGENT_ALREADY_ACQUIRED");
        var paths=new WindowsConfigPathVerifier(plan.Layout.AgentFolder,plan.AccountSid);
        bool Approved()=>exclusive()&&Current()&&paths.IsApproved(plan.Layout.AgentFolder,true)&&
            LocalPreflight.ReadServiceState()==ObservedServiceState.Absent;
        bool Trusted(string file)=>Approved()&&WindowsAgentTrust.Verify(file,approval)&&Approved();
        if(!Approved()||File.Exists(AgentPath)||System.IO.Directory.Exists(AgentPath))
            throw new UnauthorizedAccessException("AGENT_FRESH_PATH_UNAPPROVED");
        if(new DriveInfo(Path.GetPathRoot(AgentPath)!).AvailableFreeSpace<AgentAcquisition.MaxExecutable+128L*1024*1024)
            throw new IOException("AGENT_INSTALL_DISK_SPACE");
        ledger.RecordAgentAcquisition(approval,()=>Approved()?adminSid:null,Approved,false,DateTimeOffset.UtcNow);
        // Do not yield the installer mutex thread; the HTTP implementation
        // does asynchronous I/O internally without a captured context.
        var archive=AgentAcquisition.DownloadAsync(approval.Release).GetAwaiter().GetResult();
        AgentAcquisition.StageNewApproved(approval.Release,archive,plan.Layout.AgentFolder,paths,Approved,Trusted,
            f=>CreateProtectedFile(f,plan.AccountSid));
        installed=new FileStream(AgentPath,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(!Approved()||!VerifyInstalled())throw new InvalidDataException("AGENT_INSTALL_READBACK");
        ledger.RecordAgentAcquisition(approval,()=>Approved()?adminSid:null,()=>Approved()&&VerifyInstalled(),true,DateTimeOffset.UtcNow);
    }
    // Keep the actual file pinned until the registration transaction ends.
    // The trust check occurred before/after promotion. Here check exact bytes
    // and structural paths again, not a fresh vendor/network trust decision.
    internal bool VerifyInstalled()
    {
        try
        {
            var paths=new WindowsConfigPathVerifier(plan.Layout.AgentFolder,plan.AccountSid);
            if(installed is null||!Current()||!paths.IsApproved(plan.Layout.AgentFolder,true)||
                !paths.IsApproved(AgentPath,false)||installed.Length is <2 or >AgentAcquisition.MaxExecutable)return false;
            installed.Position=0;
            return CryptographicOperations.FixedTimeEquals(SHA256.HashData(installed),Convert.FromHexString(hash));
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    public void Dispose(){installed?.Dispose();approvalFile.Dispose();CryptographicOperations.ZeroMemory(approvalDigest);}
}
