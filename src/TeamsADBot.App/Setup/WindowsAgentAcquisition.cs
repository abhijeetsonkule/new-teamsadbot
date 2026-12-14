using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Setup;

// Offline maintenance of the configured fixed runtime path; no configuration
// edits, process launch, or overwrite. Actual first-run composition is separate.
[SupportedOSPlatform("windows")]
internal static class WindowsAgentAcquisition
{
    internal static string Execute(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,Guid installation,
        LocalRoleApproval expected,string approvalPath,Func<bool> installationApproved,Func<string,bool> parentApproved)
    {
        using var doc=JsonDocument.Parse(draft);
        var tunnel=doc.RootElement.GetProperty("tunnel");
        string path=Path.Combine(plan.Layout.AgentFolder,"ngrok.exe");
        string version=tunnel.GetProperty("agentVersion").GetString()??"";
        string hash=tunnel.GetProperty("agentSha256").GetString()??"";
        if(tunnel.GetProperty("agentPath").GetString()!=path)throw new InvalidDataException("AGENT_CONFIG_PATH");
        if(!WindowsLocalInstallApproval.ProtectedPath(approvalPath,plan.AccountSid))throw new UnauthorizedAccessException("AGENT_APPROVAL_PATH");
        using var file=new FileStream(approvalPath,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is <1 or >16384)throw new InvalidDataException("AGENT_APPROVAL_SIZE");
        byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
        var approval=AgentAcquisitionApproval.Parse(bytes,Environment.MachineName,installation,version,hash,DateTimeOffset.UtcNow);
        byte[] digest=SHA256.HashData(bytes);
        bool Current()
        {
            if(!installationApproved()||!approval.Current(Environment.MachineName,installation,version,hash,DateTimeOffset.UtcNow)||
                !WindowsLocalInstallApproval.ProtectedPath(approvalPath,plan.AccountSid)||file.Length!=bytes.Length)return false;
            file.Position=0;return CryptographicOperations.FixedTimeEquals(digest,SHA256.HashData(file));
        }
        return WindowsAuditMaintenance.WithAuthorizedMaintenance(plan,expected,Current,parentApproved,(ledger,authorized,sid)=>{
            var paths=new WindowsConfigPathVerifier(plan.Layout.AgentFolder,plan.AccountSid);
            bool Approved()=>authorized()&&Current()&&paths.IsApproved(plan.Layout.AgentFolder,true);
            bool Publisher(string f)=>Approved()&&WindowsAgentTrust.Verify(f,approval)&&Approved();
            if(!Approved())throw new UnauthorizedAccessException("AGENT_ACQUISITION_BLOCKED");
            if(File.Exists(path))
            {
                if(!AgentAcquisition.VerifyExisting(approval.Release,path,paths)||!Publisher(path))
                    throw new InvalidDataException("AGENT_EXISTING_UNAPPROVED");
                return "Existing approved binary verified; no download or launch.";
            }
            ledger.RecordAgentAcquisition(approval,()=>Approved()?sid:null,Approved,false,DateTimeOffset.UtcNow);
            // Keep the thread-bound installer mutex on this worker thread.
            byte[] archive=AgentAcquisition.DownloadAsync(approval.Release).GetAwaiter().GetResult();
            if(!Approved())throw new UnauthorizedAccessException("AGENT_APPROVAL_REVOKED");
            AgentAcquisition.StageNewApproved(approval.Release,archive,plan.Layout.AgentFolder,paths,Approved,Publisher,
                f=>WindowsFreshAgentSession.CreateProtectedFile(f,plan.AccountSid));
            string receipt=ledger.RecordAgentAcquisition(approval,()=>Approved()?sid:null,()=>Approved()&&
                AgentAcquisition.VerifyExisting(approval.Release,path,paths),true,DateTimeOffset.UtcNow);
            return "Approved binary staged, hash and trust checked. Receipt: "+receipt+". No launch or live activation.";
        });
    }
}
