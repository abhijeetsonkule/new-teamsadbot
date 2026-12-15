using System.IO;
using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Setup;

// Administrator-owned local record, pinned through the transaction. The
// administrator must independently review the referenced written evidence.
// This is not a signature-verification or production authorization provider.
[SupportedOSPlatform("windows")]
internal sealed class WindowsLocalInstallApproval:IDisposable
{
    private readonly string path;
    private readonly FileStream file;
    private readonly LocalInstallApproval record;
    private readonly InstallApprovalScope scope;
    private readonly byte[] digest;
    private bool disposed;
    private WindowsLocalInstallApproval(string path,FileStream file,LocalInstallApproval record,InstallApprovalScope scope,byte[] digest)
    {this.path=path;this.file=file;this.record=record;this.scope=scope;this.digest=digest;}
    internal Guid ApprovalId=>record.ApprovalId;
    internal static InstallApprovalScope ScopeFor(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft)
    {
        using var impersonated=WindowsIdentity.GetCurrent(true);
        using var identity=WindowsIdentity.GetCurrent();
        if(impersonated is not null||!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||identity.User is null)
            throw new UnauthorizedAccessException("INSTALL_APPROVAL_ADMIN_REQUIRED");
        return InstallApprovalScope.Create(plan,draft,Environment.MachineName,identity.User.Value);
    }
    internal static bool ProtectedPath(string path,string sid)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal)||
            !string.Equals(Path.GetFullPath(path),path,StringComparison.OrdinalIgnoreCase)||
            (File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)return false;
        string folder=Path.GetDirectoryName(path)!;
        if(!new InstallDirectoryAcl(sid).VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly))return false;
        return BackupFilePolicy.Matches(new RawSecurityDescriptor(new FileInfo(path)
            .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0));
    }
    internal static WindowsLocalInstallApproval Open(string path,ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft)
    {
        var scope=ScopeFor(plan,draft);
        if(!ProtectedPath(path,plan.AccountSid))throw new UnauthorizedAccessException("INSTALL_APPROVAL_PATH");
        var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        try
        {
            if(file.Length is <1 or >16384)throw new InvalidDataException("INSTALL_APPROVAL_SIZE");
            byte[] bytes=new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                var approval=LocalInstallApproval.Parse(bytes,scope,DateTimeOffset.UtcNow);
                var session=new WindowsLocalInstallApproval(path,file,approval,scope,SHA256.HashData(bytes));
                if(!session.Current(plan,draft))throw new UnauthorizedAccessException("INSTALL_APPROVAL_REVOKED");
                return session;
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        catch{file.Dispose();throw;}
    }
    internal bool Current(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft)
    {
        if(disposed)return false;
        try
        {
            if(ScopeFor(plan,draft)!=scope||!record.Matches(scope,DateTimeOffset.UtcNow)||
                !ProtectedPath(path,plan.AccountSid)||file.Length is <1 or >16384)return false;
            file.Position=0;
            return CryptographicOperations.FixedTimeEquals(digest,SHA256.HashData(file));
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    // Exact scope of written effective-parent review, plus current structural
    // checks. Existing system-parent effective rights are not inferred here.
    private bool Parent(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,string candidate)
    {
        if(!Current(plan,draft))return false;
        var layout=plan.Layout;
        if(candidate==layout.ProgramRoot||candidate==layout.DataRoot)
            return new InstallDirectoryAcl(plan.AccountSid).VerifyDirectory(candidate,InstallDirectoryAccess.ServiceRead);
        if(candidate!=Path.GetDirectoryName(layout.ProgramRoot)&&candidate!=Path.GetDirectoryName(layout.DataRoot))return false;
        try
        {
            if(new DriveInfo(Path.GetPathRoot(candidate)!).DriveFormat!="NTFS")return false;
            for(DirectoryInfo? d=new(candidate);d is not null;d=d.Parent)
                if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)return false;
            return true;
        }
        catch{return false;}
    }
    // Reuse the exact reviewed, currently valid installation scope as
    // parent evidence. This does NOT reuse it as authorization to start SCM.
    internal PreparedLocalRoleBootstrap BootstrapRole(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsLocalRoleApproval.Bootstrap(plan,draft,expected,p=>Parent(plan,draft,p));
    }
    internal VerifiedAuditBackup BackupAndRehearse(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,
        LocalRoleApproval expected)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAuditMaintenance.BackupAndRehearse(plan,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p));
    }
    internal LocalAuditReview SearchAudit(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,
        AuditSearchQuery query,AuditReviewFormat format)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAuditMaintenance.SearchAndExport(plan,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),query,format);
    }
    internal string AcquireAgent(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,string agentApprovalPath)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAgentAcquisition.Execute(plan,draft,record.ApprovalId,expected,agentApprovalPath,()=>Current(plan,draft),p=>Parent(plan,draft,p));
    }
    internal string ControlService(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,string action)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsManagerServiceControls.Execute(plan,draft,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),action);
    }
    internal IReadOnlyList<EngineerCandidate> ReadEngineers(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAuditMaintenance.WithAuthorizedMaintenance(plan,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),
            (ledger,authorized,_)=>authorized()?WindowsReadOnlyRevision.ReadRoster(plan,draft,ledger):throw new UnauthorizedAccessException());
    }
    internal string StageEngineers(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,IReadOnlyList<EngineerCandidate> candidates)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAuditMaintenance.WithAuthorizedMaintenance(plan,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),
            (ledger,authorized,sid)=>WindowsEngineerDraft.Stage(plan,draft,candidates,ledger,authorized,sid));
    }
    internal string Lifecycle(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,string action)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsInstallationLifecycle.Execute(plan,draft,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),action);
    }
    internal string ProvisionManagerQuery(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAuditMaintenance.WithAuthorizedMaintenance(plan,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),
            (ledger,authorized,sid)=>{
                Guid key=Guid.NewGuid();
                return WindowsServiceRegistration.ProvisionManagerQuery(plan,expected.Record.Snapshot,authorized,
                    (oldHash,newHash,applied)=>ledger.RecordManagerChange(key,"IPC_ACL",applied?"APPLIED":"PREPARED",oldHash,newHash,
                        ()=>authorized()?sid:null,authorized,DateTimeOffset.UtcNow));
            });
    }
    internal string ReadOnlyRevision(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,LocalRoleApproval expected,
        string action,IReadOnlyList<EngineerCandidate>? candidates=null,string? candidatePath=null,string? approvalPath=null)
    {
        if(!Current(plan,draft)||!expected.MatchesInstallation(record.ApprovalId,record.References["effectiveParents"]))
            throw new UnauthorizedAccessException("LOCAL_ROLE_INSTALL_APPROVAL_MISMATCH");
        return WindowsAuditMaintenance.WithAuthorizedMaintenance(plan,expected,()=>Current(plan,draft),p=>Parent(plan,draft,p),
            (ledger,authorized,sid)=>action switch
            {
                "PREPARE"=>WindowsReadOnlyRevision.Prepare(plan,draft,candidates??throw new ArgumentException(),ledger,authorized,sid),
                "APPLY"=>WindowsReadOnlyRevision.Apply(plan,draft,expected,candidatePath??throw new ArgumentException(),
                    approvalPath??throw new ArgumentException(),ledger,authorized,sid),
                "REVOKE"=>WindowsReadOnlyRevision.Revoke(plan,draft,ledger,authorized,sid),
                _=>throw new ArgumentException("READ_ONLY_REVISION_ACTION")
            });
    }
    internal DisabledInstallResult Execute(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,SecureString password,string? agentApprovalPath=null)
    {
        using var agent=agentApprovalPath is null?null:WindowsFreshAgentSession.Open(plan,draft,record.ApprovalId,agentApprovalPath,()=>Current(plan,draft));
        bool Approved()=>Current(plan,draft)&&(agent is null||agent.Current());
        if(!Approved())throw new UnauthorizedAccessException("INSTALL_APPROVAL_REVOKED");
        return WindowsFreshInstallStaging.StageAndRegisterDisabled(plan,password,draft,Approved,
            p=>Parent(plan,draft,p),Approved,Approved,Approved,Approved,
            mutex=>
            {
                bool current=Approved();
                // These flags represent reviewed written owner evidence, not
                // synthetic observations. Native installer independently
                // verifies actual structural access, logon and SCM readiness.
                return new ServiceRegistrationEvidence(mutex.IsHeld(),current,current,current,current,current,current);
            },Approved,new InstallAuditBinding(record.ApprovalId,scope.AdministratorSid),Approved,Approved,agent);
    }
    public void Dispose()
    {
        if(disposed)return;disposed=true;file.Dispose();CryptographicOperations.ZeroMemory(digest);
    }
}
