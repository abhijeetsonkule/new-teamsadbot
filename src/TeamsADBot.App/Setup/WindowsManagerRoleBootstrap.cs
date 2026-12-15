using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Elevated local-only entry point for the initial role workflow. The
// installation evidence and role evidence must be independently reviewed.
// The installed disabled draft is never returned to UI or written in plaintext.
[SupportedOSPlatform("windows")]
internal static class WindowsManagerRoleBootstrap
{
    internal static bool IsElevated()
    {
        try
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return impersonated is null&&identity.IsAuthenticated&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch{return false;}
    }
    internal static LocalRoleApproval Review(ServiceRegistrationPlan plan)
    {
        if(!IsElevated())throw new UnauthorizedAccessException("LOCAL_ROLE_ADMIN_REQUIRED");
        var approval=WindowsLocalRoleApproval.Read(plan)??throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_REQUIRED");
        using var identity=WindowsIdentity.GetCurrent();
        if(identity.User?.Value!=approval.Record.ActorSid||
            LocalPreflight.ReadServiceState()!=ObservedServiceState.Stopped)
            throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_BLOCKED");
        return approval;
    }
    internal static PreparedLocalRoleBootstrap Execute(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.BootstrapRole(plan,draft,expected));

    internal static VerifiedAuditBackup ExecuteBackup(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.BackupAndRehearse(plan,draft,expected));

    internal static LocalAuditReview SearchAudit(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,
        AuditSearchQuery query,AuditReviewFormat format)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.SearchAudit(plan,draft,expected,query,format));

    internal static string AcquireAgent(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,string agentApprovalPath)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.AcquireAgent(plan,draft,expected,agentApprovalPath));

    internal static string ControlService(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,string action)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.ControlService(plan,draft,expected,action),allowRunning:true);

    internal static IReadOnlyList<EngineerCandidate> ReadEngineers(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.ReadEngineers(plan,draft,expected));

    internal static string StageEngineers(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,IReadOnlyList<EngineerCandidate> candidates)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.StageEngineers(plan,draft,expected,candidates));

    internal static string Lifecycle(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,string action)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.Lifecycle(plan,draft,expected,action),allowRunning:true);

    internal static string ProvisionManagerQuery(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.ProvisionManagerQuery(plan,draft,expected));

    internal static string ReadOnlyRevision(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,
        string action,IReadOnlyList<EngineerCandidate>? candidates=null,string? candidatePath=null,string? approvalPath=null)=>
        WithApprovedDraft(plan,expected,installationApprovalPath,(approval,draft)=>approval.ReadOnlyRevision(plan,draft,expected,action,candidates,candidatePath,approvalPath));

    private static T WithApprovedDraft<T>(ServiceRegistrationPlan plan,LocalRoleApproval expected,string installationApprovalPath,
        Func<WindowsLocalInstallApproval,ReadOnlyMemory<byte>,T> action,bool allowRunning=false)
    {
        if(!expected.SameAs(allowRunning?WindowsEmergencyDisable.Review(plan):Review(plan)))throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_CHANGED");
        var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        if(!paths.IsApproved(plan.Layout.DataRoot,true)||!paths.IsApproved(plan.Layout.Config,false))
            throw new UnauthorizedAccessException("LOCAL_ROLE_CONFIG_UNAPPROVED");
        // Pin encrypted config until the bootstrap transaction finishes.
        using var file=new FileStream(plan.Layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is <1 or >512*1024)throw new InvalidDataException("LOCAL_ROLE_CONFIG_SIZE");
        byte[] encoded=new byte[(int)file.Length];byte[]? plain=null;
        try
        {
            file.ReadExactly(encoded);plain=ProtectedConfigurationEnvelope.Decrypt(encoded);
            FreshInstallConfiguration.Validate(plain,plan.AccountSid);
            if(!paths.IsApproved(plan.Layout.Config,false))throw new UnauthorizedAccessException("LOCAL_ROLE_CONFIG_UNAPPROVED");
            using var approval=WindowsLocalInstallApproval.Open(installationApprovalPath,plan,plain);
            return action(approval,plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            if(plain is not null)CryptographicOperations.ZeroMemory(plain);
        }
    }
}
