using System.IO;
using System.Runtime.Versioning;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Setup;

// Protected read-only adapter. No writer, STOP release, activation UI or
// service registration. The caller must supply independently verified current
// service/role/runtime/tunnel scope; a JSON record cannot supply that evidence.
[SupportedOSPlatform("windows")]
internal static class WindowsUnlockApprovalReader
{
    private static byte[] Read(ServiceRegistrationPlan plan,Func<bool> current)
    {
        var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        string path=Path.Combine(plan.Layout.DataRoot,UnlockPilotPolicy.FileName);
        bool Approved()=>current()&&paths.IsApproved(plan.Layout.DataRoot,true)&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
        if(!Approved())throw new UnauthorizedAccessException("UNLOCK_APPROVAL_PATH");
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is <1 or >UnlockPilotPolicy.MaxBytes)throw new InvalidDataException("UNLOCK_APPROVAL_SIZE");
        byte[] bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
        if(!Approved())throw new UnauthorizedAccessException("UNLOCK_APPROVAL_PATH");
        return bytes;
    }
    internal static UnlockPilotPolicy? TryRead(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> config,
        ReadOnlyPilotPolicy readOnly,UnlockPilotScope scope,Func<bool> current)
    {
        try
        {
            var role=WindowsLocalRoleApproval.Read(plan);
            if(role is null||scope.InstallationId!=role.InstallationReference||scope.Host!=Environment.MachineName||
                scope.ServiceSid!=plan.AccountSid||scope.ArtifactSha256!=plan.ExecutableSha256.ToUpperInvariant())return null;
            bool Approved()=>current()&&role.SameAs(WindowsLocalRoleApproval.Read(plan));
            var policy=UnlockPilotPolicy.Parse(Read(plan,Approved),config,readOnly,scope,DateTimeOffset.UtcNow);
            return Approved()?policy:null;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
    }
    internal static bool IsCurrent(ServiceRegistrationPlan plan,UnlockPilotPolicy policy,Func<bool> current)
    {
        try
        {
            var now=DateTimeOffset.UtcNow;
            return now>=policy.IssuedUtc&&now<policy.ExpiresUtc&&
                ReadOnlyRuntimeRevision.Digest(Read(plan,current))==policy.ApprovalSha256&&current();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
