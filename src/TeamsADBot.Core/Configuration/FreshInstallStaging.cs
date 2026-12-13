using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TeamsADBot.Core.Configuration;

[SupportedOSPlatform("windows")]
public static class InstallerMutexPolicy
{
    public const string Name=@"Global\TeamsADBot.Installer.v1";
    public const int FullAccess=0x001F0001;
    public static RawSecurityDescriptor Build()=>new("O:BAG:BAD:P(A;;0x1F0001;;;SY)(A;;0x1F0001;;;BA)");
    public static bool Matches(RawSecurityDescriptor sd)
    {
        if(sd.Owner?.Value is not ("S-1-5-18" or "S-1-5-32-544")||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||
            (sd.ControlFlags&ControlFlags.DiscretionaryAclPresent)==0||
            sd.DiscretionaryAcl is not RawAcl acl||acl.Count!=2)return false;
        var expected=new HashSet<string>(StringComparer.Ordinal){"S-1-5-18","S-1-5-32-544"};
        foreach(GenericAce item in acl)
            if(item is not CommonAce ace||ace.IsCallback||ace.AceFlags!=AceFlags.None||
                ace.AceQualifier!=AceQualifier.AccessAllowed||ace.AccessMask!=FullAccess||
                !expected.Remove(ace.SecurityIdentifier.Value))return false;
        return expected.Count==0;
    }
}

public enum FreshStagingStep { Precheck, Directories, StopMarker, Executable, FinalVerification, Configuration, AuditDatabase, AuditStoragePermissions }
public sealed record FreshStagingResult(bool Staged,FreshStagingStep Step,bool ReconciliationRequired)
{
    public bool InstallationComplete=>false;
}

// Synchronous fresh-install staging. No service registration/start.
// Each action is supplied by the trusted installer.
public static class FreshInstallStaging
{
    public static FreshStagingResult Run(Func<bool> currentApproval,Action precheck,Action directories,
        Action stopMarker,Action executable,Action finalVerification,Action? configuration=null,Action? auditDatabase=null,Action? retainedAuditStorage=null)
    {
        ArgumentNullException.ThrowIfNull(currentApproval);
        ArgumentNullException.ThrowIfNull(precheck);ArgumentNullException.ThrowIfNull(directories);
        ArgumentNullException.ThrowIfNull(stopMarker);ArgumentNullException.ThrowIfNull(executable);
        ArgumentNullException.ThrowIfNull(finalVerification);
        if(retainedAuditStorage is not null&&auditDatabase is null)
            throw new ArgumentException("INSTALL_AUDIT_STAGE_REQUIRED");
        var step=FreshStagingStep.Precheck;
        bool attempted=false;
        void Check(){if(!currentApproval())throw new UnauthorizedAccessException("INSTALL_STAGING_REVOKED");}
        try
        {
            Check();precheck();Check();
            step=FreshStagingStep.Directories;attempted=true;directories();Check();
            step=FreshStagingStep.StopMarker;stopMarker();Check();
            step=FreshStagingStep.Executable;executable();Check();
            if(configuration is not null){step=FreshStagingStep.Configuration;configuration();Check();}
            if(auditDatabase is not null){step=FreshStagingStep.AuditDatabase;auditDatabase();Check();}
            if(retainedAuditStorage is not null){step=FreshStagingStep.AuditStoragePermissions;retainedAuditStorage();Check();}
            step=FreshStagingStep.FinalVerification;finalVerification();Check();
            return new(true,step,false);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException)
        {
            // No raw exception text, no deletion of potentially pre-existing
            // paths, no automatic retry after any mutation attempt.
            return new(false,step,attempted);
        }
    }
}
