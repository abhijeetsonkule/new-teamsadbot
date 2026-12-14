namespace TeamsADBot.Core.Configuration;

// Preliminary installer observations only. None can supply independent
// effective-access, logon or deployment approvals to the native installer.
public sealed record FreshInstallReviewObservation(bool PlatformSupported,bool ElevatedAdministrator,
    bool? DraftAndIdentityValid,bool? ArtifactMatches,bool? FreshPaths,bool? LocalNtfsAndSpace,
    ObservedServiceState Service);
public sealed record FreshInstallReviewReport(IReadOnlyList<DiagnosticCheck> Checks)
{
    public bool InstallationAuthorized=>false;
    public bool PreliminaryChecksPassed=>Checks.Where(c=>c.Id.StartsWith("I",StringComparison.Ordinal)).All(c=>c.State==DiagnosticState.Pass);
    public static FreshInstallReviewReport Create(FreshInstallReviewObservation observation)
    {
        DiagnosticCheck Check(string id,string title,bool? pass,string expected,string owner)=>
            new(id,title,pass switch{true=>DiagnosticState.Pass,false=>DiagnosticState.Fail,_=>DiagnosticState.Blocked},
                pass switch{true=>"Preliminary check passed",false=>"Check failed",_=>"Not verified"},expected,owner);
        var checks=new List<DiagnosticCheck>
        {
            Check("I01","Host platform",observation.PlatformSupported,"Windows 11 x64","Host administrator"),
            Check("I02","Local elevation",observation.ElevatedAdministrator,"Elevated non-impersonated administrator","Host administrator"),
            Check("I03","Initial configuration and account mapping",observation.DraftAndIdentityValid,"Revision-one disabled draft; UPN and SCM account resolve to the same approved SID","AD and host administrators"),
            Check("I04","Application artifact",observation.ArtifactMatches,"Current EXE matches separately supplied release SHA-256","Release owner"),
            Check("I05","Fresh installation paths",observation.FreshPaths,"No existing canonical program or data root; no adoption or overwrite","Installer owner"),
            Check("I06","Local storage",observation.LocalNtfsAndSpace,"Local NTFS, no reparse ancestors, sufficient preliminary disk space","Host administrator"),
            Check("I07","Named service absence",observation.Service switch{ObservedServiceState.Absent=>true,ObservedServiceState.Unknown or ObservedServiceState.AccessDenied=>null,_=>false},
                "SCM confirms service absent","Host administrator"),
            new("A01","Independent artifact and identity approvals",DiagnosticState.Pending,"Not acquired by this review","Approved artifact provenance and dedicated account privilege review","Release and AD administrators"),
            new("A02","Effective parent and audit ACL approval",DiagnosticState.Pending,"Not acquired by this review","Current effective access evidence; structural checks are insufficient","Host and audit administrators"),
            new("A03","Service logon and startup approvals",DiagnosticState.Pending,"Not acquired by this review","Approved service logon, trial and automatic startup","Host administrator"),
            new("A04","Installer and live preflight",DiagnosticState.Pending,"No installer or service action executed","Protected transaction and actual service-context acceptance","Deployment owner")
        };
        return new(checks.AsReadOnly());
    }
}
