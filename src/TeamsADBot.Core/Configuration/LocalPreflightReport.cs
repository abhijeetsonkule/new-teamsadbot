namespace TeamsADBot.Core.Configuration;

public enum DiagnosticState { Pass, Fail, Blocked, Pending, Skipped }
public enum ObservedServiceState { Unknown, Absent, Stopped, Running, Transitioning, AccessDenied }
public sealed record LocalObservations(bool Windows11X64,bool Administrator,bool? InstallFootprint,
    ObservedServiceState Service,bool? CachePathsPresent);
public sealed record DiagnosticCheck(string Id,string Title,DiagnosticState State,string Observed,
    string Expected,string Owner);
public sealed record LocalPreflightReport(DateTimeOffset ObservedUtc,string IdentityScope,
    IReadOnlyList<DiagnosticCheck> Checks,IReadOnlyList<DiagnosticCheck> Gates)
{
    public const string DiagnosticVersion="1";
    public DateTimeOffset ObservedIst=>ObservedUtc.ToOffset(TimeSpan.FromMinutes(330));
    // Local observations are NOT approval evidence. This report deliberately
    // cannot activate a feature, even if every preliminary check passes.
    public bool ActivationAllowed=>false;
    public static LocalPreflightReport Create(LocalObservations observation,DateTimeOffset now)
    {
        var checks=new List<DiagnosticCheck>
        {
            new("L01","Host platform",observation.Windows11X64?DiagnosticState.Pass:DiagnosticState.Fail,
                observation.Windows11X64?"Windows 11 x64 candidate":"Unsupported or unverified platform",
                "Supported Windows 11 x64; domain and operational acceptance separate","Host administrator"),
            new("L02","Local elevation",observation.Administrator?DiagnosticState.Pass:DiagnosticState.Blocked,
                observation.Administrator?"Elevated administrator":"Non-elevated; protected checks withheld",
                "Elevation for installer/administrative checks","Host administrator"),
            new("L03","Installation footprint",observation.InstallFootprint switch
                {true=>DiagnosticState.Pending,false=>DiagnosticState.Fail,_=>DiagnosticState.Blocked},
                observation.InstallFootprint switch{true=>"One or more expected paths present; ownership unverified",
                    false=>"No expected installation paths observed",_=>"Not inspected"},
                "Verified installed artifact, layout and ownership","Installer owner"),
            new("L04","Named Windows service",observation.Service switch
                {ObservedServiceState.Absent=>DiagnosticState.Fail,ObservedServiceState.AccessDenied=>DiagnosticState.Blocked,
                    _=>DiagnosticState.Pending},
                observation.Service switch{ObservedServiceState.Running=>"Running; identity and ownership unverified",
                    ObservedServiceState.Stopped=>"Stopped; ownership unverified",ObservedServiceState.Transitioning=>"Transitioning",
                    ObservedServiceState.Absent=>"Not registered",ObservedServiceState.AccessDenied=>"Access denied",
                    _=>"Status unavailable"},
                "Verified dedicated service identity, startup and access","Host administrator"),
            new("L05","Native cache directories",observation.CachePathsPresent switch
                {true=>DiagnosticState.Pending,false=>DiagnosticState.Fail,_=>DiagnosticState.Blocked},
                observation.CachePathsPresent switch{true=>"Both expected directories present; ACL/use unverified",
                    false=>"Missing or unsafe directory path",_=>"Not inspected"},
                "Private protected service extraction/temp paths used by actual SCM process","Installer owner"),
            new("L06","AD secure read",DiagnosticState.Pending,"No service-context read attempted",
                "Approved Kerberos signed/sealed same-DC read","AD administrator"),
            new("L07","Tunnel and Teams",DiagnosticState.Pending,"No live connection or message verification",
                "Approved agent, provider and actual authorized personal chat","Teams and network administrators"),
            new("L08","Audit storage",DiagnosticState.Blocked,"Effective audit database and WAL/SHM access unverified",
                "Durable protected ledger and verified export/backup","Audit and host administrators"),
            new("L09","Action state",DiagnosticState.Blocked,"Inactive development host; status, unlock and reset OFF",
                "Independent current applicable gate approvals","Deployment owner")
        };
        (string title,string owner)[] definitions=[
            ("Host","Host administrator"),("Service","Host administrator"),("AD secure transport","AD administrator"),
            ("Target policy","AD administrator"),("Delegation","AD delegation owner"),("Audit","Audit and host administrators"),
            ("ngrok","Network and security owner"),("Teams","Teams administrator"),("Handover","Entra and security owner"),
            ("Release","Release owner"),("Operational","Support owner"),("Owner approval","Deployment owner")];
        var gates=definitions.Select((g,i)=>new DiagnosticCheck($"G{i+1:D2}",g.title,
            DiagnosticState.Pending,"No locally verified approval in this report",
            "Current applicable signed-off deployment evidence",g.owner)).ToArray();
        return new(now.ToUniversalTime(),"Interactive local process — not SCM service identity",
            checks.AsReadOnly(),Array.AsReadOnly(gates));
    }
}
