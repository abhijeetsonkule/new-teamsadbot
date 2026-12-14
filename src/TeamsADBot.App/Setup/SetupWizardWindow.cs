using System.IO;

using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal sealed class SetupWizardWindow : Window
{
    private readonly string[] titles=["Active Directory & host","Microsoft Teams","ngrok","Authorized engineers","Security & audit","Install & verify"];
    private readonly StackPanel[] pages=new StackPanel[6];
    private readonly Dictionary<string,Control> fields=new(StringComparer.Ordinal);
    private readonly List<EngineerCandidate> engineers=[];
    private readonly ListBox engineerList=new(){Height=110};
    private readonly ContentControl content=new();
    private readonly TextBlock heading=new(){FontSize=23,FontWeight=FontWeights.SemiBold};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
    private readonly Button back=new(){Content="Back",MinWidth=90,Margin=new Thickness(4)};
    private readonly Button next=new(){Content="Next",MinWidth=90,Margin=new Thickness(4)};
    private int step;
    public SetupWizardWindow()
    {
        Title="Teams AD Bot — Setup (development; disabled)";
        Width=800;Height=720;MinWidth=580;MinHeight=460;WindowStartupLocation=WindowStartupLocation.CenterScreen;
        for(int i=0;i<pages.Length;i++)pages[i]=new StackPanel{Margin=new Thickness(4,8,12,8)};
        BuildPages();
        var layout=new DockPanel{Margin=new Thickness(24)};
        var top=new StackPanel();top.Children.Add(heading);
        Note(top,"Draft and installation review — status, unlock and reset OFF. Independent installation approvals pending.");
        DockPanel.SetDock(top,Dock.Top);layout.Children.Add(top);
        var footer=new StackPanel();footer.Children.Add(status);
        var nav=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
        var cancel=new Button{Content="Cancel",MinWidth=90,Margin=new Thickness(4)};
        back.Click+=(_,_)=>{if(step>0){step--;ShowPage();}};
        next.Click+=(_,_)=>{if(step<5){step++;ShowPage();}};
        cancel.Click+=(_,_)=>Close();
        nav.Children.Add(back);nav.Children.Add(next);nav.Children.Add(cancel);footer.Children.Add(nav);
        DockPanel.SetDock(footer,Dock.Bottom);layout.Children.Add(footer);
        layout.Children.Add(new ScrollViewer{Content=content,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
        Content=layout;Closed+=(_,_)=>ClearSecrets();ShowPage();
    }
    private void ShowPage()
    {heading.Text=$"{step+1} / 6 — {titles[step]}";content.Content=pages[step];back.IsEnabled=step>0;next.IsEnabled=step<5;status.Text="";}
    private static void Note(StackPanel p,string text)=>p.Children.Add(new TextBlock{Text=text,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,10)});
    private TextBox Input(StackPanel p,string label,string key,string value="",bool multiline=false)
    {
        var input=new TextBox{Text=value,MinHeight=28,MaxLength=8192,AcceptsReturn=multiline,Height=multiline?72:30,Margin=new Thickness(0,0,0,8)};
        p.Children.Add(new Label{Content=label,Target=input});p.Children.Add(input);fields.Add(key,input);return input;
    }
    private void Secret(StackPanel p,string label,string key)
    {
        var input=new PasswordBox{MaxLength=8192,MinHeight=30,Margin=new Thickness(0,0,0,8)};
        p.Children.Add(new Label{Content=label,Target=input});p.Children.Add(input);fields.Add(key,input);
    }
    private static void AddButton(StackPanel p,string label,System.Action handler)
    {
        var b=new Button{Content=label,Padding=new Thickness(10,6,10,6),HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,5,0,8)};
        b.Click+=(_,_)=>handler();p.Children.Add(b);
    }
    private void BuildPages()
    {
        var p=pages[0];Note(p,"Review domain/DC and employee OU candidates. Domain join, writable DC and service-context Kerberos checks are pending.");
        var domain=Input(p,"Domain FQDN","activeDirectory.domainFqdn");var dn=Input(p,"Base DN","activeDirectory.baseDn");
        var dc=Input(p,"Selected writable DC FQDN","activeDirectory.domainControllerFqdn");
        AddButton(p,"Detect joined domain and DC candidate",()=>
        {
            RunDirectoryCheck(async ()=>
            {
                var candidate=await Task.Run(WindowsDirectoryDiscovery.Discover);
                if(candidate is null){status.Text="FAILED: joined domain/writable DC candidate not found. Review with AD administrator.";return;}
                domain.Text=candidate.DomainFqdn;dc.Text=candidate.DcFqdn;dn.Text=candidate.BaseDn;
                status.Text="Candidate found by Windows locator. Review DC and scope; service-context verification PENDING.";
            });
        });
        AddButton(p,"Test selected DC (preliminary read only)",()=>RunDirectoryCheck(async ()=>
        {
            var selected=SetupDirectoryCandidate.Create(domain.Text,dc.Text);
            if(selected is null||!selected.MatchesBaseDn(dn.Text))
            {status.Text="FAILED: domain/DC/base DN mismatch. No connection attempted.";return;}
            var result=await Task.Run(()=>WindowsDirectoryDiscovery.ProbeAsync(selected));
            status.Text=$"TCP 389: {result.Tcp389}; Kerberos signed/sealed RootDSE (wizard identity): {result.KerberosRootDse}. Service-context verification PENDING.";
        }));
        Input(p,"Approved employee OU DNs (one per line)","activeDirectory.approvedUserOus",multiline:true);
        Input(p,"Dedicated service account UPN","activeDirectory.serviceAccountUpn");Input(p,"Dedicated service account SID","activeDirectory.serviceAccountSid");
        Note(p,"Kerberos-only TCP 389; signing and sealing required. No SCM password stored.");
        p=pages[1];Note(p,"Single-tenant Azure Bot configuration; real token and tenant tests pending.");
        Input(p,"Tenant ID","azureBot.tenantId");Input(p,"Bot application ID","azureBot.appId");Secret(p,"Bot client secret","azureBot.appSecret");
        Input(p,"Secret expiry (ISO date/time with offset)","azureBot.secretExpiryUtc");
        Input(p,"Stable Teams app ID","teams.appId");Input(p,"Approved developer name","teams.developerName");
        Input(p,"Website HTTPS URL","teams.websiteUrl");Input(p,"Privacy HTTPS URL","teams.privacyUrl");Input(p,"Terms HTTPS URL","teams.termsUrl");
        p=pages[2];Note(p,"Existing assigned HTTPS origin only. Agent acquisition, integrity and provider approval pending.");
        Input(p,"Assigned HTTPS origin","tunnel.assignedHttpsOrigin");Secret(p,"ngrok token","tunnel.authToken");
        Input(p,"Approved existing agent path","tunnel.agentPath");Input(p,"Agent version","tunnel.agentVersion");Input(p,"Agent SHA-256","tunnel.agentSha256");
        p=pages[3];Note(p,"Proposed engineers remain inactive and unverified. Entries cannot activate permissions.");
        var oid=new TextBox{MaxLength=36,MinHeight=28};var upn=new TextBox{MaxLength=256,MinHeight=28};
        var sid=new TextBox{MaxLength=184,MinHeight=28};var reference=new TextBox{MaxLength=256,MinHeight=28};
        foreach(var pair in new[]{("Engineer OID",oid),("UPN metadata",upn),("Mapped AD SID (optional)",sid),("Verification reference (candidate)",reference)})
        {p.Children.Add(new Label{Content=pair.Item1,Target=pair.Item2});p.Children.Add(pair.Item2);}
        var read=new CheckBox{Content="Proposed status",IsChecked=true};var unlock=new CheckBox{Content="Proposed unlock"};var reset=new CheckBox{Content="Proposed reset"};
        p.Children.Add(read);p.Children.Add(unlock);p.Children.Add(reset);
        // Capture the engineer controls, not the subsequently reassigned page variable.
        AddButton(p,"Add inactive candidate",()=>
        {
            string tenant=((TextBox)fields["azureBot.tenantId"]).Text;
            if(!Guid.TryParseExact(tenant,"D",out var t)||t==Guid.Empty||!Guid.TryParseExact(oid.Text,"D",out var id)||id==Guid.Empty||
                engineers.Any(e=>Guid.Parse(e.Oid)==id)||engineers.Count>=256||!upn.Text.Contains('@'))
            {status.Text="Enter valid tenant, unique OID and UPN.";return;}
            var actions=new List<string>();if(read.IsChecked==true)actions.Add("status");if(unlock.IsChecked==true)actions.Add("unlock");if(reset.IsChecked==true)actions.Add("reset");
            engineers.Add(new(t.ToString("D"),id.ToString("D"),upn.Text,sid.Text,reference.Text,actions));
            engineerList.Items.Add(upn.Text+" — INACTIVE / UNVERIFIED");oid.Clear();upn.Clear();sid.Clear();reference.Clear();status.Text="Candidate added; no access activated.";
        });
        p.Children.Add(engineerList);AddButton(p,"Remove selected candidate",()=>{int i=engineerList.SelectedIndex;if(i>=0){engineers.RemoveAt(i);engineerList.Items.RemoveAt(i);}});
        p=pages[4];Note(p,"Writes OFF. Browser reset needs separate verified delegation, registration and provider approval.");
        Input(p,"Protected group SIDs (one per line)","security.customProtectedGroupSids",multiline:true);
        Input(p,"Protected account SIDs (one per line)","security.protectedAccountSids",multiline:true);
        Input(p,"Protected object GUIDs (one per line)","security.protectedObjectGuids",multiline:true);
        Input(p,"Generated password length","security.generatedPasswordLength","16");
        Input(p,"Browser session minutes (maximum 15)","security.browserSessionMinutes","15");
        Input(p,"Separate Entra browser app ID","handover.webAppClientId");Secret(p,"Browser app secret","handover.webAppClientSecret");
        Input(p,"Browser secret expiry (ISO date/time with offset)","handover.webAppSecretExpiryUtc");Input(p,"Exact redirect URI","handover.redirectUri");
        Input(p,"Audit retention days","audit.retentionDays","90");Input(p,"Approved backup path","audit.backupPath");
        p=pages[5];Note(p,"Review: schema 3; no feature activation, AD writes or plaintext export. Review local installation prerequisites before creating any files or entering a service password.");
        var scmAccount=new TextBox{MaxLength=256,MinHeight=28};
        var releaseHash=new TextBox{MaxLength=64,MinHeight=28};
        p.Children.Add(new Label{Content="SCM account (DOMAIN\\user or UPN)",Target=scmAccount});p.Children.Add(scmAccount);
        p.Children.Add(new Label{Content="SHA-256 from independently approved release evidence",Target=releaseHash});p.Children.Add(releaseHash);
        var reviewText=new TextBlock{TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,10)};
        AddButton(p,"Review fresh installation prerequisites",()=>ReviewInstallation(scmAccount.Text,releaseHash.Text,reviewText));
        p.Children.Add(reviewText);
        Note(p,"Review is read-only and is not authorization. Independent effective-access, service-logon and deployment approvals remain required. No SCM password collected until an approved installer entry is available.");
        AddButton(p,"Validate disabled draft",()=>ValidateOrSave(false));AddButton(p,"Save new encrypted draft",()=>ValidateOrSave(true));
        Note(p,"Save requires elevated administrator and pre-existing protected ProgramData root. Existing config is not overwritten. Saving a draft into an existing root is not a fresh installation; reconcile existing paths before retrying.");
        var packageVersion=new TextBox{Text="2.1.0",MaxLength=32,MinHeight=28};
        var priorVersion=new TextBox{MaxLength=32,MinHeight=28};
        p.Children.Add(new Label{Content="Teams package version",Target=packageVersion});p.Children.Add(packageVersion);
        p.Children.Add(new Label{Content="Previous deployed version (if upgrading)",Target=priorVersion});p.Children.Add(priorVersion);
        var reviewed=new CheckBox{Content="I reviewed public app IDs, developer metadata and URLs for local package export."};
        p.Children.Add(reviewed);
        AddButton(p,"Generate Teams app ZIP candidate",()=>ExportTeamsPackage(packageVersion.Text,priorVersion.Text,reviewed.IsChecked==true));
        Note(p,"Candidate only. Official schema validation and Teams administrator upload/acceptance still required. No credentials or engineer inventory included.");
    }
    private async void ReviewInstallation(string account,string hash,TextBlock output)
    {
        if(checkingDirectory)return;
        byte[]? draft=null;
        var values=new Dictionary<string,string>(StringComparer.Ordinal);
        IsEnabled=false;output.Text="Reviewing local prerequisites; no installation or AD mutation.";
        try
        {
            foreach(var item in fields)values[item.Key]=item.Value is PasswordBox secret?secret.Password:((TextBox)item.Value).Text;
            draft=SetupDraftBuilder.Build(values,engineers);
            string sid=values["activeDirectory.serviceAccountSid"];
            values.Clear();
            var snapshot=draft;
            var report=await Task.Run(()=>WindowsFreshInstallReview.Collect(snapshot,account,sid,hash));
            output.Text=string.Join(Environment.NewLine,report.Checks.Select(c=>
                $"{c.State.ToString().ToUpperInvariant()} — {c.Title}: {c.Observed}. Required: {c.Expected}. Owner: {c.Owner}."));
            status.Text=report.PreliminaryChecksPassed?
                "Preliminary checks passed. Installation BLOCKED pending independent approvals; nothing installed.":
                "Installation BLOCKED. Review failed or withheld checks and their owners; nothing installed.";
        }
        catch{output.Text="BLOCKED — disabled draft or local review unavailable. Review required fields with the host and AD administrators.";status.Text="No installation attempted.";}
        finally{values.Clear();if(draft is not null)CryptographicOperations.ZeroMemory(draft);IsEnabled=true;}
    }
    private void ExportTeamsPackage(string version,string previous,bool reviewed)
    {
        try
        {
            string TextValue(string key)=>((TextBox)fields[key]).Text;
            if(!Guid.TryParseExact(TextValue("teams.appId"),"D",out var app)||
                !Guid.TryParseExact(TextValue("azureBot.appId"),"D",out var bot))
                throw new InvalidDataException("TEAMS_PACKAGE_IDS_INVALID");
            byte[] bytes=TeamsADBot.Core.Teams.TeamsPackageBuilder.Build(new(app,bot,version,
                TextValue("teams.developerName"),TextValue("teams.websiteUrl"),TextValue("teams.privacyUrl"),
                TextValue("teams.termsUrl")),reviewed,string.IsNullOrEmpty(previous)?null:previous);
            var dialog=new Microsoft.Win32.SaveFileDialog{FileName="TeamsADBot-AppPackage.zip",DefaultExt=".zip",
                Filter="Teams app package (*.zip)|*.zip",AddExtension=true,OverwritePrompt=true};
            if(dialog.ShowDialog(this)!=true)return;
            if(!Path.IsPathFullyQualified(dialog.FileName)||dialog.FileName.StartsWith(@"\\",StringComparison.Ordinal))
                throw new InvalidDataException("TEAMS_PACKAGE_PATH_INVALID");
            for(DirectoryInfo? parent=new(Path.GetDirectoryName(dialog.FileName)!);parent is not null;parent=parent.Parent)
                if(!parent.Exists||(parent.Attributes&FileAttributes.ReparsePoint)!=0)
                    throw new InvalidDataException("TEAMS_PACKAGE_PATH_INVALID");
            using(var file=new FileStream(dialog.FileName,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            {file.Write(bytes);file.Flush(true);}
            status.Text="PASS: local ZIP candidate generated. Teams schema and tenant acceptance remain PENDING.";
        }
        catch{status.Text="BLOCKED: review public manifest fields/version and choose a new local ZIP destination. No upload attempted.";}
    }
    private bool checkingDirectory;
    private async void RunDirectoryCheck(Func<Task> check)
    {
        if(checkingDirectory)return;
        checkingDirectory=true;pages[0].IsEnabled=false;next.IsEnabled=false;
        status.Text="Checking selected local domain/DC; no AD mutation.";
        try{await check();}
        catch{status.Text="FAILED: directory check unavailable. Review with AD administrator.";}
        finally{checkingDirectory=false;pages[0].IsEnabled=true;next.IsEnabled=step<5;}
    }
    private void ValidateOrSave(bool save)
    {
        byte[]? bytes=null;var values=new Dictionary<string,string>(StringComparer.Ordinal);
        try
        {
            foreach(var item in fields)values[item.Key]=item.Value is PasswordBox secret?secret.Password:((TextBox)item.Value).Text;
            bytes=SetupDraftBuilder.Build(values,engineers);
            if(!save){status.Text="PASS: disabled draft structure. External preflight PENDING; nothing installed.";return;}
            using var identity=WindowsIdentity.GetCurrent();
            if(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)){status.Text="BLOCKED: elevated administrator required.";return;}
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"TeamsADBot");
            if(!System.IO.Directory.Exists(root)||File.Exists(Path.Combine(root,"config.enc"))){status.Text="BLOCKED: protected root missing or config exists.";return;}
            using var mutex=new Mutex(false,@"Global\TeamsADBot.SetupDraft");
            if(!mutex.WaitOne(0)){status.Text="BLOCKED: another setup operation is active.";return;}
            try
            {
                var verifier=new WindowsConfigPathVerifier(root,values["activeDirectory.serviceAccountSid"]);
                if(!verifier.IsApproved(root,true)||File.Exists(Path.Combine(root,"config.enc"))){status.Text="BLOCKED: path validation failed or config exists.";return;}
                new ProtectedDraftStore(root,verifier).Save(bytes);ClearSecrets();status.Text="PASS: encrypted disabled draft saved; no service, tunnel or AD action started.";
            }
            finally{mutex.ReleaseMutex();}
        }
        catch{status.Text="BLOCKED: draft validation or protected save failed. Review fields, identity and permissions.";}
        finally{values.Clear();if(bytes is not null)CryptographicOperations.ZeroMemory(bytes);}
    }
    private void ClearSecrets(){foreach(var box in fields.Values.OfType<PasswordBox>())box.Clear();}
}
