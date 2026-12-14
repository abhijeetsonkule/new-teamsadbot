using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// No implicit elevation, automatic service changes, or role approval creation.
internal sealed class ManagerRoleBootstrapWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
    private readonly Button run=new(){Content="Review approved mapping and provision",Padding=new Thickness(12,6,12,6)};
    private bool busy;
    private readonly bool backup;
    internal ManagerRoleBootstrapWindow(Window owner,bool backup=false)
    {
        this.backup=backup;
        Owner=owner;Title=backup?"Audit backup and restore rehearsal":"Initial local-manager roles — maintenance";Width=680;Height=550;
        if(backup)run.Content="Review approvals and back up audit";
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var p=new StackPanel{Margin=new Thickness(20)};
        p.Children.Add(new TextBlock{Text=backup?"Encrypted audit backup (administrator only)":"Initial role provisioning (administrator only)",FontSize=20,FontWeight=FontWeights.SemiBold});
        p.Children.Add(new TextBlock{Text=(backup?"Creates a new encrypted local SQLite snapshot and rehearses restore in memory; never replaces the live ledger. A current applied administrator mapping and independent backup/key/retention policy review are required.\n\n":"")+"An independently reviewed local-role-approval.json must already exist in the protected application data root. Supply the exact approved service account, SID and EXE hash. Service must already be stopped and disabled; this action never stops, starts or enables it. Keep both approval records local.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,12)});
        void Field(string label,TextBox input){p.Children.Add(new Label{Content=label,Target=input});p.Children.Add(input);}
        Field("SCM account (DOMAIN\\user or UPN)",account);Field("Dedicated service account SID",sid);
        Field("Independently approved EXE SHA-256",hash);
        p.Children.Add(run);p.Children.Add(status);
        Content=new ScrollViewer{Content=p,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        run.Click+=async (_,_)=>await ExecuteAsync();
        Closing+=(_,e)=>{if(busy)e.Cancel=true;};
    }
    private async Task ExecuteAsync()
    {
        if(busy)return;
        busy=true;run.IsEnabled=false;account.IsEnabled=false;sid.IsEnabled=false;hash.IsEnabled=false;
        try
        {
            var plan=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),account.Text,sid.Text,hash.Text);
            status.Text="Checking protected local approval and service state...";
            var reviewed=await Task.Run(()=>WindowsManagerRoleBootstrap.Review(plan));
            var dialog=new Microsoft.Win32.OpenFileDialog{Filter="Local installation approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
            if(dialog.ShowDialog(this)!=true){status.Text="Cancelled; no maintenance action attempted.";return;}
            string mapping=string.Join(Environment.NewLine,reviewed.Record.Snapshot.Grants.OrderBy(x=>x.Key,StringComparer.Ordinal).Select(x=>$"{x.Key} — {x.Value}"));
            string description="Independently verify the exact approved mapping and both written references. Confirm the stopped/disabled maintenance state and effective parent-path review. No AD features will be enabled.\n\n"+
                mapping+"\n\nRole approval: "+reviewed.Record.ApprovalReference.ToString("D")+"\nInstallation: "+reviewed.InstallationReference.ToString("D")+
                "\nEffective parents: "+reviewed.EffectiveParentsReference.ToString("D")+"\nExpires UTC: "+reviewed.ExpiresUtc.ToString("O");
            if(backup)description="Confirm you independently reviewed the written backup, encryption/key handling, local storage and retention policy for this host. Only an encrypted SQLite audit snapshot will be saved; the live database will not be restored.\n\n"+description;
            if(MessageBox.Show(this,description,backup?"Confirm encrypted audit backup":"Confirm initial role provisioning",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)
            {status.Text="Cancelled; no maintenance action attempted.";return;}
            string approvalPath=dialog.FileName;
            if(backup)
            {
                status.Text="Creating encrypted audit snapshot and verifying restore rehearsal...";
                var result=await Task.Run(()=>WindowsManagerRoleBootstrap.ExecuteBackup(plan,reviewed,approvalPath));
                status.Text=$"PASS: encrypted audit backup {result.Backup.FileName}; SHA-256 {result.Backup.Sha256}. "+
                    $"Restore rehearsal receipt {result.Rehearsal.ReceiptId}; {result.Rehearsal.Summary.Events} snapshot events. Live database unchanged except audit receipts.";
                return;
            }
            status.Text="Provisioning exact approved mapping; no service start or AD operation.";
            var receipt=await Task.Run(()=>WindowsManagerRoleBootstrap.Execute(plan,reviewed,approvalPath));
            status.Text="PASS: initial role record and historical applied receipt verified. Receipt: "+receipt.ReceiptId+
                ". Service remains stopped/disabled; manager IPC runtime and activation acceptance are separate.";
        }
        catch{status.Text="BLOCKED: check elevated identity, protected role/installation approvals, exact scope, stopped/disabled SCM, path/ACL and audit state. If staging began, preserve files and review reconciliation before any retry.";}
        finally{busy=false;run.IsEnabled=true;account.IsEnabled=true;sid.IsEnabled=true;hash.IsEnabled=true;}
    }
}
