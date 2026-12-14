using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal sealed class AuditReviewWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64},
        from=new(){MaxLength=10},to=new(){MaxLength=10},request=new(){MaxLength=36},actor=new(){MaxLength=184},
        target=new(){MaxLength=36},outcome=new(){MaxLength=32};
    private readonly ComboBox export=new(){ItemsSource=new[]{"No export","JSONL","CSV"},SelectedIndex=0,IsEditable=false};
    private readonly Button run=new(){Content="Review approvals and search"};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap};
    private readonly DataGrid results=new(){IsReadOnly=true,AutoGenerateColumns=true,Height=240,CanUserAddRows=false};
    private bool busy;
    internal AuditReviewWindow(Window owner)
    {
        Owner=owner;Title="Audit search — offline maintenance";Width=880;Height=780;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var p=new StackPanel{Margin=new Thickness(20)};
        p.Children.Add(new TextBlock{Text="Redacted local audit search (administrator only)",FontSize=20,FontWeight=FontWeights.SemiBold});
        p.Children.Add(new TextBlock{Text="Requires current approved initial-role mapping and a stopped, disabled service. Dates are UTC; end date is exclusive. Maximum 31 days and 500 rows. Narrow a truncated search before export. IDs and audit output remain local.",TextWrapping=TextWrapping.Wrap});
        void Field(string name,TextBox box){p.Children.Add(new Label{Content=name,Target=box});p.Children.Add(box);}
        from.Text=DateTime.UtcNow.Date.AddDays(-7).ToString("yyyy-MM-dd",CultureInfo.InvariantCulture);
        to.Text=DateTime.UtcNow.Date.AddDays(1).ToString("yyyy-MM-dd",CultureInfo.InvariantCulture);
        Field("Approved SCM account",account);Field("Dedicated service SID",sid);Field("Approved EXE SHA-256",hash);
        Field("From UTC (yyyy-MM-dd)",from);Field("To UTC, exclusive (yyyy-MM-dd)",to);
        Field("Request / correlation / event ID (optional GUID)",request);Field("Actor OID or Windows SID (optional)",actor);
        Field("Target GUID (optional)",target);Field("Exact outcome code (optional)",outcome);
        p.Children.Add(new Label{Content="Export complete result to protected local diagnostics folder",Target=export});p.Children.Add(export);p.Children.Add(run);p.Children.Add(status);p.Children.Add(results);
        Content=new ScrollViewer{Content=p,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        run.Click+=async (_,_)=>await ExecuteAsync();Closing+=(_,e)=>{if(busy)e.Cancel=true;};Closed+=(_,_)=>results.ItemsSource=null;
    }
    private async Task ExecuteAsync()
    {
        if(busy)return;
        busy=true;run.IsEnabled=false;results.ItemsSource=null;
        try
        {
            var plan=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),account.Text,sid.Text,hash.Text);
            DateTimeOffset Date(string s)=>new(DateTime.ParseExact(s,"yyyy-MM-dd",CultureInfo.InvariantCulture),TimeSpan.Zero);
            var query=new AuditSearchQuery(Date(from.Text),Date(to.Text),request.Text,actor.Text,target.Text,outcome.Text);
            var format=export.SelectedIndex switch{1=>AuditReviewFormat.Jsonl,2=>AuditReviewFormat.Csv,_=>AuditReviewFormat.None};
            var reviewed=await Task.Run(()=>WindowsManagerRoleBootstrap.Review(plan));
            var dialog=new Microsoft.Win32.OpenFileDialog{Filter="Local installation approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
            if(dialog.ShowDialog(this)!=true){status.Text="Cancelled; no audit data returned.";return;}
            if(MessageBox.Show(this,"Confirm independently reviewed installation and role approvals, effective parent protection, and local audit access/retention policy. Export remains in administrator-only diagnostics storage. Do not upload or share private audit data.",
                "Confirm local audit review",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)
            {status.Text="Cancelled; no audit data returned.";return;}
            string path=dialog.FileName;
            status.Text="Checking current authorization and searching the local ledger...";
            var result=await Task.Run(()=>WindowsManagerRoleBootstrap.SearchAudit(plan,reviewed,path,query,format));
            results.ItemsSource=result.Search.Rows;
            status.Text=$"{result.Search.Rows.Count} rows; search receipt {result.Search.ReceiptId}. "+
                (result.Search.Truncated?"TRUNCATED: narrow filters; no export saved.":result.ExportFile is not null?
                    $"Protected export {result.ExportFile}; SHA-256 {result.Sha256}; audit receipt {result.ExportReceiptId}.":"No export saved.");
            if(result.Outbox is {} health)status.Text+=$" Outbox snapshot: {health.Pending} pending, {health.FailedPending} failed, oldest lag {health.Lag.TotalSeconds:F0}s. Last export UTC: {health.LastExportUtc?.ToString("O")??"none"}.";
            else status.Text+=" Outbox health unavailable.";
        }
        catch{results.ItemsSource=null;status.Text="BLOCKED: invalid filter, authorization, storage or ledger unavailable. If export began, preserve pending files for reconciliation; do not retry blindly.";}
        finally{busy=false;run.IsEnabled=true;}
    }
}
