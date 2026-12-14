using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal sealed class EmergencyDisableWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
    private readonly Button run=new(){Content="Disable AD writes",Padding=new Thickness(12,6,12,6)};
    private bool busy;
    internal EmergencyDisableWindow(Window owner)
    {
        Owner=owner;Title="Emergency write-disable";Width=650;Height=470;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var panel=new StackPanel{Margin=new Thickness(20)};
        panel.Children.Add(new TextBlock{Text="Emergency write-disable",FontSize=22,FontWeight=FontWeights.SemiBold});
        panel.Children.Add(new TextBlock{Text="Local STOP marker only. Requires the current applied administrator mapping, protected approval and registered installation. No Teams connection, service restart or enable option. Supply the independently approved installation identity.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,12)});
        void Field(string name,TextBox box){panel.Children.Add(new Label{Content=name,Target=box});panel.Children.Add(box);}
        Field("SCM account (DOMAIN\\user or UPN)",account);Field("Dedicated service account SID",sid);
        Field("Approved executable SHA-256",hash);panel.Children.Add(run);panel.Children.Add(status);
        Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        run.Click+=async (_,_)=>await ExecuteAsync();Closing+=(_,e)=>{if(busy)e.Cancel=true;};
    }
    private async Task ExecuteAsync()
    {
        if(busy)return;
        busy=true;run.IsEnabled=false;account.IsEnabled=false;sid.IsEnabled=false;hash.IsEnabled=false;
        try
        {
            var plan=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),account.Text,sid.Text,hash.Text);
            status.Text="Checking current protected role approval...";
            var reviewed=await Task.Run(()=>WindowsEmergencyDisable.Review(plan));
            if(MessageBox.Show(this,"Confirm the current written installation and effective-parent approval references were independently reviewed. Persist STOP for this installation? No re-enable is provided. This does not confirm service acknowledgement or completion of in-flight operations.",
                "Confirm emergency disable",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)
            {status.Text="Cancelled; no action attempted.";return;}
            status.Text="Requesting durable local STOP...";
            var result=await Task.Run(()=>WindowsEmergencyDisable.Execute(plan,reviewed));
            status.Text=!result.PersistedStop?"STOP UNCONFIRMED: contact the host administrator immediately; do not assume writes are disabled.":
                result.AuditReceiptId is null?"STOP marker verified; audit receipt UNCONFIRMED. Escalate for reconciliation. Service acknowledgement not established.":
                "STOP marker verified. Audit receipt: "+result.AuditReceiptId+". Service acknowledgement and in-flight completion not established.";
        }
        catch{status.Text="STOP UNCONFIRMED: approval, ownership, audit or marker verification failed. Escalate to the host administrator; do not assume the service observed STOP.";}
        finally{busy=false;run.IsEnabled=true;account.IsEnabled=true;sid.IsEnabled=true;hash.IsEnabled=true;}
    }
}
