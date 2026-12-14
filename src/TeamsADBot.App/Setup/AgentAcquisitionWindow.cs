using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal sealed class AgentAcquisitionWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64};
    private readonly Button run=new(){Content="Review and acquire approved ngrok agent"};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap};
    private bool busy;
    internal AgentAcquisitionWindow(Window owner)
    {
        Owner=owner;Title="Official ngrok acquisition — offline maintenance";Width=680;Height=500;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var panel=new StackPanel{Margin=new Thickness(20)};
        panel.Children.Add(new TextBlock{Text="Requires a stopped, disabled service, existing applied administrator role, exact configured runtime path, current protected installation and separate release approval records. Release approval must bind the vendor HTTPS URL, exact version, archive and executable SHA-256, provenance, terms, endpoint protection and expiry. No service or tunnel launch.",TextWrapping=TextWrapping.Wrap});
        void Field(string label,TextBox box){panel.Children.Add(new Label{Content=label,Target=box});panel.Children.Add(box);}
        Field("Approved service account",account);Field("Approved service SID",sid);Field("Approved TeamsADBot EXE SHA-256",hash);
        panel.Children.Add(run);panel.Children.Add(status);Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        run.Click+=async (_,_)=>await ExecuteAsync();Closing+=(_,e)=>{if(busy)e.Cancel=true;};
    }
    private string? Select(string title)
    {
        var dialog=new Microsoft.Win32.OpenFileDialog{Title=title,Filter="Local protected approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
        return dialog.ShowDialog(this)==true?dialog.FileName:null;
    }
    private async Task ExecuteAsync()
    {
        if(busy)return;busy=true;run.IsEnabled=false;
        try
        {
            var plan=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),account.Text,sid.Text,hash.Text);
            var role=await Task.Run(()=>WindowsManagerRoleBootstrap.Review(plan));
            string? install=Select("Select current installation approval");if(install is null)return;
            string? agent=Select("Select current independent ngrok release approval");if(agent is null)return;
            if(MessageBox.Show(this,"Confirm independent review of approved release provenance, exact hashes, publisher availability, vendor terms, endpoint protection and download consent. Only the configured protected runtime file can be acquired. No launch or overwrite.",
                "Confirm official acquisition",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            status.Text="Verifying local approvals and existing binary, or downloading approved archive...";
            status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.AcquireAgent(plan,role,install,agent));
        }
        catch{status.Text="BLOCKED: verify approval scope, expiry, existing binary, signature, protected paths and download availability. Preserve uncertain files and audit history; do not overwrite or retry blindly.";}
        finally{busy=false;run.IsEnabled=true;}
    }
}
