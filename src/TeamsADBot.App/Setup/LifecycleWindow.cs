using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal sealed class LifecycleWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap};
    private readonly Button run=new(){Content="Review approved maintenance"};
    private bool busy;
    internal LifecycleWindow(string action,Window? owner=null)
    {
        if(action is not ("REPAIR" or "UNINSTALL"))throw new ArgumentException();
        if(owner is not null)Owner=owner;
        Title="TeamsADBot — "+action;Width=700;Height=540;WindowStartupLocation=owner is null?WindowStartupLocation.CenterScreen:WindowStartupLocation.CenterOwner;
        var panel=new StackPanel{Margin=new Thickness(20)};
        panel.Children.Add(new TextBlock{Text="Run an independently approved exact EXE copy outside the installation roots, as an elevated mapped administrator. First use approved STOP control. Service must be stopped and disabled, STOP marker set, no tunnel lease/agent/listener. Repair restores the exact approved EXE, retaining a previous image; uninstall removes verified service and known program files only, preserves all ProgramData, and never changes AD, network, cloud resources or an external agent. Unknown files block removal.",TextWrapping=TextWrapping.Wrap});
        void Field(string name,TextBox box){panel.Children.Add(new Label{Content=name,Target=box});panel.Children.Add(box);}
        Field("Approved service account",account);Field("Approved service SID",sid);Field("Approved executable SHA-256",hash);
        panel.Children.Add(run);panel.Children.Add(status);
        Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        Closing+=(_,e)=>{if(busy)e.Cancel=true;};
        run.Click+=async (_,_)=>{
            if(busy)return;busy=true;run.IsEnabled=false;
            try
            {
                var plan=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),account.Text,sid.Text,hash.Text);
                var approval=await Task.Run(()=>WindowsEmergencyDisable.Review(plan));
                var picker=new Microsoft.Win32.OpenFileDialog{Title="Current independently reviewed installation approval",Filter="Local approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
                if(picker.ShowDialog(this)!=true)return;
                if(MessageBox.Show(this,"Confirm "+action+" for this exact installation and current approved role. Review backup/retention, effective parent rights and stopped service/tunnel evidence first. ProgramData is retained. No automatic rollback or retry.","Confirm maintenance",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text="Checking protected scope and executing offline maintenance...";
                status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.Lifecycle(plan,approval,picker.FileName,action));
            }
            catch{status.Text="BLOCKED or incomplete: verify the stopped/disabled service, exact artifact, approvals, files and retained audit. If mutation began, preserve history and reconcile before retrying.";}
            finally{busy=false;run.IsEnabled=true;}
        };
    }
}
