using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Read-only diagnostics plus explicitly approved elevated initial-role
// maintenance. No service control, live IPC registration or AD activation.
internal sealed class ManagerWindow:Window
{
    private readonly StackPanel results=new(){Margin=new Thickness(0,8,0,8)};
    private readonly TextBlock summary=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
    private readonly Button refresh=new(){Content="Refresh local preflight",Padding=new Thickness(12,6,12,6),HorizontalAlignment=HorizontalAlignment.Left};
    private bool closed;
    private readonly CancellationTokenSource closeStop=new();
    private readonly TextBlock runtime=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,6)};
    internal ManagerWindow()
    {
        Title="Teams AD Bot — Manager / Preflight (development)";
        Width=960;Height=760;MinWidth=600;MinHeight=460;WindowStartupLocation=WindowStartupLocation.CenterScreen;
        var panel=new DockPanel{Margin=new Thickness(24)};
        var top=new StackPanel();
        top.Children.Add(new TextBlock{Text="Teams AD Bot — local management",FontSize=24,FontWeight=FontWeights.SemiBold});
        top.Children.Add(new TextBlock{Text="Development build. Local checks are not deployment approvals. No implicit enablement; separately approved pilot only.",
            TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,6)});
        top.Children.Add(refresh);
        if(!WindowsManagerRoleBootstrap.IsElevated())
        {
            var overview=new Button{Content="Read verified service overview",Padding=new Thickness(12,6,12,6),
                HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,6,0,0)};
            overview.Click+=async (_,_)=>
            {
                var dialog=new Microsoft.Win32.OpenFileDialog{Title="Select administrator-provisioned read-only manager approval copy",
                    Filter="Local manager approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
                if(dialog.ShowDialog(this)!=true)return;
                overview.IsEnabled=false;runtime.Text="Checking approved scope and actual local service...";
                try
                {
                    var value=await Task.Run(()=>WindowsManagerOverviewReader.ReadAsync(dialog.FileName,closeStop.Token));
                    if(!closed)runtime.Text=$"Verified service response: {value.Service}; role {value.Role}. UTC {value.ObservedUtc:O}; IST {value.ObservedUtc.ToOffset(TimeSpan.FromMinutes(330)):O}. AD/tunnel health and action flags not established by this overview.";
                }
                catch{if(!closed)runtime.Text="Service overview unavailable: current policy, service, pipe or independent SCM PID/pipe identity proof not verified. Ask the host administrator to check access; no fallback.";
                }
                finally{if(!closed)overview.IsEnabled=true;}
            };
            top.Children.Add(overview);top.Children.Add(runtime);
        }
        if(WindowsManagerRoleBootstrap.IsElevated())
        {
            var bootstrap=new Button{Content="Initial local-manager role provisioning",Padding=new Thickness(12,6,12,6),
                HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,6,0,0)};
            bootstrap.Click+=(_,_)=>new ManagerRoleBootstrapWindow(this).ShowDialog();
            top.Children.Add(bootstrap);
            var backup=new Button{Content="Encrypted audit backup / restore rehearsal",Padding=new Thickness(12,6,12,6),
                HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,6,0,0)};
            backup.Click+=(_,_)=>new ManagerRoleBootstrapWindow(this,backup:true).ShowDialog();
            top.Children.Add(backup);
            var emergency=new Button{Content="Emergency write-disable",Padding=new Thickness(12,6,12,6),
                HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,6,0,0)};
            emergency.Click+=(_,_)=>new EmergencyDisableWindow(this).ShowDialog();
            top.Children.Add(emergency);
            var unlock=new Button{Content="Review approved unlock-only pilot",Margin=new Thickness(0,6,0,0),HorizontalAlignment=HorizontalAlignment.Left};
            unlock.Click+=(_,_)=>new UnlockActivationWindow(this).ShowDialog();top.Children.Add(unlock);
            var audit=new Button{Content="Audit search / CSV or JSONL export",Padding=new Thickness(12,6,12,6),
                HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,6,0,0)};
            audit.Click+=(_,_)=>new AuditReviewWindow(this).ShowDialog();
            top.Children.Add(audit);
            var agent=new Button{Content="Acquire approved ngrok agent",Padding=new Thickness(12,6,12,6),
                HorizontalAlignment=HorizontalAlignment.Left,Margin=new Thickness(0,6,0,0)};
            agent.Click+=(_,_)=>new AgentAcquisitionWindow(this).ShowDialog();
            top.Children.Add(agent);
            var controls=new Button{Content="Write-disabled service controls",Margin=new Thickness(0,6,0,0),HorizontalAlignment=HorizontalAlignment.Left};
            controls.Click+=(_,_)=>new ManagerControlsWindow(this,false).ShowDialog();top.Children.Add(controls);
            var operators=new Button{Content="Engineer candidate management",Margin=new Thickness(0,6,0,0),HorizontalAlignment=HorizontalAlignment.Left};
            operators.Click+=(_,_)=>new ManagerControlsWindow(this,true).ShowDialog();top.Children.Add(operators);
            var repair=new Button{Content="Repair approved executable",Margin=new Thickness(0,6,0,0),HorizontalAlignment=HorizontalAlignment.Left};
            repair.Click+=(_,_)=>new LifecycleWindow("REPAIR",this).ShowDialog();top.Children.Add(repair);
            var remove=new Button{Content="Uninstall (retain audit/config)",Margin=new Thickness(0,6,0,0),HorizontalAlignment=HorizontalAlignment.Left};
            remove.Click+=(_,_)=>new LifecycleWindow("UNINSTALL",this).ShowDialog();top.Children.Add(remove);
        }
        top.Children.Add(summary);
        DockPanel.SetDock(top,Dock.Top);panel.Children.Add(top);
        panel.Children.Add(new ScrollViewer{Content=results,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
        Content=panel;refresh.Click+=async (_,_)=>await RefreshAsync();
        Loaded+=async (_,_)=>await RefreshAsync();Closed+=(_,_)=>{closed=true;closeStop.Cancel();};
    }
    private async Task RefreshAsync()
    {
        if(!refresh.IsEnabled||closed)return;
        refresh.IsEnabled=false;results.Children.Clear();summary.Text="Running read-only local checks...";
        try
        {
            var report=await Task.Run(LocalPreflight.Collect);
            if(closed)return;
            summary.Text=$"Diagnostic v{LocalPreflightReport.DiagnosticVersion} | UTC {report.ObservedUtc:yyyy-MM-dd HH:mm:ss} | IST {report.ObservedIst:yyyy-MM-dd HH:mm:ss}\n"+
                report.IdentityScope+"\nActivation: not established by preflight. Separate current role, service, runtime and action-specific approval required. Reset remains disabled.";
            Header("Local observations");foreach(var check in report.Checks)Show(check);
            Header("Readiness gates G01–G12 — approval not established");foreach(var gate in report.Gates)Show(gate);
        }
        catch{if(!closed)summary.Text="BLOCKED: local diagnostic unavailable. Contact host administrator. No action attempted.";}
        finally{if(!closed)refresh.IsEnabled=true;}
    }
    private void Header(string title)=>results.Children.Add(new TextBlock
    {Text=title,FontSize=18,FontWeight=FontWeights.SemiBold,Margin=new Thickness(0,12,0,4)});
    private void Show(DiagnosticCheck check)
    {
        var block=new StackPanel{Margin=new Thickness(0,3,0,8)};
        block.Children.Add(new TextBlock{Text=$"{check.Id} — {check.Title} — {check.State.ToString().ToUpperInvariant()}",
            FontWeight=FontWeights.SemiBold,TextWrapping=TextWrapping.Wrap});
        block.Children.Add(new TextBlock{Text=$"Observed: {check.Observed}\nExpected: {check.Expected}\nOwner: {check.Owner}",
            TextWrapping=TextWrapping.Wrap});
        results.Children.Add(block);
    }
}
