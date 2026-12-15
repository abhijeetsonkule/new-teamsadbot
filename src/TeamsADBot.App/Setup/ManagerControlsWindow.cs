using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

internal sealed class ManagerControlsWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64};
    private readonly TextBox oid=new(){MaxLength=36},tenant=new(){MaxLength=36},upn=new(){MaxLength=256},mapped=new(){MaxLength=184},reference=new(){MaxLength=256};
    private readonly CheckBox read=new(){Content="status"},unlock=new(){Content="unlock"},reset=new(){Content="reset"};
    private readonly ListBox list=new(){Height=120};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap};
    private readonly StackPanel panel=new(){Margin=new Thickness(20)};
    private readonly List<EngineerCandidate> candidates=[];
    private ServiceRegistrationPlan? plan;private LocalRoleApproval? approval;private string? approvalPath;
    private bool busy,loaded;
    internal ManagerControlsWindow(Window owner,bool engineers)
    {
        Owner=owner;Title=engineers?"Engineer candidate proposals":"Write-disabled service controls";
        Width=760;Height=720;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        panel.Children.Add(new TextBlock{Text=engineers?"Read baseline candidates or current published status roster. Edit locally; prepare encrypted status-only candidate, obtain separate approval, publish or revoke. Requires stopped/disabled service. No writes.":"Approved SCM start/stop/restart. STOP disables automatic startup; START/RESTART restore verified write-disabled automatic startup. A separately published current status-only revision may be used on START; no mutation activation.",TextWrapping=TextWrapping.Wrap});
        Field("Approved account",account);Field("Service SID",sid);Field("Approved EXE SHA-256",hash);
        Add("Review current protected approvals",async()=>await Review(engineers));
        if(engineers)
        {
            panel.Children.Add(list);Field("Tenant GUID",tenant);Field("Engineer OID",oid);Field("UPN metadata",upn);Field("Mapped AD SID",mapped);Field("Verification reference",reference);
            panel.Children.Add(read);panel.Children.Add(unlock);panel.Children.Add(reset);
            list.SelectionChanged+=(_,_)=>{if(list.SelectedIndex>=0&&list.SelectedIndex<candidates.Count){var e=candidates[list.SelectedIndex];tenant.Text=e.TenantId;oid.Text=e.Oid;upn.Text=e.Upn;mapped.Text=e.MappedAdSid;reference.Text=e.VerificationReference;read.IsChecked=e.ProposedActions.Contains("status");unlock.IsChecked=e.ProposedActions.Contains("unlock");reset.IsChecked=e.ProposedActions.Contains("reset");}};
            Add("Add / update by OID",()=>{if(!loaded)return Task.CompletedTask;var actions=new List<string>();if(read.IsChecked==true)actions.Add("status");if(unlock.IsChecked==true)actions.Add("unlock");if(reset.IsChecked==true)actions.Add("reset");
                if(!Guid.TryParse(oid.Text,out var id)||id==Guid.Empty||!Guid.TryParse(tenant.Text,out var tid)||tid==Guid.Empty){status.Text="Valid tenant and OID required.";return Task.CompletedTask;}
                var item=new EngineerCandidate(tid.ToString("D"),id.ToString("D"),upn.Text,mapped.Text,reference.Text,actions);int i=candidates.FindIndex(x=>Guid.Parse(x.Oid)==id);if(i>=0)candidates[i]=item;else if(candidates.Count<256)candidates.Add(item);Refresh();return Task.CompletedTask;});
            Add("Remove selected candidate",()=>{if(loaded&&list.SelectedIndex>=0){candidates.RemoveAt(list.SelectedIndex);Refresh();}return Task.CompletedTask;});
            Add("Save encrypted proposal",async()=>{if(!loaded||plan is null||approval is null||approvalPath is null)return;
                if(MessageBox.Show(this,"Save inactive candidate proposal only? Installed configuration will not change.","Confirm proposal",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.StageEngineers(plan,approval,approvalPath,candidates.ToArray()));});
            Add("Prepare encrypted read-only revision",async()=>{
                if(!loaded||plan is null||approval is null||approvalPath is null)return;
                if(MessageBox.Show(this,"Prepare only. Every listed engineer must have status only, a mapped SID and a reviewed member-reference GUID. No activation.","Confirm candidate",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.ReadOnlyRevision(plan,approval,approvalPath,"PREPARE",candidates.ToArray()));
            });
            Add("Publish separately approved read-only revision",async()=>{
                if(!loaded||plan is null||approval is null||approvalPath is null)return;
                var candidate=new Microsoft.Win32.OpenFileDialog{Title="Exact encrypted read-only candidate",Filter="Encrypted candidate (*.enc)|*.enc",CheckFileExists=true,Multiselect=false};
                if(candidate.ShowDialog(this)!=true)return;
                var evidence=new Microsoft.Win32.OpenFileDialog{Title="Independent scoped read-only approval",Filter="Approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
                if(evidence.ShowDialog(this)!=true)return;
                if(MessageBox.Show(this,"Publish the separately approved status-only revision for this exact installation? The next approved START can accept authorized local Teams traffic. No public tunnel or mutations.","Confirm publication",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.ReadOnlyRevision(plan,approval,approvalPath,"APPLY",candidatePath:candidate.FileName,approvalPath:evidence.FileName));loaded=false;
            });
            Add("Revoke published read-only revision",async()=>{
                if(!loaded||plan is null||approval is null||approvalPath is null)return;
                if(MessageBox.Show(this,"Revoke ALL active status operators, preserve prior revision and return to closed mode. Requires stopped/disabled service.","Confirm revocation",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.ReadOnlyRevision(plan,approval,approvalPath,"REVOKE"));loaded=false;
            });
        }
        else
        {
            Add("Provision approved manager query access (stopped/disabled)",async()=>{
                if(!loaded||plan is null||approval is null||approvalPath is null)return;
                string mapping=string.Join(Environment.NewLine,approval.Record.Snapshot.Grants.Keys.OrderBy(x=>x,StringComparer.Ordinal));
                if(MessageBox.Show(this,"Grant only SCM QUERY_STATUS to these exact current mapped SIDs, and QUERY_CONFIG/QUERY_STATUS to the dedicated NT SERVICE SID. No process, config-file or control permissions. Requires stopped/disabled service and independently approved effective access.\n\n"+mapping,"Confirm least-privilege SCM query ACL",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text=await Task.Run(()=>WindowsManagerRoleBootstrap.ProvisionManagerQuery(plan,approval,approvalPath));
            });
            foreach(string a in new[]{"START","STOP","RESTART"})
            Add(a,async()=>{if(!loaded||plan is null||approval is null||approvalPath is null)return;
                if(MessageBox.Show(this,"Execute "+a+" for the verified write-disabled service? Current separately approved read-only revision may be used; no mutation features enabled.","Confirm SCM control",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
                status.Text="Verified SCM action receipt: "+await Task.Run(()=>WindowsManagerRoleBootstrap.ControlService(plan,approval,approvalPath,a));});
        }
        panel.Children.Add(status);Content=new ScrollViewer{Content=panel,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};
        Closing+=(_,e)=>{if(busy)e.Cancel=true;};
    }
    private void Field(string label,TextBox b){panel.Children.Add(new Label{Content=label,Target=b});panel.Children.Add(b);}
    private void Add(string label,Func<Task> action)
    {
        var button=new Button{Content=label,Margin=new Thickness(0,5,0,0)};panel.Children.Add(button);
        button.Click+=async (_,_)=>{if(busy)return;busy=true;panel.IsEnabled=false;try{await action();}
            catch{status.Text="BLOCKED or uncertain: check current approvals, SCM, protected storage and audit. Do not retry blindly.";loaded=false;}
            finally{panel.IsEnabled=true;busy=false;}};
    }
    private void Refresh(){list.ItemsSource=null;list.ItemsSource=candidates.Select(x=>x.Upn+" — "+x.Oid+" (review roster)").ToArray();}
    private async Task Review(bool engineers)
    {
        loaded=false;var selected=ServiceRegistrationPlan.Create(LocalPreflight.Layout(),account.Text,sid.Text,hash.Text);
        var expected=await Task.Run(()=>engineers?WindowsManagerRoleBootstrap.Review(selected):WindowsEmergencyDisable.Review(selected));
        var dialog=new Microsoft.Win32.OpenFileDialog{Filter="Local installation approval (*.json)|*.json",CheckFileExists=true,Multiselect=false};
        if(dialog.ShowDialog(this)!=true)return;
        if(MessageBox.Show(this,"Confirm independently reviewed current installation and role evidence for this exact host. No activation approval is granted.","Review evidence",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        plan=selected;approval=expected;approvalPath=dialog.FileName;
        if(engineers){var rows=await Task.Run(()=>WindowsManagerRoleBootstrap.ReadEngineers(selected,expected,dialog.FileName));candidates.Clear();candidates.AddRange(rows);Refresh();}
        loaded=true;status.Text="Review loaded. Current authorization will be rechecked at execution.";
    }
}
