using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

// Only opened by the elevated manager. No approval file creation, credential
// disclosure, automatic activation, or production-enable/reset option.
internal sealed class UnlockActivationWindow:Window
{
    private readonly TextBox account=new(){MaxLength=256},sid=new(){MaxLength=184},hash=new(){MaxLength=64};
    private readonly Button run=new(){Content="Review approved unlock-only pilot",Padding=new Thickness(12,6,12,6)};
    private readonly TextBlock status=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
    private bool busy;
    internal UnlockActivationWindow(Window owner)
    {
        Owner=owner;Title="Review unlock-only pilot";Width=720;Height=570;WindowStartupLocation=WindowStartupLocation.CenterOwner;
        var panel=new StackPanel{Margin=new Thickness(20)};
        panel.Children.Add(new TextBlock{Text="Explicit unlock-only pilot",FontSize=22,FontWeight=FontWeights.SemiBold});
        panel.Children.Add(new TextBlock{Text="Requires current independently approved installation, read-only runtime, tunnel and designated-account unlock evidence (G05 and G12 independently reviewed). No approvals are created here. Password reset stays disabled. A failed or uncertain activation requires STOP recovery; no automatic retry.",TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,12)});
        void Field(string label,TextBox box){panel.Children.Add(new Label{Content=label,Target=box});panel.Children.Add(box);}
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
            status.Text="Verifying protected approval scope and historical tunnel receipt; not yet activated.";
            var reviewed=await Task.Run(()=>WindowsUnlockAdminReview.Read(plan));
            var r=reviewed.Summary;
            string details=$"Approval {r.ApprovalId:D}\nRevision {r.Revision}; expires UTC {r.ExpiresUtc:O}\n"+
                $"Installation {r.InstallationId:D}\nTenant {r.TenantId:D}\nDC {r.DcFqdn}\n"+
                $"Approved unlock operators: {r.OperatorCount}; designated targets: {r.TargetCount}\n"+
                $"Unlock approval SHA-256: {r.ApprovalSha256}\nRuntime SHA-256: {r.RuntimePackageSha256}\n"+
                $"Tunnel approval {r.TunnelApprovalId:D}\nTunnel SHA-256: {r.TunnelApprovalSha256}";
            status.Text=details;
            if(MessageBox.Show(this,details+"\n\nConfirm that all applicable gates, exact designated identities and independent delegation/negative-rights/lab evidence were reviewed, and request this one unlock-only activation? Reset stays OFF. No retries or auto-enable on restart.",
                "Confirm independently approved unlock-only pilot",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)
            {status.Text="Cancelled; no activation attempted.";return;}
            status.Text="Requesting local service challenge and durable activation acknowledgement...";
            var result=await Task.Run(()=>reviewed.ExecuteAsync(CancellationToken.None));
            status.Text=result.Acknowledged?"Exact service acknowledgement received at "+DateTimeOffset.UtcNow.ToString("O")+
                ". Unlock-only pilot acknowledged at that instant; current health may change. Reset OFF.":
                result.StopConfirmed?"Activation not acknowledged. STOP marker confirmed; verify service recovery before further action.":
                result.RecoveryRequired?"RECOVERY REQUIRED: STOP not confirmed. Use authorized emergency disable and escalate; do not assume writes are disabled.":
                "Activation not acknowledged; no success claimed. Verify current protected scope, service and STOP before further action.";
        }
        catch{status.Text="Activation not confirmed. Protected scope, service identity or local approval could not be verified. Review local evidence and use emergency disable if state is uncertain.";}
        finally{busy=false;run.IsEnabled=true;account.IsEnabled=true;sid.IsEnabled=true;hash.IsEnabled=true;}
    }
}
