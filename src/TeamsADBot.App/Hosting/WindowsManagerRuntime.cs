using System.IO;
using System.Runtime.Versioning;
using TeamsADBot.App.Setup;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Hosting;

// The existing approved, read-only protocol is now hosted by the installed
// write-disabled service. Missing/revoked role approval means no listener.
// This worker never exposes an HTTP endpoint, starts ngrok or enables AD.
[SupportedOSPlatform("windows")]
internal static class WindowsManagerRuntime
{
    internal static async Task RunAsync(InstallLayoutPlan layout,CancellationToken stop,LocalUnlockManagerCommands? unlock=null)
    {
        while(!stop.IsCancellationRequested)
        {
            try
            {
                var plan=WindowsLocalRoleApproval.ReadServicePlan(layout);
                if(plan is not null)
                {
                    var approval=WindowsLocalRoleApproval.Read(plan);
                    if(approval is not null)
                    {
                        bool Current()=>!stop.IsCancellationRequested&&approval.SameAs(WindowsLocalRoleApproval.Read(plan));
                        using var proof=WindowsInstalledServiceProof.Open(plan,Current);
                        bool Ownership()=>Current()&&proof.Verify((uint)Environment.ProcessId);
                        var dirs=new InstallDirectoryAcl(plan.AccountSid);
                        // Scope of the independently reviewed effective-parent
                        // reference plus current structural directory checks.
                        // Not an effective-rights calculation.
                        bool Parent(string root)=>root==layout.DataRoot&&Current()&&
                            dirs.VerifyDirectory(root,InstallDirectoryAccess.ServiceRead);
                        while(Ownership())
                        {
                            try
                            {
                                await WindowsLocalRoleApproval.ServeOverviewAsync(plan,Ownership,Parent,()=>
                                    new LocalManagerOverview(LocalPreflight.ReadServiceState(),DateTimeOffset.UtcNow),stop,unlock)
                                    .ConfigureAwait(false);
                            }
                            catch(OperationCanceledException) when(!stop.IsCancellationRequested)
                            { /* five-second idle/read deadline: release the one-shot pipe */ }
                            catch(Exception ex) when(ex is not OutOfMemoryException and not OperationCanceledException)
                            {
                                // Invalid/revoked requests, unavailable policy and
                                // pipe collisions close the pipe. No raw logging.
                                await Task.Delay(TimeSpan.FromSeconds(2),stop).ConfigureAwait(false);
                            }
                        }
                    }
                }
            }
            catch(OperationCanceledException) when(stop.IsCancellationRequested){break;}
            catch(Exception ex) when(ex is not OutOfMemoryException){/* deny until evidence is available */}
            try{await Task.Delay(TimeSpan.FromSeconds(5),stop).ConfigureAwait(false);}
            catch(OperationCanceledException) when(stop.IsCancellationRequested){break;}
        }
    }
}
