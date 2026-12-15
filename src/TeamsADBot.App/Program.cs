using System.Windows;
using TeamsADBot.App.Hosting;
using TeamsADBot.App.Setup;

namespace TeamsADBot.App;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args is ["--service"])
            {
                // Foundation host only. No configuration, credentials, live AD or tunnel.
                return FoundationHost.RunAsync().GetAwaiter().GetResult();
            }
            if (args is ["--version"] or ["--help"])
            {
                MessageBox.Show("TeamsADBot 0.1.0 — Development build, not a release.\nNo live operations available.", "TeamsADBot");
                return 0;
            }
            if (args is ["--manager"] or ["--preflight"])
                return new Application().Run(new ManagerWindow());
            if (args is ["--repair"] or ["--uninstall"])
            {
                if(!WindowsManagerRoleBootstrap.IsElevated())
                {
                    MessageBox.Show("Run the independently approved external EXE copy as administrator. No changes made.","TeamsADBot");
                    return 2;
                }
                return new Application().Run(new LifecycleWindow(args[0]=="--repair"?"REPAIR":"UNINSTALL"));
            }
            if (args.Length != 0)
                return 2; // Pending maintenance modes are not simulated as successful.
            // A footprint is not proof of installation or ownership. Show
            // diagnostics rather than attempting first-run overwrite.
            Window window=LocalPreflight.HasInstallFootprint()?new ManagerWindow():new SetupWizardWindow();
            return new Application().Run(window);
        }
        catch
        {
            // No raw exception, secret or input logging.
            if (args.Length == 0)
                MessageBox.Show("Setup startup failed. No AD operation was attempted.", "TeamsADBot");
            return 1;
        }
    }
}
