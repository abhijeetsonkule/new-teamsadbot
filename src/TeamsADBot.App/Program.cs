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
                MessageBox.Show("TeamsADBot 0.1.0 — P0 source foundation, not a release.\nNo live operations available.", "TeamsADBot");
                return 0;
            }
            if (args.Length != 0)
                return 2; // Pending maintenance modes are not simulated as successful.
            return new Application().Run(new FoundationWindow());
        }
        catch
        {
            // No raw exception, secret or input logging.
            if (args.Length == 0)
                MessageBox.Show("Foundation startup failed. No AD operation was attempted.", "TeamsADBot");
            return 1;
        }
    }
}
