using System.Windows;
using System.Windows.Controls;
using TeamsADBot.Core;

namespace TeamsADBot.App.Setup;

internal sealed class FoundationWindow : Window
{
    public FoundationWindow()
    {
        Title = "TeamsADBot — P0 foundation (not installed)";
        Width = 620; Height = 360; MinWidth = 450; MinHeight = 300;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        var panel = new StackPanel { Margin = new Thickness(28) };
        panel.Children.Add(new TextBlock { Text = "Teams AD Bot", FontSize = 28, FontWeight = FontWeights.SemiBold });
        panel.Children.Add(new TextBlock { Text = "Development fixture only. Live AD, Teams, ngrok and writes are unavailable.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 18) });
        var result = new TextBlock { Text = "No test executed.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0) };
        var button = new Button { Content = "Run local synthetic status and SQLite smoke", Padding = new Thickness(12), HorizontalAlignment = HorizontalAlignment.Left };
        button.Click += (_, _) =>
        {
            try
            {
                var fixture = FixtureProbe.Read();
                var sqlite = FixtureProbe.SqliteNativeSmoke();
                result.Text = $"{fixture.Source}\nUser: {fixture.Username}; enabled: {fixture.Enabled}; locked: {fixture.Locked}\nSQLite in-memory smoke: {(sqlite ? "PASS" : "FAIL")}";
            }
            catch { result.Text = "Fixture smoke failed. No live operation attempted."; }
        };
        panel.Children.Add(button); panel.Children.Add(result);
        Content = panel;
    }
}
