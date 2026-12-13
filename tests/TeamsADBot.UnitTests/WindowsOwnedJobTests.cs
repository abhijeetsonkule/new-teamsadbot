using System.Diagnostics;
using System.Runtime.Versioning;
using TeamsADBot.App.Tunnel;
using TeamsADBot.Core.Tunnel;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class WindowsOwnedJobTests
{
    // Harmless Windows PowerShell sleep fixture only; production launch has no
    // shell, and these commands never touch network, SCM, AD or ngrok.
    private static ProcessStartInfo Fixture(string script)
    {
        if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
        string exe=Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe");
        var spec=new ProcessStartInfo(exe){UseShellExecute=false,CreateNoWindow=true};
        foreach(string arg in new[]{"-NoProfile","-NonInteractive","-NoLogo","-Command",script})spec.ArgumentList.Add(arg);
        return spec;
    }
    [Fact]
    public async Task OwnedRootRequiresProbeAndTerminates()
    {
        bool healthy=false;
        await using var job=WindowsOwnedJob.Start(Fixture("Start-Sleep -Seconds 60"),_=>Task.FromResult(healthy));
        using var root=Process.GetProcessById((int)job.ProcessId);
        Assert.True(job.ActiveCount()>=1);
        Assert.Equal(TunnelObservation.Unhealthy,await job.ObserveAsync(default));
        healthy=true;Assert.Equal(TunnelObservation.Healthy,await job.ObserveAsync(default));
        await job.DisposeAsync();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await root.WaitForExitAsync(timeout.Token);
        Assert.True(job.CleanupVerified);
    }
    [Fact]
    public async Task DescendantIsOwnedAndCleanupDrainsEntireJob()
    {
        await using var job=WindowsOwnedJob.Start(Fixture(
            "Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList '-NoProfile -NonInteractive -Command Start-Sleep -Seconds 60'; Start-Sleep -Seconds 60"),
            _=>Task.FromResult(false));
        var timer=Stopwatch.StartNew();
        while(job.ActiveCount()<2&&timer.Elapsed<TimeSpan.FromSeconds(12))await Task.Delay(100);
        Assert.True(job.ActiveCount()>=2);
        await job.DisposeAsync();Assert.True(job.CleanupVerified);
    }
    [Fact]
    public void ShellLaunchRejected()
    {
        var spec=Fixture("Start-Sleep -Seconds 60");spec.UseShellExecute=true;
        Assert.Throws<InvalidOperationException>(()=>WindowsOwnedJob.Start(spec,_=>Task.FromResult(false)));
    }
    [Fact]
    public void WindowsArgumentQuotingHandlesSpacesQuotesAndTrailingSlash()
    {
        Assert.Equal("\"\"",WindowsOwnedJob.Quote(""));
        Assert.Equal("\"C:\\some folder\\\\\"",WindowsOwnedJob.Quote("C:\\some folder\\"));
        Assert.Equal("\"a\\\"b\"",WindowsOwnedJob.Quote("a\"b"));
    }
}
