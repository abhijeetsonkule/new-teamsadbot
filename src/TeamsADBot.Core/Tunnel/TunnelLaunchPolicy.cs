using System.Diagnostics;

namespace TeamsADBot.Core.Tunnel;

// Separate local/provider approvals; a live process requires additional
// Job Object ownership, config-check, ACL and service-host readiness evidence.
public sealed record TunnelLaunchEvidence(bool HostReady,bool ProviderApproved,bool InspectionSettingsApproved,
    bool BinaryPublisherVerified,bool VersionVerified,bool ConfigSyntaxVerified,bool ProtectedPathsVerified,
    bool OwnedProcessLifetimeVerified)
{
    public bool Ready=>HostReady&&ProviderApproved&&InspectionSettingsApproved&&BinaryPublisherVerified&&
        VersionVerified&&ConfigSyntaxVerified&&ProtectedPathsVerified&&OwnedProcessLifetimeVerified;
}
public static class TunnelLaunchPolicy
{
    public static bool IsAssignedOrigin(Uri? origin)=>origin is {IsAbsoluteUri:true}&&origin.Scheme=="https"&&
        origin.IsDefaultPort&&origin.UserInfo.Length==0&&origin.Query.Length==0&&origin.Fragment.Length==0&&
        origin.AbsolutePath=="/"&&origin.HostNameType==UriHostNameType.Dns&&
        origin.Host.Split('.').All(s=>s.Length is >0 and <=63&&s[0]!='-'&&s[^1]!='-'&&s.All(c=>char.IsAsciiLetterOrDigit(c)||c=='-'))&&
        origin.Host.EndsWith(".ngrok-free.app",StringComparison.OrdinalIgnoreCase);

    // Candidate v2 config for the pinned v3 agent (vendor documents inspect
    // per tunnel in v2); actual pinned binary config-check is mandatory.
    // No secret or operator data in the generated config.
    public static string BuildConfig(Uri origin)
    {
        if(!IsAssignedOrigin(origin))throw new InvalidOperationException("TUNNEL_ORIGIN_INVALID");
        return "version: \"2\"\nweb_addr: false\nupdate_check: false\nremote_management: false\nconsole_ui: false\nlog: false\n"+
            "tunnels:\n  teams:\n    proto: http\n    addr: http://127.0.0.1:3978\n    domain: "+origin.Host+
            "\n    schemes: [https]\n    inspect: false\n";
    }

    // Merely produces a candidate launch spec; never starts a process.
    // The trusted supervisor must reverify evidence and binary/config
    // content/paths immediately before owned launch.
    public static ProcessStartInfo BuildLaunch(string exe,string config,string token,TunnelLaunchEvidence evidence)
    {
        if(!evidence.Ready||!Path.IsPathFullyQualified(exe)||!Path.IsPathFullyQualified(config)||
            Path.GetFileName(exe)!="ngrok.exe"||token.Length is <1 or >8192||token.Any(char.IsWhiteSpace)||token.Any(char.IsControl))
            throw new InvalidOperationException("TUNNEL_LAUNCH_NOT_APPROVED");
        var info=new ProcessStartInfo(exe){UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardOutput=true,RedirectStandardError=true};
        // No inherited ngrok environment configuration or tokens.
        foreach(string key in info.Environment.Keys.Where(k=>k.StartsWith("NGROK_",StringComparison.OrdinalIgnoreCase)).ToArray())
            info.Environment.Remove(key);
        info.Environment["NGROK_AUTHTOKEN"]=token;
        info.ArgumentList.Add("start");info.ArgumentList.Add("teams");info.ArgumentList.Add("--config");info.ArgumentList.Add(config);
        return info;
    }
    // Bounded restart delay; supervisor must separately stop after repeated
    // failures and prevent duplicate/orphan processes.
    public static TimeSpan RetryDelay(int consecutiveFailures,int jitterMilliseconds)
    {
        if(consecutiveFailures<1||jitterMilliseconds is <0 or >1000)throw new ArgumentOutOfRangeException();
        return TimeSpan.FromMilliseconds(Math.Min(60000,2000*Math.Pow(2,Math.Min(5,consecutiveFailures-1))+jitterMilliseconds));
    }
}
