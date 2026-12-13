using System.Net;

namespace TeamsADBot.Core.Configuration;

// Candidates, never approvals. No implicit failover, IP literal, or
// cross-domain DC selection. Only exact DNS-style FQDNs are accepted.
public sealed record SetupDirectoryCandidate(string DomainFqdn,string DcFqdn,string BaseDn)
{
    public static SetupDirectoryCandidate? Create(string? domain,string? dc)
    {
        if(!Dns(domain)||!Dns(dc)||!dc!.EndsWith("."+domain,StringComparison.OrdinalIgnoreCase))return null;
        string normalized=domain!.ToLowerInvariant();
        return new(normalized,dc.ToLowerInvariant(),string.Join(",",normalized.Split('.').Select(x=>"DC="+x)));
    }
    public static SetupDirectoryCandidate? FromLocator(bool domainJoined,string? domain,string? uncDc,bool writable,bool kdc)
    {
        if(!domainJoined||!writable||!kdc||uncDc is null||!uncDc.StartsWith(@"\\",StringComparison.Ordinal))return null;
        return Create(domain,uncDc[2..]);
    }
    public bool MatchesBaseDn(string? dn)=>string.Equals(BaseDn,dn,StringComparison.OrdinalIgnoreCase);
    private static bool Dns(string? value)=>value is {Length:>0 and <=253}&&
        value.Contains('.')&&!value.EndsWith('.')&&!IPAddress.TryParse(value,out _)&&
        Uri.CheckHostName(value)==UriHostNameType.Dns&&
        value.Split('.').All(x=>x.Length is >0 and <=63&&x[0]!='-'&&x[^1]!='-'&&x.All(c=>char.IsAsciiLetterOrDigit(c)||c=='-'));
}
public enum SetupProbeState { Pending, Passed, Failed }
public sealed record SetupDirectoryProbe(SetupProbeState Tcp389,SetupProbeState KerberosRootDse)
{
    // Preliminary results deliberately cannot grant production approval.
    public bool ServiceContextVerified=>false;
}
