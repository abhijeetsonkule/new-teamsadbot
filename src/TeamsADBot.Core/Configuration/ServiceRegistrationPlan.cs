namespace TeamsADBot.Core.Configuration;

// Evidence must come from a trusted elevated installer, never the GUI fields
// or a remote caller. None of these flags grants activation permission.
public sealed record ServiceRegistrationEvidence(bool ExclusiveInstaller,bool ArtifactVerified,
    bool DedicatedIdentityApproved,bool EffectiveAclVerified,bool AuditStorageVerified,
    bool DisabledConfigVerified,bool ServiceLogonApproved)
{
    public bool Ready=>ExclusiveInstaller&&ArtifactVerified&&DedicatedIdentityApproved&&EffectiveAclVerified&&
        AuditStorageVerified&&DisabledConfigVerified&&ServiceLogonApproved;
}

public sealed class ServiceRegistrationPlan
{
    public const string Name="TeamsADBot";
    public const uint OwnProcess=0x10,Disabled=4;
    public InstallLayoutPlan Layout {get;}
    public string Account {get;}
    public string AccountSid {get;}
    public string ExecutableSha256 {get;}
    public string BinaryCommand=>"\""+Layout.Executable+"\" --service";
    private ServiceRegistrationPlan(InstallLayoutPlan layout,string account,string sid,string hash)
    {Layout=layout;Account=account;AccountSid=sid;ExecutableSha256=hash;}
    public static ServiceRegistrationPlan Create(InstallLayoutPlan layout,string account,string sid,string sha256)
    {
        ArgumentNullException.ThrowIfNull(layout);
        if(account.Length is <3 or >256||account.Any(c=>char.IsWhiteSpace(c)||char.IsControl(c)||c=='"'||c=='/'||c==':')||
            account.EndsWith('$')||account.StartsWith('.')||account.StartsWith('\\')||
            !(account.Count(c=>c=='\\')==1&&account.Count(c=>c=='@')==0||
              account.Count(c=>c=='@')==1&&account.Count(c=>c=='\\')==0))
            throw new ArgumentException("SERVICE_ACCOUNT_INVALID");
        var parts=account.Split(['\\','@']);
        if(parts.Any(p=>p.Length==0)||parts[0].Equals("NT AUTHORITY",StringComparison.OrdinalIgnoreCase)||
            parts[0].Equals("BUILTIN",StringComparison.OrdinalIgnoreCase)||
            parts[0].Equals("NT SERVICE",StringComparison.OrdinalIgnoreCase)||
            parts[1].Equals("LocalSystem",StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("SERVICE_ACCOUNT_INVALID");
        string[] segments=sid.Split('-');
        if(segments.Length!=8||segments[0]!="S"||segments[1]!="1"||segments[2]!="5"||segments[3]!="21"||
            segments.Skip(4).Any(x=>!uint.TryParse(x,System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out _)))
            throw new ArgumentException("SERVICE_SID_INVALID");
        if(sha256.Length!=64||!sha256.All(Uri.IsHexDigit))throw new ArgumentException("SERVICE_ARTIFACT_HASH_INVALID");
        return new(layout,account,sid,sha256);
    }
    public bool Matches(uint serviceType,uint startType,string? binaryPath,string? resolvedSid)=>
        serviceType==OwnProcess&&startType==Disabled&&
        string.Equals(binaryPath,BinaryCommand,StringComparison.Ordinal)&&
        string.Equals(resolvedSid,AccountSid,StringComparison.Ordinal);
}
