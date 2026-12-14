using System.Globalization;
using System.Runtime.Versioning;
using System.Text.Json;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Management;

// Local administrator-owned evidence, not an external signature or a G01-G12
// approval. The administrator must review the referenced evidence independently.
// The role mapping is exact, not inferred from Windows group membership.
[SupportedOSPlatform("windows")]
public sealed class LocalRoleApproval
{
    public const int MaximumBytes=32768;
    public Guid InstallationReference {get;}
    public Guid EffectiveParentsReference {get;}
    public DateTimeOffset IssuedUtc {get;}
    public DateTimeOffset ExpiresUtc {get;}
    public LocalManagerRoleRecord Record {get;}
    private LocalRoleApproval(Guid installation,Guid parents,DateTimeOffset issued,DateTimeOffset expires,LocalManagerRoleRecord record)
    {InstallationReference=installation;EffectiveParentsReference=parents;IssuedUtc=issued;ExpiresUtc=expires;Record=record;}

    public static LocalRoleApproval Parse(ReadOnlyMemory<byte> bytes,ServiceRegistrationPlan plan,string host,DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if(bytes.IsEmpty||bytes.Length>MaximumBytes)throw new InvalidDataException("LOCAL_ROLE_APPROVAL_SIZE");
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=8});
        var root=doc.RootElement;
        Shape(root,"version","host","programRoot","dataRoot","account","serviceSid","artifactSha256",
            "installationReference","effectiveParentsReference","issuedUtc","expiresUtc","record");
        if(root.GetProperty("version").GetInt32()!=1||string.IsNullOrWhiteSpace(host)||
            root.GetProperty("host").GetString()!=host||
            root.GetProperty("programRoot").GetString()!=plan.Layout.ProgramRoot||
            root.GetProperty("dataRoot").GetString()!=plan.Layout.DataRoot||
            root.GetProperty("account").GetString()!=plan.Account||
            root.GetProperty("serviceSid").GetString()!=plan.AccountSid||
            root.GetProperty("artifactSha256").GetString()!=plan.ExecutableSha256.ToUpperInvariant())
            throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_SCOPE");
        var issued=Utc(root.GetProperty("issuedUtc"));var expires=Utc(root.GetProperty("expiresUtc"));
        if(issued>now||expires<=now||expires<=issued)throw new UnauthorizedAccessException("LOCAL_ROLE_APPROVAL_EXPIRED");
        var installation=Reference(root.GetProperty("installationReference"));
        var parents=Reference(root.GetProperty("effectiveParentsReference"));
        var roleBytes=System.Text.Encoding.UTF8.GetBytes(root.GetProperty("record").GetRawText());
        try
        {
            var record=LocalManagerRoleRecord.Parse(roleBytes,plan.AccountSid);
            if(record.Snapshot.Revision!=1||!record.Snapshot.Grants.Values.Contains(LocalManagerRole.Administrator))
                throw new InvalidDataException("LOCAL_ROLE_APPROVAL_INITIAL_REQUIRED");
            return new(installation,parents,issued,expires,record);
        }
        finally{System.Security.Cryptography.CryptographicOperations.ZeroMemory(roleBytes);}
    }
    public bool Matches(LocalManagerRoleRecord record,DateTimeOffset now)=>
        IssuedUtc<=now&&now<ExpiresUtc&&Record.SameAs(record);
    // Compare the entire reviewed approval, not merely role names or a GUID.
    public bool SameAs(LocalRoleApproval? other)=>other is not null&&
        InstallationReference==other.InstallationReference&&EffectiveParentsReference==other.EffectiveParentsReference&&
        IssuedUtc==other.IssuedUtc&&ExpiresUtc==other.ExpiresUtc&&Record.SameAs(other.Record);
    public bool MatchesInstallation(Guid installation,Guid effectiveParents)=>
        installation!=Guid.Empty&&effectiveParents!=Guid.Empty&&
        InstallationReference==installation&&EffectiveParentsReference==effectiveParents;

    private static Guid Reference(JsonElement element)=>
        Guid.TryParseExact(element.GetString(),"D",out var id)&&id!=Guid.Empty?id:
            throw new InvalidDataException("LOCAL_ROLE_APPROVAL_REFERENCE");
    private static DateTimeOffset Utc(JsonElement element)
    {
        if(!DateTimeOffset.TryParseExact(element.GetString(),"O",CultureInfo.InvariantCulture,
            DateTimeStyles.None,out var date)||date.Offset!=TimeSpan.Zero)
            throw new InvalidDataException("LOCAL_ROLE_APPROVAL_TIME");
        return date;
    }
    private static void Shape(JsonElement element,params string[] expected)
    {
        if(element.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("LOCAL_ROLE_APPROVAL_INVALID");
        var fields=new HashSet<string>(expected,StringComparer.Ordinal);
        foreach(var field in element.EnumerateObject())
            if(!fields.Remove(field.Name))throw new InvalidDataException("LOCAL_ROLE_APPROVAL_INVALID");
        if(fields.Count!=0)throw new InvalidDataException("LOCAL_ROLE_APPROVAL_INVALID");
    }
}
