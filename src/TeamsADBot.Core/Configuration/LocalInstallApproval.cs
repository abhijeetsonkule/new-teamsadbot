using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TeamsADBot.Core.Configuration;

// Local installation-only administrative record. Written external references
// must be verified by the approving administrator; no signature or G01-G12
// activation is inferred. Keep this record local and protected.
public sealed record InstallApprovalScope(string Host,string AdministratorSid,string ProgramRoot,string DataRoot,
    string Account,string AccountSid,string ArtifactSha256,string DraftSha256,string Mode)
{
    public static InstallApprovalScope Create(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,string host,string administratorSid)
    {
        FreshInstallConfiguration.Validate(draft,plan.AccountSid);
        return new(host,administratorSid,plan.Layout.ProgramRoot,plan.Layout.DataRoot,plan.Account,plan.AccountSid,
            plan.ExecutableSha256.ToUpperInvariant(),Convert.ToHexString(SHA256.HashData(draft.Span)),"AutoStartWriteDisabled");
    }
}
public sealed record LocalInstallApproval(int Version,Guid ApprovalId,DateTimeOffset IssuedUtc,DateTimeOffset ExpiresUtc,
    InstallApprovalScope Scope,Dictionary<string,Guid> References)
{
    public static IReadOnlyList<string> RequiredReferences {get;}=Array.AsReadOnly(new[]{
        "installation","release","dedicatedIdentity","effectiveParents","auditStorage","disabledConfiguration",
        "registration","serviceLogon","startupTrial","autoStart"});
    private static readonly JsonSerializerOptions Options=new()
    {
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,MaxDepth=8,WriteIndented=true
    };
    public static string Template(InstallApprovalScope scope,DateTimeOffset now)=>
        JsonSerializer.Serialize(new LocalInstallApproval(1,Guid.Empty,now,now.AddMinutes(30),scope,
            RequiredReferences.ToDictionary(x=>x,_=>Guid.Empty,StringComparer.Ordinal)),Options);
    public static LocalInstallApproval Parse(ReadOnlyMemory<byte> bytes,InstallApprovalScope expected,DateTimeOffset now)
    {
        if(bytes.IsEmpty||bytes.Length>16384)throw new InvalidDataException("INSTALL_APPROVAL_SIZE");
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=8});
        void Unique(JsonElement element)
        {
            if(element.ValueKind!=JsonValueKind.Object)return;
            var seen=new HashSet<string>(StringComparer.Ordinal);
            foreach(var p in element.EnumerateObject())
            {
                if(!seen.Add(p.Name))throw new InvalidDataException("INSTALL_APPROVAL_DUPLICATE");
                Unique(p.Value);
            }
        }
        Unique(doc.RootElement);
        var approval=JsonSerializer.Deserialize<LocalInstallApproval>(bytes.Span,Options)
            ??throw new InvalidDataException("INSTALL_APPROVAL_INVALID");
        if(!approval.Matches(expected,now))throw new UnauthorizedAccessException("INSTALL_APPROVAL_SCOPE_OR_TIME");
        return approval;
    }
    public bool Matches(InstallApprovalScope expected,DateTimeOffset now)=>
        Version==1&&ApprovalId!=Guid.Empty&&Scope==expected&&IssuedUtc.Offset==TimeSpan.Zero&&ExpiresUtc.Offset==TimeSpan.Zero&&
        IssuedUtc<=now&&now<ExpiresUtc&&ExpiresUtc-IssuedUtc<=TimeSpan.FromHours(1)&&
        References is not null&&References.Count==RequiredReferences.Count&&
        RequiredReferences.All(k=>References.TryGetValue(k,out Guid id)&&id!=Guid.Empty);
}
