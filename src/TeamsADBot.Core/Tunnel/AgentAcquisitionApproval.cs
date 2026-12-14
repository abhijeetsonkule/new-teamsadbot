using System.Globalization;
using System.Text.Json;

namespace TeamsADBot.Core.Tunnel;

// Explicit local evidence for one approved release. The installation ID binds
// the separately reviewed host/configuration scope. No hash derived from a
// newly downloaded archive is accepted as approval.
public sealed record AgentAcquisitionApproval(Guid ApprovalId,Guid InstallationId,Guid ProvenanceReference,
    Guid TermsReference,Guid EndpointProtectionReference,string Host,DateTimeOffset IssuedUtc,DateTimeOffset ExpiresUtc,
    AgentRelease Release,bool AllowUnsigned)
{
    public static AgentAcquisitionApproval Parse(ReadOnlyMemory<byte> bytes,string host,Guid installation,
        string version,string sha256,DateTimeOffset now)
    {
        if(bytes.IsEmpty||bytes.Length>16384)throw new InvalidDataException("AGENT_APPROVAL_SIZE");
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=4});
        var root=doc.RootElement;
        var fields=new HashSet<string>(new[]{"version","approvalId","installationId","provenanceReference","termsReference",
            "endpointProtectionReference","host","issuedUtc","expiresUtc","downloadUri","agentVersion","archiveSha256","exeSha256","allowUnsigned"},StringComparer.Ordinal);
        if(root.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("AGENT_APPROVAL_SHAPE");
        foreach(var prop in root.EnumerateObject())
            if(!fields.Remove(prop.Name))throw new InvalidDataException("AGENT_APPROVAL_SHAPE");
        if(fields.Count!=0||root.GetProperty("version").GetInt32()!=1)throw new InvalidDataException("AGENT_APPROVAL_SHAPE");
        string Get(string k)=>root.GetProperty(k).GetString()??throw new InvalidDataException("AGENT_APPROVAL_FIELD");
        Guid Ref(string k)=>Guid.TryParseExact(Get(k),"D",out var id)&&id!=Guid.Empty?id:throw new InvalidDataException("AGENT_APPROVAL_REF");
        DateTimeOffset Time(string k)=>DateTimeOffset.TryParseExact(Get(k),"O",CultureInfo.InvariantCulture,DateTimeStyles.None,out var t)&&
            t.Offset==TimeSpan.Zero?t:throw new InvalidDataException("AGENT_APPROVAL_TIME");
        var issued=Time("issuedUtc");var expires=Time("expiresUtc");
        var release=new AgentRelease(new Uri(Get("downloadUri"),UriKind.Absolute),Get("agentVersion"),Get("archiveSha256"),Get("exeSha256"),true);
        var result=new AgentAcquisitionApproval(Ref("approvalId"),Ref("installationId"),Ref("provenanceReference"),Ref("termsReference"),
            Ref("endpointProtectionReference"),Get("host"),issued,expires,release,root.GetProperty("allowUnsigned").GetBoolean());
        if(!result.Current(host,installation,version,sha256,now))throw new UnauthorizedAccessException("AGENT_APPROVAL_SCOPE");
        return result;
    }
    public bool Current(string host,Guid installation,string version,string sha256,DateTimeOffset now)=>
        Host==host&&installation!=Guid.Empty&&InstallationId==installation&&Release.IsValid&&Release.Version==version&&
        string.Equals(Release.ExeSha256,sha256,StringComparison.OrdinalIgnoreCase)&&IssuedUtc<=now&&now<ExpiresUtc&&
        ExpiresUtc>IssuedUtc&&ExpiresUtc-IssuedUtc<=TimeSpan.FromHours(1);
}
