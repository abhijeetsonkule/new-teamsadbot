using System.Globalization;
using System.Text.Json;

namespace TeamsADBot.Core.Tunnel;

// A separately approved, short-lived connectivity test of the CLOSED bot
// endpoint, not an authorization to accept Teams identities or AD operations.
// Each reference denotes independently reviewed local evidence, not a boolean
// inferred from passing unit tests. The protected native reader enforces scope.
public sealed record TunnelPilotApproval(Guid ApprovalId,Guid InstallationId,DateTimeOffset IssuedUtc,
    DateTimeOffset ExpiresUtc,Uri Origin,string AgentPath,AgentAcquisitionApproval Acquisition)
{
    public const int MaximumBytes=32768;
    public bool Current(DateTimeOffset now)=>IssuedUtc<=now&&now<ExpiresUtc&&
        Acquisition.Current(Acquisition.Host,InstallationId,Acquisition.Release.Version,Acquisition.Release.ExeSha256,now);

    public static TunnelPilotApproval Parse(ReadOnlyMemory<byte> bytes,string host,string serviceSid,Guid installation,
        string artifactHash,string configHash,string configuredOrigin,string configuredPath,string version,string agentHash,DateTimeOffset now)
    {
        if(bytes.IsEmpty||bytes.Length>MaximumBytes||installation==Guid.Empty)
            throw new InvalidDataException("TUNNEL_PILOT_SIZE");
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=6});
        var root=doc.RootElement;
        Shape(root,"version","mode","approvalId","installationId","host","serviceSid","artifactSha256","configEnvelopeSha256",
            "origin","agentPath","issuedUtc","expiresUtc","references","acquisition");
        string Get(string key)=>root.GetProperty(key).GetString()??throw new InvalidDataException("TUNNEL_PILOT_FIELD");
        if(root.GetProperty("version").GetInt32()!=1||Get("mode")!="CLOSED_ENDPOINT_TEST"||
            Get("host")!=host||Get("serviceSid")!=serviceSid||Ref(root.GetProperty("installationId"))!=installation||
            !Hash(artifactHash)||!Hash(configHash)||Get("artifactSha256")!=artifactHash||Get("configEnvelopeSha256")!=configHash||
            Get("origin")!=configuredOrigin||Get("agentPath")!=configuredPath||
            !Uri.TryCreate(configuredOrigin,UriKind.Absolute,out var origin)||!TunnelLaunchPolicy.IsAssignedOrigin(origin))
            throw new UnauthorizedAccessException("TUNNEL_PILOT_SCOPE");
        var references=root.GetProperty("references");
        Shape(references,"G01","G02","G03","G06","G07","G10","G11","G12","publisher","versionCheck","configCheck",
            "effectiveParents","inspection","quota","probe","jobOwnership");
        foreach(var item in references.EnumerateObject())_=Ref(item.Value);
        var issued=Time(root.GetProperty("issuedUtc"));var expires=Time(root.GetProperty("expiresUtc"));
        if(issued>now||expires<=now||expires<=issued||expires-issued>TimeSpan.FromHours(1))
            throw new UnauthorizedAccessException("TUNNEL_PILOT_EXPIRED");
        byte[] acquisition=System.Text.Encoding.UTF8.GetBytes(root.GetProperty("acquisition").GetRawText());
        var release=AgentAcquisitionApproval.Parse(acquisition,host,installation,version,agentHash,now);
        // This first connectivity-test path requires a signed agent. A reviewed
        // unsigned acquisition exception is not permission to execute here.
        if(release.AllowUnsigned||release.ExpiresUtc<expires)
            throw new UnauthorizedAccessException("TUNNEL_PILOT_RELEASE_SCOPE");
        return new(Ref(root.GetProperty("approvalId")),installation,issued,expires,origin,configuredPath,release);
    }
    private static bool Hash(string value)=>value.Length==64&&value.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static Guid Ref(JsonElement value)=>Guid.TryParseExact(value.GetString(),"D",out var id)&&id!=Guid.Empty?id:
        throw new InvalidDataException("TUNNEL_PILOT_REFERENCE");
    private static DateTimeOffset Time(JsonElement value)=>DateTimeOffset.TryParseExact(value.GetString(),"O",CultureInfo.InvariantCulture,
        DateTimeStyles.None,out var time)&&time.Offset==TimeSpan.Zero?time:throw new InvalidDataException("TUNNEL_PILOT_TIME");
    private static void Shape(JsonElement value,params string[] fields)
    {
        if(value.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("TUNNEL_PILOT_SHAPE");
        var remaining=new HashSet<string>(fields,StringComparer.Ordinal);
        foreach(var item in value.EnumerateObject())
            if(!remaining.Remove(item.Name))throw new InvalidDataException("TUNNEL_PILOT_SHAPE");
        if(remaining.Count!=0)throw new InvalidDataException("TUNNEL_PILOT_SHAPE");
    }
}
