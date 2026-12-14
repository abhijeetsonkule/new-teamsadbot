using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Management;

// Separate protected record, NOT a configuration schema change or active
// role authority. A matching durable activation receipt is still required.
[SupportedOSPlatform("windows")]
public sealed class LocalManagerRoleRecord
{
    public const int MaximumPlaintext=16384,MaximumEnvelope=65536;
    public LocalManagerRoleSnapshot Snapshot {get;}
    public string ActorSid {get;}
    public Guid ApprovalReference {get;}
    public LocalManagerRoleRecord(LocalManagerRoleSnapshot snapshot,string actorSid,Guid approvalReference)
    {
        Snapshot=snapshot??throw new ArgumentNullException(nameof(snapshot));
        ActorSid=LocalManagerPipePolicy.Account(actorSid).Value;
        if(ActorSid==Snapshot.ServiceSid||approvalReference==Guid.Empty)
            throw new ArgumentException("LOCAL_ROLE_RECORD_APPROVAL_INVALID");
        ApprovalReference=approvalReference;
    }
    public bool SameAs(LocalManagerRoleRecord? other)=>other is not null&&
        ActorSid==other.ActorSid&&ApprovalReference==other.ApprovalReference&&Snapshot.SameAs(other.Snapshot);

    public byte[] Encode()
    {
        byte[] plain=JsonSerializer.SerializeToUtf8Bytes(new{version=1,serviceSid=Snapshot.ServiceSid,
            revision=Snapshot.Revision,actorSid=ActorSid,approvalReference=ApprovalReference.ToString("D"),
            grants=Snapshot.Grants.OrderBy(g=>g.Key,StringComparer.Ordinal).Select(g=>new{sid=g.Key,role=g.Value.ToString()})});
        try
        {
            if(plain.Length>MaximumPlaintext)throw new InvalidDataException("LOCAL_ROLE_RECORD_SIZE");
            byte[] encoded=ProtectedConfigurationEnvelope.EncryptLocalRoles(plain);
            if(encoded.Length>MaximumEnvelope){CryptographicOperations.ZeroMemory(encoded);throw new InvalidDataException("LOCAL_ROLE_RECORD_SIZE");}
            return encoded;
        }
        finally{CryptographicOperations.ZeroMemory(plain);}
    }

    public static LocalManagerRoleRecord Decode(ReadOnlySpan<byte> encoded,string expectedServiceSid)
    {
        if(encoded.IsEmpty||encoded.Length>MaximumEnvelope)throw new InvalidDataException("LOCAL_ROLE_RECORD_SIZE");
        byte[] plain=ProtectedConfigurationEnvelope.DecryptLocalRoles(encoded);
        try{return Parse(plain,expectedServiceSid);}
        finally{CryptographicOperations.ZeroMemory(plain);}
    }

    // Strict input shape even for authenticated local plaintext; no implicit
    // grants, numeric roles, unknown fields, duplicate properties or SID aliases.
    public static LocalManagerRoleRecord Parse(ReadOnlyMemory<byte> plain,string expectedServiceSid)
    {
        if(plain.IsEmpty||plain.Length>MaximumPlaintext)throw new InvalidDataException("LOCAL_ROLE_RECORD_SIZE");
        using var doc=JsonDocument.Parse(plain,new JsonDocumentOptions{MaxDepth=5});
        var root=doc.RootElement;
        Shape(root,"version","serviceSid","revision","actorSid","approvalReference","grants");
        if(root.GetProperty("version").GetInt32()!=1||root.GetProperty("serviceSid").GetString()!=expectedServiceSid||
            !Guid.TryParseExact(root.GetProperty("approvalReference").GetString(),"D",out var approval)||approval==Guid.Empty)
            throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID");
        var grants=root.GetProperty("grants");
        if(grants.ValueKind!=JsonValueKind.Array||grants.GetArrayLength()>32)throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID");
        var list=new List<LocalManagerGrant>();
        foreach(var grant in grants.EnumerateArray())
        {
            Shape(grant,"sid","role");
            string sid=grant.GetProperty("sid").GetString()??throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID");
            var role=grant.GetProperty("role").GetString() switch
            {
                "Viewer"=>LocalManagerRole.Viewer,
                "Administrator"=>LocalManagerRole.Administrator,
                _=>throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID")
            };
            list.Add(new(sid,role));
        }
        var snapshot=new LocalManagerRoleSnapshot(expectedServiceSid,root.GetProperty("revision").GetInt64(),list);
        return new(snapshot,root.GetProperty("actorSid").GetString()??throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID"),approval);
    }
    private static void Shape(JsonElement element,params string[] expected)
    {
        if(element.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID");
        var remaining=new HashSet<string>(expected,StringComparer.Ordinal);
        foreach(var p in element.EnumerateObject())
            if(!remaining.Remove(p.Name))throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID");
        if(remaining.Count!=0)throw new InvalidDataException("LOCAL_ROLE_RECORD_INVALID");
    }
}
