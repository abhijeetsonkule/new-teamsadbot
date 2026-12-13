using System.Security.Cryptography;
using System.Text;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Tunnel;

// Keeps read-sharing handles open across validation and native process creation.
// On Windows this denies file write/delete by other ordinary handles. Protected
// parent ACLs and exclusive administrator maintenance are independent gates.
public sealed class TunnelInputGuard : IDisposable
{
    private readonly FileStream binary,config;
    private TunnelInputGuard(FileStream binary,FileStream config)
    {this.binary=binary;this.config=config;}

    public static TunnelInputGuard Open(AgentRelease release,Uri origin,string exe,string yaml,
        IProtectedPathVerifier verifier)
    {
        if(!release.IsValid||!TunnelLaunchPolicy.IsAssignedOrigin(origin)||Path.GetFileName(exe)!="ngrok.exe"||
            Path.GetFileName(yaml)!="ngrok.yml")
            throw new InvalidOperationException("TUNNEL_INPUT_NOT_APPROVED");
        TunnelProtectedPath.RequireFile(exe,verifier);TunnelProtectedPath.RequireFile(yaml,verifier);
        var image=new FileStream(exe,FileMode.Open,FileAccess.Read,FileShare.Read);
        FileStream? settings=null;
        try
        {
            if(image.Length is <2 or >AgentAcquisition.MaxExecutable||image.ReadByte()!=0x4D||image.ReadByte()!=0x5A)
                throw new InvalidDataException("TUNNEL_BINARY_INVALID");
            image.Position=0;
            if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(image),Convert.FromHexString(release.ExeSha256)))
                throw new InvalidDataException("TUNNEL_BINARY_INVALID");
            settings=new FileStream(yaml,FileMode.Open,FileAccess.Read,FileShare.Read);
            byte[] expected=Encoding.UTF8.GetBytes(TunnelLaunchPolicy.BuildConfig(origin));
            if(settings.Length!=expected.Length)throw new InvalidDataException("TUNNEL_CONFIG_INVALID");
            byte[] actual=new byte[expected.Length];settings.ReadExactly(actual);
            if(!actual.AsSpan().SequenceEqual(expected))throw new InvalidDataException("TUNNEL_CONFIG_INVALID");
            return new(image,settings);
        }
        catch{settings?.Dispose();image.Dispose();throw;}
    }
    public void Dispose(){try{config.Dispose();}finally{binary.Dispose();}}
}
