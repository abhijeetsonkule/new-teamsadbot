using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Peer-token adapter only, no listener, client or runtime registration.
// The future pipe server MUST enforce local-only native transport, exact
// approved ACL, first-instance ownership and bounded lifetime before calling.
[SupportedOSPlatform("windows")]
internal static class WindowsLocalManagerPeer
{
    internal static LocalManagerPeer? Capture(NamedPipeServerStream connectedPipe)
    {
        ArgumentNullException.ThrowIfNull(connectedPipe);
        if(!connectedPipe.IsConnected)return null;
        LocalManagerPeer? peer=null;
        try
        {
            connectedPipe.RunAsClient(()=>
            {
                // Require a real impersonated client token; never fall back
                // to service process identity if impersonation is unavailable.
                using var identity=WindowsIdentity.GetCurrent(true);
                if(identity is null||!identity.IsAuthenticated||
                    identity.ImpersonationLevel is not (TokenImpersonationLevel.Impersonation or TokenImpersonationLevel.Delegation)||
                    identity.User is not { } sid||!sid.IsAccountSid())return;
                peer=new(sid.Value,new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
            });
            return peer;
        }
        catch{return null;}
    }
}
