using System.IO;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Setup;

// Windows Authenticode generic verification, no UI. Exact independently
// approved hash remains mandatory even for a valid signature. Unsigned is
// accepted only if the PE has no certificate table AND explicit approval
// covers trusted acquisition without a publisher signature.
[SupportedOSPlatform("windows")]
internal static class WindowsAgentTrust
{
    internal static bool Verify(string path,AgentAcquisitionApproval approval)
    {
        try
        {
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <2 or >AgentAcquisition.MaxExecutable||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(file),Convert.FromHexString(approval.Release.ExeSha256)))return false;
            file.Position=0;
            using var pe=new PEReader(file,PEStreamOptions.LeaveOpen);
            if(pe.PEHeaders.CoffHeader.Machine!=Machine.Amd64||pe.PEHeaders.PEHeader is not {Magic:PEMagic.PE32Plus} header)return false;
            bool unsigned=header.CertificateTableDirectory.Size==0&&header.CertificateTableDirectory.RelativeVirtualAddress==0;
            var info=new FileInfoNative{Size=(uint)Marshal.SizeOf<FileInfoNative>(),Path=Marshal.StringToCoTaskMemUni(path),
                Handle=file.SafeFileHandle.DangerousGetHandle()};
            IntPtr native=IntPtr.Zero;
            try
            {
                native=Marshal.AllocHGlobal(Marshal.SizeOf<FileInfoNative>());Marshal.StructureToPtr(info,native,false);
                var action=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                var data=new TrustData{Size=(uint)Marshal.SizeOf<TrustData>(),UI=2,Revocation=1,Choice=1,
                    File=native,StateAction=1,ProviderFlags=0x80|0x1000};
                int result;
                try{result=WinVerifyTrust(new IntPtr(-1),ref action,ref data);}
                finally{data.StateAction=2;WinVerifyTrust(new IntPtr(-1),ref action,ref data);}
                return result==0||unsigned&&approval.AllowUnsigned&&unchecked((uint)result)==0x800B0100u;
            }
            finally{if(native!=IntPtr.Zero)Marshal.FreeHGlobal(native);Marshal.FreeCoTaskMem(info.Path);}
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoNative{public uint Size;public IntPtr Path,Handle,KnownSubject;}
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;public IntPtr Policy,Client;public uint UI,Revocation,Choice;
        public IntPtr File;public uint StateAction;public IntPtr State,Url;public uint ProviderFlags,UIContext;public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll",ExactSpelling=true)]
    private static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);
}
