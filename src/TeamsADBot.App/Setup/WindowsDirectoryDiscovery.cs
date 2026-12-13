using System.Net.Sockets;
using System.Runtime.InteropServices;
using TeamsADBot.App.Directory;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal static class WindowsDirectoryDiscovery
{
    private const uint DomainJoined=3;
    private const uint DirectoryServiceRequired=0x10,IpRequired=0x200,KdcRequired=0x400,
        WritableRequired=0x1000,ReturnDnsName=0x40000000;
    private const uint DcWritableFlag=0x100,DcKdcFlag=0x20;
    [StructLayout(LayoutKind.Sequential)]
    private struct DcInfo
    {
        public IntPtr Name,Address;
        public uint AddressType;
        public Guid DomainGuid;
        public IntPtr DomainName,ForestName;
        public uint Flags;
        public IntPtr DcSite,ClientSite;
    }
    [DllImport("Netapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    private static extern uint NetGetJoinInformation(string? server,out IntPtr name,out uint status);
    [DllImport("Netapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    private static extern uint DsGetDcNameW(string? computer,string? domain,IntPtr domainGuid,string? site,uint flags,out IntPtr info);
    [DllImport("Netapi32.dll",ExactSpelling=true)]
    private static extern uint NetApiBufferFree(IntPtr buffer);

    internal static SetupDirectoryCandidate? Discover()
    {
        IntPtr join=IntPtr.Zero,dc=IntPtr.Zero;
        try
        {
            if(NetGetJoinInformation(null,out join,out uint status)!=0||status!=DomainJoined)return null;
            // Null domain asks the local Windows locator for the joined domain;
            // no arbitrary external lookup or automatic runtime failover.
            if(DsGetDcNameW(null,null,IntPtr.Zero,null,DirectoryServiceRequired|IpRequired|KdcRequired|WritableRequired|ReturnDnsName,out dc)!=0||dc==IntPtr.Zero)return null;
            var info=Marshal.PtrToStructure<DcInfo>(dc);
            return SetupDirectoryCandidate.FromLocator(true,Marshal.PtrToStringUni(info.DomainName),
                Marshal.PtrToStringUni(info.Name),(info.Flags&DcWritableFlag)!=0,(info.Flags&DcKdcFlag)!=0);
        }
        finally{if(dc!=IntPtr.Zero)NetApiBufferFree(dc);if(join!=IntPtr.Zero)NetApiBufferFree(join);}
    }

    internal static async Task<SetupDirectoryProbe> ProbeAsync(SetupDirectoryCandidate selected)
    {
        if(SetupDirectoryCandidate.Create(selected.DomainFqdn,selected.DcFqdn)!=selected)
            return new(SetupProbeState.Failed,SetupProbeState.Pending);
        try
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var tcp=new TcpClient();
            await tcp.ConnectAsync(selected.DcFqdn,389,timeout.Token).ConfigureAwait(false);
        }
        catch{return new(SetupProbeState.Failed,SetupProbeState.Pending);}
        try
        {
            // Synchronous LDAP operation is bounded by the existing connection
            // and search timeout. No bind as service account, no modify.
            using var read=KerberosConnectionFactory.OpenPreliminaryWizardSession(selected);
            return new(SetupProbeState.Passed,SetupProbeState.Passed);
        }
        catch{return new(SetupProbeState.Passed,SetupProbeState.Failed);}
    }
}
