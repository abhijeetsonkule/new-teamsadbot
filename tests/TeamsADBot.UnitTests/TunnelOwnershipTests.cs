using System.Security.Cryptography;
using System.Text;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Tunnel;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class TunnelOwnershipTests:IDisposable
{
    private sealed class FixturePaths(bool allowed):IProtectedPathVerifier
    {public bool IsApproved(string path,bool directory)=>allowed;}
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-ownership-"+Guid.NewGuid().ToString("N"));
    private static readonly Uri Origin=new("https://fixture.ngrok-free.app/");
    private static readonly byte[] Image=[0x4D,0x5A,0x11,0x22];
    private readonly IProtectedPathVerifier allow=new FixturePaths(true);
    private string Lease=>Path.Combine(folder,"tunnel.lease");
    private string Exe=>Path.Combine(folder,"ngrok.exe");
    private string Config=>Path.Combine(folder,"ngrok.yml");
    public TunnelOwnershipTests()=>System.IO.Directory.CreateDirectory(folder);
    private static AgentRelease Release()=>new(new Uri("https://bin.equinox.io/c/fixture/ngrok-v3-stable-windows-amd64.zip"),
        "3.39.12",new string('A',64),Convert.ToHexString(SHA256.HashData(Image)),true);
    private void WriteInputs()
    {File.WriteAllBytes(Exe,Image);File.WriteAllBytes(Config,Encoding.UTF8.GetBytes(TunnelLaunchPolicy.BuildConfig(Origin)));}
    [Fact]
    public void ExclusiveLeaseAndConfirmedCleanupPermitReacquisition()
    {
        File.WriteAllBytes(Lease,[0]);
        using(var first=TunnelOwnershipLease.Acquire(Lease,allow))
        {
            Assert.ThrowsAny<IOException>(()=>TunnelOwnershipLease.Acquire(Lease,allow));
            first.ConfirmClean();
        }
        Assert.Equal(new byte[]{0},File.ReadAllBytes(Lease));
        using var next=TunnelOwnershipLease.Acquire(Lease,allow);next.ConfirmClean();
    }
    [Fact]
    public void UnconfirmedCleanupPersistsAcrossLeaseInstances()
    {
        File.WriteAllBytes(Lease,[0]);
        using(TunnelOwnershipLease.Acquire(Lease,allow)){}
        Assert.Equal(new byte[]{1},File.ReadAllBytes(Lease));
        Assert.Throws<InvalidOperationException>(()=>TunnelOwnershipLease.Acquire(Lease,allow));
        Assert.Equal(new byte[]{1},File.ReadAllBytes(Lease));
    }
    [Fact]
    public void MissingOrUnapprovedLeaseNeverCreatesOrModifiesState()
    {
        Assert.ThrowsAny<IOException>(()=>TunnelOwnershipLease.Acquire(Lease,allow));
        Assert.False(File.Exists(Lease));
        File.WriteAllBytes(Lease,[0]);
        Assert.Throws<InvalidOperationException>(()=>TunnelOwnershipLease.Acquire(Lease,new FixturePaths(false)));
        Assert.Equal(new byte[]{0},File.ReadAllBytes(Lease));
    }
    [Theory]
    [InlineData(2)]
    [InlineData(255)]
    public void CorruptMarkerFailsClosed(int value)
    {
        File.WriteAllBytes(Lease,[(byte)value]);
        Assert.Throws<InvalidOperationException>(()=>TunnelOwnershipLease.Acquire(Lease,allow));
    }
    [Fact]
    public void ExactApprovedInputsAcceptedAndUnapprovedPathRejected()
    {
        WriteInputs();
        using(TunnelInputGuard.Open(Release(),Origin,Exe,Config,allow)){}
        Assert.Throws<InvalidOperationException>(()=>TunnelInputGuard.Open(Release(),Origin,Exe,Config,new FixturePaths(false)));
    }
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ChangedBinaryOrConfigurationRejected(bool binary)
    {
        WriteInputs();
        if(binary)File.WriteAllBytes(Exe,[0x4D,0x5A,3,4]);else File.AppendAllText(Config,"# modified\n");
        Assert.Throws<InvalidDataException>(()=>TunnelInputGuard.Open(Release(),Origin,Exe,Config,allow));
        // Failed validation releases both file handles.
        WriteInputs();
        using var guard=TunnelInputGuard.Open(Release(),Origin,Exe,Config,allow);
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
