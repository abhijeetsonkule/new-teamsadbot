using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class EmergencyWriteLatchTests:IDisposable
{
    private sealed class Paths(bool approved):IProtectedPathVerifier
    {public bool IsApproved(string path,bool directory)=>approved;}
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-emergency-"+Guid.NewGuid().ToString("N"));
    private string Marker=>Path.Combine(folder,"emergency-write-stop");
    private EmergencyWriteLatch Latch(bool approved=true)=>new(folder,new Paths(approved));
    public EmergencyWriteLatchTests()=>System.IO.Directory.CreateDirectory(folder);
    [Fact]
    public void ExplicitStopPersistsAcrossInstancesAndDoesNotClear()
    {
        File.WriteAllBytes(Marker,[0]);
        var service=Latch();Assert.False(service.IsStopped());
        var manager=Latch();manager.RequestStop(()=>true);
        Assert.Equal(new byte[]{1},File.ReadAllBytes(Marker));
        Assert.True(service.IsStopped());Assert.True(Latch().IsStopped());
        File.WriteAllBytes(Marker,[0]); // external tamper does not clear observed in-memory stop
        Assert.True(service.IsStopped());Assert.True(manager.IsStopped());
    }
    [Fact]
    public void UnauthorizedStopDoesNotModifyState()
    {
        File.WriteAllBytes(Marker,[0]);var latch=Latch();
        Assert.Throws<UnauthorizedAccessException>(()=>latch.RequestStop(()=>false));
        Assert.Equal(new byte[]{0},File.ReadAllBytes(Marker));Assert.False(latch.IsStopped());
    }
    [Fact]
    public void MissingMarkerBlocksAndIsNeverCreatedByStop()
    {
        var latch=Latch();Assert.True(latch.IsStopped());
        Assert.ThrowsAny<IOException>(()=>latch.RequestStop(()=>true));
        Assert.False(File.Exists(Marker));
        File.WriteAllBytes(Marker,[0]);Assert.True(latch.IsStopped());
    }
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(255)]
    public void NonzeroOrCorruptMarkerBlocks(int value)
    {File.WriteAllBytes(Marker,[(byte)value]);Assert.True(Latch().IsStopped());}
    [Fact]
    public void UnapprovedPathOrMalformedLengthBlocks()
    {
        File.WriteAllBytes(Marker,[0]);Assert.True(Latch(false).IsStopped());
        File.WriteAllBytes(Marker,[0,0]);Assert.True(Latch().IsStopped());
    }
    [Fact]
    public void UnconfirmedStopWriteLatchesLocallyWithoutClaimingDurability()
    {
        File.WriteAllBytes(Marker,[0]);var latch=Latch();
        using(var locked=new FileStream(Marker,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
            Assert.ThrowsAny<IOException>(()=>latch.RequestStop(()=>true));
        Assert.True(latch.IsStopped());Assert.False(Latch().IsStopped());
    }
    [Fact]
    public void EmergencyStopOverridesBothMutationApprovalsButNotStatus()
    {
        File.WriteAllBytes(Marker,[1]);var latch=Latch();
        var evidence=new ActivationEvidence(true,true,true,true,true,true,true,true,true,true,true,true,false);
        var effective=EffectiveFeatures.Evaluate(new(true,true,true),evidence,latch);
        Assert.True(effective.Status);Assert.False(effective.Unlock);Assert.False(effective.Reset);
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
