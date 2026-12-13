using System.Buffers.Binary;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LocalManagerProtocolTests
{
    private const string Sid="S-1-5-21-1-2-3-1101";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static LocalManagerPeer Peer()=>new(Sid,false);
    private static LocalManagerRole? Viewer(string sid)=>sid==Sid?LocalManagerRole.Viewer:null;
    private static LocalManagerOverview Observe()=>new(ObservedServiceState.Stopped,Now);
    private static MemoryStream Request(byte method=1,byte reserved=0)
    {
        var stream=new MemoryStream();
        stream.Write("TAB1"u8);
        stream.Write([method,reserved,0,0]);
        stream.Position=0;return stream;
    }
    [Fact]
    public async Task ApprovedNonElevatedViewerReceivesOnlyFixedReadOnlyOverview()
    {
        using var stream=Request();
        await LocalManagerProtocol.ServeOverviewOnceAsync(stream,Peer,Viewer,Observe);
        var bytes=stream.ToArray();
        Assert.Equal(24,bytes.Length);
        Assert.True(bytes.AsSpan(8,4).SequenceEqual("TAR1"u8));
        Assert.Equal((byte)LocalManagerRole.Viewer,bytes[12]);
        Assert.Equal((byte)ObservedServiceState.Stopped,bytes[13]);
        Assert.Equal((byte)0,bytes[14]);Assert.Equal((byte)0,bytes[15]);
        Assert.Equal(Now.ToUnixTimeSeconds(),BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(16)));
    }
    [Theory]
    [InlineData(0,0)]
    [InlineData(2,0)]
    [InlineData(255,0)]
    [InlineData(1,1)]
    public async Task UnknownMethodOrReservedDataRejectedBeforeObservation(int method,int reserved)
    {
        using var stream=Request((byte)method,(byte)reserved);
        await Assert.ThrowsAsync<InvalidDataException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(stream,Peer,Viewer,
            ()=>throw new InvalidOperationException("must not observe")));
        Assert.Equal(8L,stream.Length);
    }
    [Fact]
    public async Task NoAuthenticatedPeerOrApprovedRoleMeansNoObservation()
    {
        using var first=Request();using var second=Request();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(first,()=>null,Viewer,
            ()=>throw new InvalidOperationException("must not observe")));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(second,Peer,_=>null,
            ()=>throw new InvalidOperationException("must not observe")));
        Assert.Equal(8L,first.Length);Assert.Equal(8L,second.Length);
    }
    [Fact]
    public async Task RevokedRoleOrChangedTokenWithholdsResponse()
    {
        using var first=Request();using var second=Request();
        int roleReads=0,peerReads=0;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(first,Peer,
            _=>++roleReads==1?LocalManagerRole.Viewer:null,Observe));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(second,
            ()=>new(Sid,++peerReads!=1),Viewer,Observe));
        Assert.Equal(8L,first.Length);Assert.Equal(8L,second.Length);
    }
    [Fact]
    public async Task TruncatedFrameCannotTriggerObservation()
    {
        using var stream=new MemoryStream("TAB1"u8.ToArray());
        await Assert.ThrowsAsync<EndOfStreamException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(stream,Peer,Viewer,
            ()=>throw new InvalidOperationException("must not observe")));
        Assert.Equal(4L,stream.Length);
    }
    [Fact]
    public async Task EvenApprovedAdministratorCannotInvokeControlMethod()
    {
        using var stream=Request(2);
        await Assert.ThrowsAsync<InvalidDataException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(stream,
            ()=>new(Sid,true),_=>LocalManagerRole.Administrator,Observe));
        Assert.Equal(8L,stream.Length);
    }
    [Fact]
    public async Task InvalidObservationCannotBecomeHealthResponse()
    {
        using var stream=Request();
        await Assert.ThrowsAsync<InvalidDataException>(()=>LocalManagerProtocol.ServeOverviewOnceAsync(stream,Peer,Viewer,
            ()=>new((ObservedServiceState)255,Now)));
        Assert.Equal(8L,stream.Length);
    }
}
