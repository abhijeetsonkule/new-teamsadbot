using System.Buffers.Binary;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LocalManagerClientProtocolTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static LocalManagerRole? Approved()=>LocalManagerRole.Viewer;
    private static byte[] Response(long offset=0)
    {
        var bytes=new byte[LocalManagerProtocol.ResponseSize];
        "TAR1"u8.CopyTo(bytes);
        bytes[4]=(byte)LocalManagerRole.Viewer;bytes[5]=(byte)ObservedServiceState.Running;
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(8),Now.ToUnixTimeSeconds()+offset);
        return bytes;
    }
    [Fact]
    public async Task VerifiedPeerReceivesOnlyOverviewRequestAndTypedResponse()
    {
        using var stream=new Duplex(Response());
        int checks=0;
        var result=await LocalManagerClientProtocol.ReadOverviewOnceAsync(stream,
            ()=>{checks++;return Approved();},()=>Now);
        Assert.Equal(new LocalManagerClientOverview(LocalManagerRole.Viewer,ObservedServiceState.Running,Now),result);
        Assert.Equal(new byte[]{84,65,66,49,1,0,0,0},stream.Written);
        Assert.Equal(2,checks);
    }
    [Fact]
    public async Task UnverifiedServerReceivesNoRequest()
    {
        using var stream=new Duplex(Response());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>LocalManagerClientProtocol.ReadOverviewOnceAsync(stream,()=>null,()=>Now));
        Assert.Empty(stream.Written);
    }
    [Fact]
    public async Task RevokedRoleAfterReadWithholdsResult()
    {
        using var stream=new Duplex(Response());int calls=0;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>LocalManagerClientProtocol.ReadOverviewOnceAsync(stream,
            ()=>++calls==1?LocalManagerRole.Viewer:null,()=>Now));
        Assert.Equal(8,stream.Written.Length);
    }
    [Theory]
    [InlineData(0,0)]
    [InlineData(4,2)]
    [InlineData(5,255)]
    [InlineData(6,1)]
    [InlineData(7,1)]
    public void InvalidHeaderRoleStateOrReservedByteRejected(int index,int value)
    {
        byte[] bytes=Response();bytes[index]=(byte)value;
        Assert.Throws<InvalidDataException>(()=>LocalManagerClientProtocol.ParseOverview(bytes,LocalManagerRole.Viewer,Now));
    }
    [Theory]
    [InlineData(-31)]
    [InlineData(6)]
    public void StaleOrFutureObservationRejected(int offset)=>
        Assert.Throws<InvalidDataException>(()=>LocalManagerClientProtocol.ParseOverview(Response(offset),LocalManagerRole.Viewer,Now));
    [Fact]
    public async Task TruncatedResponseRejected()
    {
        using var stream=new Duplex(Response()[..12]);
        await Assert.ThrowsAsync<EndOfStreamException>(()=>LocalManagerClientProtocol.ReadOverviewOnceAsync(stream,Approved,()=>Now));
    }
    [Fact]
    public async Task AlreadyCancelledRequestWritesNothing()
    {
        using var stream=new Duplex(Response());using var cancellation=new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(()=>LocalManagerClientProtocol.ReadOverviewOnceAsync(stream,Approved,()=>Now,cancellation.Token));
        Assert.Empty(stream.Written);
    }
    private sealed class Duplex(byte[] response):Stream
    {
        private readonly MemoryStream input=new(response),output=new();
        public byte[] Written=>output.ToArray();
        public override bool CanRead=>true;
        public override bool CanSeek=>false;
        public override bool CanWrite=>true;
        public override long Length=>throw new NotSupportedException();
        public override long Position {get=>throw new NotSupportedException();set=>throw new NotSupportedException();}
        public override void Flush()=>output.Flush();
        public override Task FlushAsync(CancellationToken ct)=>output.FlushAsync(ct);
        public override int Read(byte[] buffer,int offset,int count)=>input.Read(buffer,offset,count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken ct=default)=>input.ReadAsync(buffer,ct);
        public override void Write(byte[] buffer,int offset,int count)=>output.Write(buffer,offset,count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer,CancellationToken ct=default)=>output.WriteAsync(buffer,ct);
        public override long Seek(long offset,SeekOrigin origin)=>throw new NotSupportedException();
        public override void SetLength(long value)=>throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if(disposing){input.Dispose();output.Dispose();}
            base.Dispose(disposing);
        }
    }
}
