using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class SetupDirectoryCandidateTests
{
    [Fact]
    public void JoinedWritableKdcCandidateNormalizesOnlyNonsecretValues()
    {
        var c=Assert.IsType<SetupDirectoryCandidate>(SetupDirectoryCandidate.FromLocator(true,"EXAMPLE.INVALID",@"\\DC01.EXAMPLE.INVALID",true,true));
        Assert.Equal("example.invalid",c.DomainFqdn);Assert.Equal("dc01.example.invalid",c.DcFqdn);
        Assert.Equal("DC=example,DC=invalid",c.BaseDn);Assert.True(c.MatchesBaseDn("dc=EXAMPLE,dc=INVALID"));
        Assert.False(c.MatchesBaseDn("DC=other,DC=invalid"));
    }
    [Theory]
    [InlineData(false,true,true)]
    [InlineData(true,false,true)]
    [InlineData(true,true,false)]
    public void LocatorRequiresDomainJoinWritableKdc(bool joined,bool writable,bool kdc)=>
        Assert.Null(SetupDirectoryCandidate.FromLocator(joined,"example.invalid",@"\\dc.example.invalid",writable,kdc));
    [Theory]
    [InlineData("example.invalid","192.0.2.1")]
    [InlineData("example.invalid","dc.other.invalid")]
    [InlineData("example.invalid","dc.example.invalid.")]
    [InlineData("example.invalid","-dc.example.invalid")]
    [InlineData("example.invalid","dc.example.invalid:389")]
    [InlineData("example.invalid","dc")]
    [InlineData("example.invalid","evil-example.invalid")]
    public void InvalidOrOutOfDomainDcRejected(string domain,string dc)=>Assert.Null(SetupDirectoryCandidate.Create(domain,dc));
    [Fact]
    public void PreliminaryPassNeverApprovesService()
    {
        var result=new SetupDirectoryProbe(SetupProbeState.Passed,SetupProbeState.Passed);
        Assert.False(result.ServiceContextVerified);
    }
}
