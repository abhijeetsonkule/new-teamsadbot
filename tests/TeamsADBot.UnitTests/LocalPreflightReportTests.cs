using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class LocalPreflightReportTests
{
    private static readonly DateTimeOffset Now=new(2026,12,13,12,0,0,TimeSpan.Zero);
    [Fact]
    public void PositiveLocalObservationsNeverGrantReadinessOrActivation()
    {
        var report=LocalPreflightReport.Create(new(true,true,true,ObservedServiceState.Running,true),Now);
        Assert.False(report.ActivationAllowed);
        Assert.Equal(12,report.Gates.Count);
        Assert.Equal(Enumerable.Range(1,12).Select(i=>$"G{i:D2}"),report.Gates.Select(g=>g.Id));
        Assert.All(report.Gates,g=>Assert.Equal(DiagnosticState.Pending,g.State));
        Assert.Equal(DiagnosticState.Pending,report.Checks.Single(c=>c.Id=="L04").State);
        Assert.Equal(DiagnosticState.Blocked,report.Checks.Single(c=>c.Id=="L09").State);
    }
    [Fact]
    public void NonElevatedObservationsAreWithheld()
    {
        var report=LocalPreflightReport.Create(new(true,false,null,ObservedServiceState.AccessDenied,null),Now);
        foreach(string id in new[]{"L02","L03","L04","L05"})
            Assert.Equal(DiagnosticState.Blocked,report.Checks.Single(c=>c.Id==id).State);
        Assert.Contains("not SCM",report.IdentityScope);
    }
    [Fact]
    public void MissingHostAndServiceAreFailuresNotHealthy()
    {
        var report=LocalPreflightReport.Create(new(false,true,false,ObservedServiceState.Absent,false),Now);
        foreach(string id in new[]{"L01","L03","L04","L05"})
            Assert.Equal(DiagnosticState.Fail,report.Checks.Single(c=>c.Id==id).State);
    }
    [Theory]
    [InlineData(ObservedServiceState.Running)]
    [InlineData(ObservedServiceState.Stopped)]
    [InlineData(ObservedServiceState.Transitioning)]
    [InlineData(ObservedServiceState.Unknown)]
    public void NamedServiceObservationDoesNotEstablishIdentity(ObservedServiceState state)
    {
        var report=LocalPreflightReport.Create(new(true,true,true,state,true),Now);
        Assert.Equal(DiagnosticState.Pending,report.Checks.Single(c=>c.Id=="L04").State);
        Assert.Equal(DiagnosticState.Pending,report.Gates.Single(c=>c.Id=="G02").State);
    }
    [Fact]
    public void TimeAndOwnersAreExplicit()
    {
        var report=LocalPreflightReport.Create(new(true,true,true,ObservedServiceState.Running,true),Now);
        Assert.Equal(Now,report.ObservedUtc);
        Assert.Equal(TimeSpan.FromMinutes(330),report.ObservedIst.Offset);
        Assert.Equal(Now,report.ObservedIst.ToUniversalTime());
        Assert.All(report.Checks.Concat(report.Gates),c=>
        {Assert.False(string.IsNullOrWhiteSpace(c.Owner));Assert.False(string.IsNullOrWhiteSpace(c.Expected));});
    }
}
