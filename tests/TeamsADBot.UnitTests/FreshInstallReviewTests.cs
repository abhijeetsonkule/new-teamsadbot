using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class FreshInstallReviewTests
{
    private static readonly FreshInstallReviewObservation Passing=new(true,true,true,true,true,true,ObservedServiceState.Absent);
    [Fact]
    public void AllLocalChecksPassButCannotAuthorizeInstallation()
    {
        var report=FreshInstallReviewReport.Create(Passing);
        Assert.True(report.PreliminaryChecksPassed);
        Assert.False(report.InstallationAuthorized);
        Assert.Equal(4,report.Checks.Count(c=>c.State==DiagnosticState.Pending));
    }
    [Theory]
    [InlineData(ObservedServiceState.Running)]
    [InlineData(ObservedServiceState.Stopped)]
    [InlineData(ObservedServiceState.Transitioning)]
    public void ExistingServiceFailsFreshReview(ObservedServiceState state)
    {
        var report=FreshInstallReviewReport.Create(Passing with{Service=state});
        Assert.False(report.PreliminaryChecksPassed);
        Assert.Equal(DiagnosticState.Fail,report.Checks.Single(c=>c.Id=="I07").State);
    }
    [Theory]
    [InlineData(ObservedServiceState.Unknown)]
    [InlineData(ObservedServiceState.AccessDenied)]
    public void UnavailableScmCannotBeTreatedAsAbsent(ObservedServiceState state)
    {
        var report=FreshInstallReviewReport.Create(Passing with{Service=state});
        Assert.False(report.PreliminaryChecksPassed);
        Assert.Equal(DiagnosticState.Blocked,report.Checks.Single(c=>c.Id=="I07").State);
    }
    [Fact]
    public void ExistingPathsAndArtifactMismatchRemainSeparateFailures()
    {
        var report=FreshInstallReviewReport.Create(Passing with{FreshPaths=false,ArtifactMatches=false});
        Assert.False(report.InstallationAuthorized);
        Assert.Equal(DiagnosticState.Fail,report.Checks.Single(c=>c.Id=="I04").State);
        Assert.Equal(DiagnosticState.Fail,report.Checks.Single(c=>c.Id=="I05").State);
    }
    [Fact]
    public void WithheldChecksDoNotPass()
    {
        var report=FreshInstallReviewReport.Create(new(true,false,null,null,null,null,ObservedServiceState.AccessDenied));
        Assert.False(report.PreliminaryChecksPassed);
        Assert.Equal(5,report.Checks.Count(c=>c.State==DiagnosticState.Blocked));
    }
}
