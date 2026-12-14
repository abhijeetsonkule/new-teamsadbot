using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class ServiceLogonAccessProbeTests
{
    private static InstallLayoutPlan Layout()=>InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData");
    private static ExistingAccessResult Expected(ExistingAccessCheck c)=>c.ExpectAllowed?ExistingAccessResult.Allowed:ExistingAccessResult.Denied;
    [Fact]
    public void ExactExpectedObservationsRequired()
    {
        Assert.True(ServiceLogonAccessProbe.Verify(Layout(),()=>true,Expected));
    }
    [Fact]
    public void UnavailableIsNeverEvidenceOfDenial()
    {
        Assert.False(ServiceLogonAccessProbe.Verify(Layout(),()=>true,c=>c.ExpectAllowed?ExistingAccessResult.Allowed:ExistingAccessResult.Unavailable));
    }
    [Fact]
    public void UnexpectedGrantOrDenialFailsClosed()
    {
        Assert.False(ServiceLogonAccessProbe.Verify(Layout(),()=>true,_=>ExistingAccessResult.Allowed));
        Assert.False(ServiceLogonAccessProbe.Verify(Layout(),()=>true,_=>ExistingAccessResult.Denied));
    }
    [Fact]
    public void RevokedIdentityStopsBeforeFurtherAccess()
    {
        int checks=0,opens=0;
        Assert.False(ServiceLogonAccessProbe.Verify(Layout(),()=>++checks==1,c=>{opens++;return Expected(c);}));
        Assert.Equal(1,opens);
    }
    [Fact]
    public void ParentCreationDeniedButNecessarySubdirectoryCreationAllowed()
    {
        var layout=Layout();var checks=ServiceLogonAccessProbe.Checks(layout);
        Assert.Contains(checks,c=>c.Path==layout.DataRoot&&c.Rights==2&&!c.ExpectAllowed);
        Assert.Contains(checks,c=>c.Path==layout.ProgramRoot&&c.Rights==4&&!c.ExpectAllowed);
        Assert.Contains(checks,c=>c.Path==layout.ServiceCache&&c.Rights==2&&c.ExpectAllowed);
    }
    [Fact]
    public void AuditWritableButNotDeletableAndConfigReadOnly()
    {
        var layout=Layout();var checks=ServiceLogonAccessProbe.Checks(layout);
        foreach(string file in new[]{layout.AuditDatabase,layout.AuditDatabase+"-wal",layout.AuditDatabase+"-shm"})
        {
            Assert.Contains(checks,c=>c.Path==file&&c.Rights==0xC0000000&&c.ExpectAllowed);
            Assert.Contains(checks,c=>c.Path==file&&c.Rights==0x10000&&!c.ExpectAllowed);
        }
        Assert.Contains(checks,c=>c.Path==layout.Config&&c.Rights==2&&!c.ExpectAllowed);
    }
}
