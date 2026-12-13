using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LocalManagerServiceProofTests
{
    private static ServiceRegistrationPlan Plan()=>ServiceRegistrationPlan.Create(
        InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData"),@"FIXTURE\svc",
        "S-1-5-21-1-2-3-1001",new string('A',64));
    private static ServiceProcessObservation Good(ServiceRegistrationPlan p)=>
        new(123,123,16,4,2,p.BinaryCommand,p.AccountSid,p.Layout.Executable,p.AccountSid,true,false,true);
    [Fact]
    public void MatchingRunningDedicatedServiceAccepted()
    {
        var p=Plan();Assert.True(LocalManagerServiceProof.Matches(p,123,Good(p)));
    }
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void AnyMismatchedOsObservationDenies(int change)
    {
        var p=Plan();var original=Good(p);
        var changed=change switch
        {
            0=>original with{ScmPid=124},
            1=>original with{ProcessPid=124},
            2=>original with{ServiceType=32},
            3=>original with{State=1},
            4=>original with{StartType=4},
            5=>original with{RegisteredCommand=p.BinaryCommand+" --other"},
            6=>original with{RegisteredAccountSid="S-1-5-18"},
            7=>original with{ImagePath=@"C:\Other\TeamsADBot.exe"},
            8=>original with{TokenUserSid="S-1-5-18"},
            9=>original with{ServiceSidEnabled=false},
            10=>original with{Administrator=true},
            _=>throw new ArgumentOutOfRangeException(nameof(change))
        };
        Assert.False(LocalManagerServiceProof.Matches(p,123,changed));
    }
    [Fact]
    public void ExitedProcessAndZeroPidRejected()
    {
        var p=Plan();var original=Good(p);
        Assert.False(LocalManagerServiceProof.Matches(p,123,original with{ProcessAlive=false}));
        Assert.False(LocalManagerServiceProof.Matches(p,0,original with{ScmPid=0,ProcessPid=0}));
        Assert.False(LocalManagerServiceProof.Matches(p,124,original));
    }
}
