using System.Runtime.Versioning;
using System.Security.AccessControl;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class ManagerScmAccessPolicyTests
{
    const string Service="S-1-5-80-1-2-3-4-5",Viewer="S-1-5-21-1-2-3-1001";
    [Fact]
    public void ExactServiceAndMappedViewerMasksOnly()
    {
        var d=ManagerScmAccessPolicy.Build(Service,[Viewer]);
        Assert.True(ManagerScmAccessPolicy.Matches(d,Service,[Viewer]));
        Assert.False(ManagerScmAccessPolicy.Matches(d,Service,[]));
        Assert.False(ManagerScmAccessPolicy.Matches(d,null,[]));
        var acl=d.DiscretionaryAcl!;
        var map=acl.Cast<CommonAce>().ToDictionary(x=>x.SecurityIdentifier.Value,x=>x.AccessMask);
        Assert.Equal(4,map[Viewer]);Assert.Equal(5,map[Service]);Assert.Equal(0xF01FF,map["S-1-5-18"]);
    }
    [Fact]
    public void UnknownOrExcessiveGrantIsNotAnAcceptedAcl()
    {
        var d=ManagerScmAccessPolicy.Build(Service,[Viewer]);
        var acl=d.DiscretionaryAcl!;
        for(int i=0;i<acl.Count;i++)
            if(acl[i] is CommonAce ace&&ace.SecurityIdentifier.Value==Viewer)
                acl[i]=new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,0xF01FF,ace.SecurityIdentifier,false,null);
        Assert.False(ManagerScmAccessPolicy.Matches(d,Service,[Viewer]));
        Assert.Throws<ArgumentException>(()=>ManagerScmAccessPolicy.Build(Service,[Viewer,Viewer]));
        Assert.Throws<ArgumentException>(()=>ManagerScmAccessPolicy.Build(Service,["S-1-5-11"]));
        Assert.True(ManagerScmAccessPolicy.Matches(ManagerScmAccessPolicy.Build(null,[]),null,[]));
    }
}
