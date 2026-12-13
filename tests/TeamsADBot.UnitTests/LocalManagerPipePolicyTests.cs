using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class LocalManagerPipePolicyTests
{
    private const string Service="S-1-5-21-1-2-3-1001";
    private const string Viewer="S-1-5-21-1-2-3-1002";
    private const string Admin="S-1-5-21-1-2-3-1003";
    private static LocalManagerPipePolicy Policy()=>new(Service,[new(Viewer,LocalManagerRole.Viewer),new(Admin,LocalManagerRole.Administrator)]);
    [Fact]
    public void ExactApprovedRolesOnly()
    {
        var policy=Policy();
        Assert.Equal(LocalManagerRole.Viewer,policy.RoleFor(Viewer));
        Assert.Equal(LocalManagerRole.Administrator,policy.RoleFor(Admin));
        Assert.Null(policy.RoleFor(Service));Assert.Null(policy.RoleFor("S-1-5-21-1-2-3-1004"));
    }
    [Fact]
    public void DescriptorHasExactRightsAndNoClientCreateInstance()
    {
        var policy=Policy();var sd=policy.BuildDescriptor();
        Assert.True(policy.Matches(sd));
        Assert.Equal(4,sd.DiscretionaryAcl!.Count);
        Assert.Equal(0,LocalManagerPipePolicy.ClientAccess&4);
        Assert.NotEqual(0u,LocalManagerPipePolicy.OpenMode&0x00080000u);
        Assert.NotEqual(0u,LocalManagerPipePolicy.PipeMode&8u);
    }
    [Fact]
    public void ExtraEveryoneAceRejected()
    {
        var policy=Policy();var sd=policy.BuildDescriptor();var acl=sd.DiscretionaryAcl!;
        acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,LocalManagerPipePolicy.ClientAccess,
            new SecurityIdentifier(WellKnownSidType.WorldSid,null),false,null));
        Assert.False(policy.Matches(sd));
    }
    [Fact]
    public void BroaderClientRightsRejected()
    {
        var policy=Policy();var sd=policy.BuildDescriptor();
        foreach(GenericAce item in sd.DiscretionaryAcl!)
            if(item is CommonAce ace&&ace.SecurityIdentifier.Value==Viewer)ace.AccessMask|=4;
        Assert.False(policy.Matches(sd));
    }
    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-21-1-2-3-01002")]
    [InlineData("S-1-5-21-1-2-3-4294967296")]
    public void InvalidOrBuiltinClientSidRejected(string sid)=>
        Assert.Throws<ArgumentException>(()=>new LocalManagerPipePolicy(Service,[new(sid,LocalManagerRole.Viewer)]));
    [Fact]
    public void DuplicateServiceAndUnknownRoleRejected()
    {
        Assert.Throws<ArgumentException>(()=>new LocalManagerPipePolicy(Service,[new(Viewer,LocalManagerRole.Viewer),new(Viewer,LocalManagerRole.Administrator)]));
        Assert.Throws<ArgumentException>(()=>new LocalManagerPipePolicy(Service,[new(Service,LocalManagerRole.Viewer)]));
        Assert.Throws<ArgumentException>(()=>new LocalManagerPipePolicy(Service,[new(Viewer,(LocalManagerRole)99)]));
    }
    [Fact]
    public void EmptyOrOverlargePolicyRejected()
    {
        Assert.Throws<ArgumentException>(()=>new LocalManagerPipePolicy(Service,[]));
        Assert.Throws<ArgumentException>(()=>new LocalManagerPipePolicy(Service,Enumerable.Range(2000,33)
            .Select(i=>new LocalManagerGrant("S-1-5-21-1-2-3-"+i,LocalManagerRole.Viewer))));
    }
}
