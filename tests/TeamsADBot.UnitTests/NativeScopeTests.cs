using TeamsADBot.Core.Directory;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class NativeScopeTests
{
    private const string Base = "DC=example,DC=invalid";
    private const string Ou = "OU=Employees,"+Base;
    private const string Domain = "S-1-5-21-1-2-3";
    private static readonly HashSet<string> Excluded = [Domain+"-1100"];

    [Theory]
    [InlineData("CN=Alice,OU=Employees,DC=example,DC=invalid",true)]
    [InlineData("CN=Smith\\, Alice,OU=employees,DC=EXAMPLE,DC=invalid",true)]
    [InlineData("CN=Smith\\2c Alice,OU=Employees,DC=example,DC=invalid",true)]
    [InlineData("CN=Alice,OU=Sub,OU=Employees,DC=example,DC=invalid",true)]
    [InlineData("CN=Alice,OU=NotEmployees,DC=example,DC=invalid",false)]
    [InlineData("CN=x\\,OU=Employees,DC=example,DC=invalid",false)]
    [InlineData("CN=Alice+UID=x,OU=Employees,DC=example,DC=invalid",false)]
    [InlineData("OU=Employees,DC=example,DC=invalid",false)]
    [InlineData("CN=Alice,OU=Employees,DC=example,DC=invalid,DC=other",false)]
    [InlineData("CN=Alice\\ff,OU=Employees,DC=example,DC=invalid",false)]
    public void ParsedAncestry(string dn,bool expected)=>Assert.Equal(expected,DistinguishedNameScope.IsWithin(dn,Ou));

    [Fact]
    public void OuMustBeInsideApprovedDomain()
    {
        Assert.True(DistinguishedNameScope.IsEmployeeOuUnderDomain(Ou,Base));
        Assert.False(DistinguishedNameScope.IsEmployeeOuUnderDomain("CN=Users,"+Base,Base));
        Assert.False(DistinguishedNameScope.IsEmployeeOuUnderDomain("OU=Employees,DC=other,DC=invalid",Base));
    }

    private static MembershipDecision Decide(string[] groups,bool primary=true,bool history=false,bool inventory=true)
        =>DirectoryMembership.Evaluate(Domain+"-1001",Domain,513,groups,primary,history,inventory,Excluded);

    [Fact]
    public void OrdinaryGroupAndResolvedPrimaryAllowed()
    {
        Assert.Equal(new MembershipDecision(true,false),Decide([Domain+"-513",Domain+"-1005","S-1-5-11"]));
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-512")]
    [InlineData("S-1-5-21-1-2-3-519")]
    [InlineData("S-1-5-21-1-2-3-1100")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-21-9-8-7-512")]
    public void PrivilegedOrForeignMembershipBlocked(string group)
        =>Assert.True(Decide([Domain+"-513",group]).Protected);

    [Fact]
    public void IncompleteOrHistoricalMembershipFailsClosed()
    {
        Assert.False(Decide([Domain+"-1005"]).Complete);
        Assert.False(Decide([Domain+"-513"],primary:false).Complete);
        Assert.False(Decide([Domain+"-513"],inventory:false).Complete);
        Assert.True(Decide([Domain+"-513"],history:true).Protected);
    }
}
