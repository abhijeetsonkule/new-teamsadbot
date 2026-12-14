using System.Runtime.Versioning;
using System.Text.Json.Nodes;
using System.Text.Json;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class LocalRoleApprovalTests
{
    private const string Service="S-1-5-21-1-2-3-1001",Admin="S-1-5-21-1-2-3-1002",Viewer="S-1-5-21-1-2-3-1003";
    private static readonly DateTimeOffset Now=new(2026,1,1,12,0,0,TimeSpan.Zero);
    private static ServiceRegistrationPlan Plan()=>ServiceRegistrationPlan.Create(
        InstallLayoutPlan.Create(@"C:\Program Files",@"C:\ProgramData"),@"FIXTURE\svc",Service,new string('A',64));
    private static JsonObject Document(ServiceRegistrationPlan plan)=>JsonSerializer.SerializeToNode(new{
        version=1,host="FIXTURE",programRoot=plan.Layout.ProgramRoot,dataRoot=plan.Layout.DataRoot,
        account=plan.Account,serviceSid=Service,artifactSha256=plan.ExecutableSha256,
        installationReference=Guid.NewGuid().ToString("D"),effectiveParentsReference=Guid.NewGuid().ToString("D"),
        issuedUtc=Now.AddMinutes(-1).ToString("O"),expiresUtc=Now.AddHours(1).ToString("O"),
        record=new{version=1,serviceSid=Service,revision=1,actorSid=Admin,approvalReference=Guid.NewGuid().ToString("D"),
            grants=new[]{new{sid=Admin,role="Administrator"},new{sid=Viewer,role="Viewer"}}}
    })!.AsObject();
    private static LocalRoleApproval Parse(JsonObject document,ServiceRegistrationPlan plan,DateTimeOffset? now=null)=>
        LocalRoleApproval.Parse(JsonSerializer.SerializeToUtf8Bytes(document),plan,"FIXTURE",now??Now);
    [Fact]
    public void ExactApprovedRecordAndExpiry()
    {
        var p=Plan();var approval=Parse(Document(p),p);
        Assert.True(approval.Matches(approval.Record,Now));
        Assert.False(approval.Matches(approval.Record,Now.AddHours(1)));
        Assert.Equal(LocalManagerRole.Viewer,approval.Record.Snapshot.RoleFor(Viewer));
        Assert.Null(approval.Record.Snapshot.RoleFor(Service));
    }
    [Theory]
    [InlineData("host")]
    [InlineData("programRoot")]
    [InlineData("dataRoot")]
    [InlineData("account")]
    [InlineData("serviceSid")]
    [InlineData("artifactSha256")]
    public void ChangedInstallationScopeDenied(string field)
    {
        var p=Plan();var doc=Document(p);doc[field]="OTHER";
        Assert.Throws<UnauthorizedAccessException>(()=>Parse(doc,p));
    }
    [Fact]
    public void ExpiredAndFutureApprovalDenied()
    {
        var p=Plan();var doc=Document(p);
        Assert.Throws<UnauthorizedAccessException>(()=>Parse(doc,p,Now.AddHours(1)));
        Assert.Throws<UnauthorizedAccessException>(()=>Parse(doc,p,Now.AddHours(-1)));
    }
    [Fact]
    public void UnknownMissingAndDuplicateFieldsDenied()
    {
        var p=Plan();var doc=Document(p);doc["extra"]=true;
        Assert.Throws<InvalidDataException>(()=>Parse(doc,p));doc.Remove("extra");doc.Remove("host");
        Assert.Throws<InvalidDataException>(()=>Parse(doc,p));
        string raw=Document(p).ToJsonString().Insert(1,"\"version\":1,");
        Assert.Throws<InvalidDataException>(()=>LocalRoleApproval.Parse(System.Text.Encoding.UTF8.GetBytes(raw),p,"FIXTURE",Now));
    }
    [Fact]
    public void EmptyReferenceOrNonUtcTimeDenied()
    {
        var p=Plan();var doc=Document(p);doc["installationReference"]=Guid.Empty.ToString("D");
        Assert.Throws<InvalidDataException>(()=>Parse(doc,p));
        doc=Document(p);doc["issuedUtc"]=Now.ToOffset(TimeSpan.FromHours(1)).ToString("O");
        Assert.Throws<InvalidDataException>(()=>Parse(doc,p));
    }
    [Fact]
    public void ChangedGrantActorOrApprovalIdNeverMatches()
    {
        var p=Plan();var doc=Document(p);var approval=Parse(doc,p);var record=approval.Record;
        var changed=new LocalManagerRoleRecord(new LocalManagerRoleSnapshot(Service,1,[new(Admin,LocalManagerRole.Administrator)]),
            Admin,record.ApprovalReference);
        Assert.False(approval.Matches(changed,Now));
        Assert.False(approval.Matches(new(record.Snapshot,Viewer,record.ApprovalReference),Now));
        Assert.False(approval.Matches(new(record.Snapshot,Admin,Guid.NewGuid()),Now));
    }
    [Fact]
    public void LaterRevisionAndMissingAdministratorDenied()
    {
        var p=Plan();var doc=Document(p);doc["record"]!["revision"]=2;
        Assert.Throws<InvalidDataException>(()=>Parse(doc,p));
        doc=Document(p);doc["record"]!["grants"]![0]!["role"]="Viewer";
        Assert.Throws<InvalidDataException>(()=>Parse(doc,p));
    }

    [Fact]
    public void EntireReviewedApprovalMustMatchAndBindInstallationEvidence()
    {
        var p=Plan();var doc=Document(p);var a=Parse(doc,p);
        Assert.True(a.SameAs(Parse(doc,p)));
        Assert.True(a.MatchesInstallation(a.InstallationReference,a.EffectiveParentsReference));
        Assert.False(a.MatchesInstallation(Guid.Empty,a.EffectiveParentsReference));
        Assert.False(a.MatchesInstallation(a.InstallationReference,Guid.NewGuid()));
        doc["effectiveParentsReference"]=Guid.NewGuid().ToString("D");
        Assert.False(a.SameAs(Parse(doc,p)));
    }
    [Fact]
    public void ChangedExpiryOrMappingAfterReviewRequiresNewReview()
    {
        var p=Plan();var doc=Document(p);var a=Parse(doc,p);
        doc["expiresUtc"]=Now.AddHours(2).ToString("O");
        Assert.False(a.SameAs(Parse(doc,p)));
        doc["expiresUtc"]=a.ExpiresUtc.ToString("O");
        doc["record"]!["grants"]![1]!["role"]="Administrator";
        Assert.False(a.SameAs(Parse(doc,p)));
    }
}
