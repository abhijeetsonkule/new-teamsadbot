using System.Text;
using System.Text.Json;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class LocalInstallApprovalTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly InstallApprovalScope Scope=new("FIXTURE","S-1-5-21-1-2-3-1000",
        @"C:\Program Files\TeamsADBot",@"C:\ProgramData\TeamsADBot","example.invalid\\svc","S-1-5-21-1-2-3-1001",
        new string('A',64),new string('B',64),"AutoStartWriteDisabled");
    private static LocalInstallApproval Record()=>new(1,Guid.NewGuid(),Now,Now.AddMinutes(30),Scope,
        LocalInstallApproval.RequiredReferences.ToDictionary(x=>x,_=>Guid.NewGuid()));
    private static byte[] Bytes(LocalInstallApproval approval)=>JsonSerializer.SerializeToUtf8Bytes(approval);
    [Fact]
    public void CompleteScopedRecordParses()
    {
        var record=Record();
        Assert.Equal(record.ApprovalId,LocalInstallApproval.Parse(Bytes(record),Scope,Now).ApprovalId);
    }
    [Fact]
    public void TemplateNeverApproves()
    {
        Assert.Throws<UnauthorizedAccessException>(()=>LocalInstallApproval.Parse(Encoding.UTF8.GetBytes(LocalInstallApproval.Template(Scope,Now)),Scope,Now));
    }
    [Fact]
    public void ChangedScopeRejected()
    {
        var bytes=Bytes(Record());
        foreach(var changed in new[]{Scope with{Host="OTHER"},Scope with{AdministratorSid="S-1-5-21-1-2-3-1002"},
            Scope with{DraftSha256=new string('C',64)},Scope with{ArtifactSha256=new string('D',64)},
            Scope with{Mode="Active"},Scope with{AccountSid="S-1-5-21-1-2-3-1003"}})
            Assert.Throws<UnauthorizedAccessException>(()=>LocalInstallApproval.Parse(bytes,changed,Now));
    }
    [Fact]
    public void ExpiredFutureAndExcessiveWindowRejected()
    {
        var record=Record();
        Assert.False(record.Matches(Scope,Now.AddMinutes(30)));
        Assert.False(record.Matches(Scope,Now.AddSeconds(-1)));
        Assert.False((record with{ExpiresUtc=Now.AddHours(2)}).Matches(Scope,Now));
    }
    [Fact]
    public void MissingOrEmptyReferenceRejected()
    {
        var record=Record();record.References.Remove("release");
        Assert.False(record.Matches(Scope,Now));
        record.References["release"]=Guid.Empty;
        Assert.False(record.Matches(Scope,Now));
    }
    [Fact]
    public void UnknownOrDuplicateFieldsRejected()
    {
        string json=JsonSerializer.Serialize(Record());
        Assert.Throws<JsonException>(()=>LocalInstallApproval.Parse(Encoding.UTF8.GetBytes(json.Insert(1,"\"Force\":true,")),Scope,Now));
        Assert.Throws<InvalidDataException>(()=>LocalInstallApproval.Parse(Encoding.UTF8.GetBytes(json.Insert(1,"\"Version\":1,")),Scope,Now));
    }
}
