using System.Runtime.Versioning;
using Microsoft.Data.Sqlite;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;

[SupportedOSPlatform("windows")]
public sealed class LocalManagerRoleChangeTests
{
    private const string Service="S-1-5-21-1-2-3-1001";
    private const string Admin="S-1-5-21-1-2-3-1002";
    private const string Viewer="S-1-5-21-1-2-3-1003";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static LocalManagerRoleSnapshot Initial()=>new(Service,1,[new(Admin,LocalManagerRole.Administrator),new(Viewer,LocalManagerRole.Viewer)]);
    private static LocalManagerPeer Actor()=>new(Admin,true);
    private static LocalRoleChangeRequest Revoke()=>new(1,Viewer,null,LocalRoleChangeReason.Revocation,Guid.NewGuid());
    [Fact]
    public void ApprovedChangeOnlyProposesAndBindsAllAuditFields()
    {
        var prior=Initial();var request=Revoke();LocalRoleChangeDetails? reviewed=null;
        var proposal=LocalManagerRoleChanges.Propose(request,()=>prior,Actor,d=>{reviewed=d;return true;});
        Assert.Equal(reviewed,proposal.Details);
        Assert.Equal(new LocalRoleChangeDetails(request.ApprovalReference,Admin,Viewer,1,2,LocalManagerRole.Viewer,null,
            LocalRoleChangeReason.Revocation),proposal.Details);
        Assert.Equal(LocalManagerRole.Viewer,prior.RoleFor(Viewer));
        Assert.Null(proposal.ProposedSnapshot.RoleFor(Viewer));
        Assert.Equal(2,proposal.ProposedSnapshot.Revision);
    }
    [Fact]
    public void OldSessionFailsClosedOnRevocationAndSameRevisionMismatch()
    {
        var prior=Initial();
        var next=LocalManagerRoleChanges.Propose(Revoke(),()=>prior,Actor,_=>true).ProposedSnapshot;
        Assert.Equal(LocalManagerRole.Viewer,prior.ResolveCurrent(Viewer,()=>prior));
        Assert.Null(prior.ResolveCurrent(Viewer,()=>next));
        Assert.Null(prior.ResolveCurrent(Admin,()=>next));
        Assert.Null(prior.ResolveCurrent(Admin,()=>new(Service,1,[new(Admin,LocalManagerRole.Administrator)])));
        Assert.Null(prior.ResolveCurrent(Admin,()=>throw new IOException()));
    }
    [Theory]
    [InlineData(false,false)]
    [InlineData(true,false)]
    [InlineData(false,true)]
    public void BothElevationAndExplicitAdminMappingRequired(bool mapped,bool elevated)
    {
        var prior=Initial();
        Assert.Throws<UnauthorizedAccessException>(()=>LocalManagerRoleChanges.Propose(Revoke(),()=>prior,
            ()=>new(mapped?Admin:Viewer,elevated),_=>true));
    }
    [Fact]
    public void SeparateApprovalAndCurrentRoleRequired()
    {
        var prior=Initial();var request=Revoke();
        Assert.Throws<UnauthorizedAccessException>(()=>LocalManagerRoleChanges.Propose(request,()=>prior,Actor,_=>false));
        int reads=0;
        Assert.Throws<UnauthorizedAccessException>(()=>LocalManagerRoleChanges.Propose(request,
            ()=>++reads==1?prior:null,Actor,_=>true));
    }
    [Fact]
    public void InvalidRevisionNoOpServiceGrantAndMissingApprovalRejected()
    {
        var prior=Initial();var request=Revoke();
        foreach(var invalid in new[]{request with{ExpectedRevision=2},request with{NewRole=LocalManagerRole.Viewer},
            request with{TargetSid=Service,NewRole=LocalManagerRole.Viewer},request with{ApprovalReference=Guid.Empty}})
            Assert.Throws<ArgumentException>(()=>LocalManagerRoleChanges.Propose(invalid,()=>prior,Actor,_=>true));
    }
    [Fact]
    public void RevokingLastRoleProducesDisabledSnapshotNotOpenPipe()
    {
        var prior=new LocalManagerRoleSnapshot(Service,1,[new(Admin,LocalManagerRole.Administrator)]);
        var next=LocalManagerRoleChanges.Propose(Revoke() with{TargetSid=Admin},()=>prior,Actor,_=>true).ProposedSnapshot;
        Assert.Empty(next.Grants);
        Assert.Throws<ArgumentException>(()=>next.CreatePipePolicy());
    }
    [Fact]
    public void PreparedReceiptAndOutboxAreAtomicAndCannotReplayApproval()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-local-role-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);string path=Path.Combine(folder,"audit.db");
        try
        {
            var ledger=new OperationLedger(path);ledger.Initialize();
            var prior=Initial();var request=Revoke();
            var receipt=ledger.PrepareLocalRoleChange(request,()=>prior,Actor,_=>true,()=>true,Now);
            Assert.Equal(request.ApprovalReference.ToString("N"),receipt.ReceiptId);
            Assert.Equal(LocalManagerRole.Viewer,prior.RoleFor(Viewer));
            Assert.Throws<SqliteException>(()=>ledger.PrepareLocalRoleChange(request,()=>prior,Actor,_=>true,()=>true,Now));
            using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString());db.Open();
            using var cmd=db.CreateCommand();
            cmd.CommandText="SELECT count(*) FROM audit_events e JOIN audit_export_outbox o ON e.event_guid=o.event_guid WHERE e.event_type='LOCAL_ROLE_CHANGE' AND e.outcome='PREPARED'";
            Assert.Equal(1L,Convert.ToInt64(cmd.ExecuteScalar()));
        }
        finally{Directory.Delete(folder,true);}
    }
    [Fact]
    public void RevokedApprovalPreventsDurableProposal()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-local-role-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);string path=Path.Combine(folder,"audit.db");
        try
        {
            var ledger=new OperationLedger(path);ledger.Initialize();var prior=Initial();int approvals=0;
            Assert.Throws<UnauthorizedAccessException>(()=>ledger.PrepareLocalRoleChange(Revoke(),()=>prior,Actor,
                _=>++approvals==1,()=>true,Now));
            using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=path,Pooling=false}.ToString());db.Open();
            using var cmd=db.CreateCommand();cmd.CommandText="SELECT count(*) FROM audit_events";
            Assert.Equal(0L,Convert.ToInt64(cmd.ExecuteScalar()));
        }
        finally{Directory.Delete(folder,true);}
    }
}
