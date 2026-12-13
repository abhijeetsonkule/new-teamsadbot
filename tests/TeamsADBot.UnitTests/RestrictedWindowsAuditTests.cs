using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;

// Actual NTFS access with a restricted token of the disposable runner.
// Not the intended domain service account or SCM acceptance.
[SupportedOSPlatform("windows")]
public sealed class RestrictedWindowsAuditTests
{
    [Fact]
    public void RestrictedTokenWritesReopensAndCheckpointsActualLedger()
    {
        WithFixture((layout,policy,sid)=>
        {
            string db=layout.AuditDatabase;
            bool Current()
            {
                using var current=WindowsIdentity.GetCurrent(true);
                return current is not null&&current.User?.Value==sid&&
                    !new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator)&&
                    policy.VerifyExisting(layout);
            }
            var ledger=OperationLedger.ForRetainedStorage(db,Current);
            var tenant=Guid.NewGuid();var actor=Guid.NewGuid();
            var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
            string id=Assert.IsType<string>(ledger.BeginTeamsRead(tenant,actor,"fixture","activity-1",1,true,now));
            ledger.FinishTeamsRead(id,true,now);
            var reopened=OperationLedger.ForRetainedStorage(db,Current);
            Assert.Null(reopened.BeginTeamsRead(tenant,actor,"fixture","activity-1",1,true,now));
            reopened.CheckpointRetainedStorage(()=>true); // isolated fixture, no other writers
            Assert.Equal(0L,new FileInfo(db+"-wal").Length);
            Assert.True(File.Exists(db+"-shm"));
            Assert.NotNull(reopened.BeginTeamsRead(tenant,actor,"fixture","activity-2",1,true,now));
            Assert.True(policy.VerifyExisting(layout));
        });
    }

    [Fact]
    public void RestrictedTokenCannotCreateOrDeleteRootFilesOrModifyConfig()
    {
        WithFixture((layout,policy,_) =>
        {
            foreach(string path in AuditStorageFilePolicy.RequiredFiles(layout))
            {
                using var access=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.ReadWrite);
                Assert.True(access.CanRead&&access.CanWrite);
            }
            Assert.Throws<UnauthorizedAccessException>(()=>
            {
                using var forbidden=new FileStream(Path.Combine(layout.DataRoot,"forbidden"),FileMode.CreateNew,FileAccess.Write);
            });
            Assert.Throws<UnauthorizedAccessException>(()=>
            {
                using var forbidden=new FileStream(layout.Config,FileMode.Open,FileAccess.Write);
            });
            Assert.Throws<UnauthorizedAccessException>(()=>File.Delete(layout.AuditDatabase));
            Assert.Throws<UnauthorizedAccessException>(()=>
            {
                using var forbidden=new FileStream(Path.Combine(layout.DataRoot,"admin-only"),FileMode.Open,FileAccess.Read);
            });
            Assert.True(policy.VerifyExisting(layout));
        });
    }

    private static void WithFixture(Action<InstallLayoutPlan,AuditStorageFilePolicy,string> action)
    {
        using var identity=WindowsIdentity.GetCurrent();
        var user=identity.User??throw new InvalidOperationException("FIXTURE_USER_REQUIRED");
        Assert.True(user.IsAccountSid());
        Assert.True(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),
            "Restricted-token fixture requires elevated disposable Windows runner");
        string parent=Path.Combine(Path.GetTempPath(),"teamsadbot-restricted-"+Guid.NewGuid().ToString("N"));
        var layout=InstallLayoutPlan.Create(Path.Combine(parent,"program"),Path.Combine(parent,"data"));
        var acl=new InstallDirectoryAcl(user.Value);
        var policy=new AuditStorageFilePolicy(user.Value);
        try
        {
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(layout.DataRoot)!);
            new DirectoryInfo(layout.DataRoot).Create(acl.Build(InstallDirectoryAccess.ServiceRead));
            Assert.True(acl.VerifyDirectory(layout.DataRoot,InstallDirectoryAccess.ServiceRead));
            using(var file=new FileInfo(layout.AuditDatabase).Create(FileMode.CreateNew,FileSystemRights.FullControl,
                FileShare.None,4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))file.Flush(true);
            var setup=new OperationLedger(layout.AuditDatabase);
            setup.InitializeFreshEmpty();setup.PrepareFreshRetainedSidecars();
            foreach(string file in AuditStorageFilePolicy.RequiredFiles(layout))
                new FileInfo(file).SetAccessControl(policy.BuildSecurity());
            Assert.True(policy.VerifyExisting(layout));
            using(var config=new FileInfo(layout.Config).Create(FileMode.CreateNew,FileSystemRights.FullControl,
                FileShare.None,4096,FileOptions.WriteThrough,EmergencyMarkerProvisioning.BuildSecurity(user.Value)))
                config.WriteByte(1);
            using(var adminOnly=new FileInfo(Path.Combine(layout.DataRoot,"admin-only")).Create(
                FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,
                BackupFilePolicy.BuildSecurity()))adminOnly.WriteByte(1);

            using var restricted=Restrict(identity);
            WindowsIdentity.RunImpersonated(restricted,()=>
            {
                using var current=WindowsIdentity.GetCurrent(true);
                Assert.NotNull(current);
                Assert.Equal(user.Value,current.User?.Value);
                Assert.False(new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator));
                action(layout,policy,user.Value);
            });
            Assert.True(policy.VerifyExisting(layout));
        }
        finally
        {
            if(System.IO.Directory.Exists(parent))System.IO.Directory.Delete(parent,true);
        }
    }

    private static SafeAccessTokenHandle Restrict(WindowsIdentity identity)
    {
        var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        byte[] bytes=new byte[admins.BinaryLength];admins.GetBinaryForm(bytes,0);
        var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
        try
        {
            var disable=new SidAndAttributes{Sid=pin.AddrOfPinnedObject()};
            // DISABLE_MAX_PRIVILEGE + Administrators deny-only. No rights granted.
            if(!CreateRestrictedToken(identity.AccessToken,1,1,ref disable,0,IntPtr.Zero,0,IntPtr.Zero,out var token))
            {
                token?.Dispose();
                throw new InvalidOperationException("FIXTURE_RESTRICTED_TOKEN_FAILED");
            }
            return token;
        }
        finally{pin.Free();}
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes {public IntPtr Sid;public uint Attributes;}
    [DllImport("advapi32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateRestrictedToken(SafeAccessTokenHandle existing,uint flags,uint disableCount,
        ref SidAndAttributes disable,uint deleteCount,IntPtr deletePrivileges,uint restrictCount,IntPtr restrictSids,
        out SafeAccessTokenHandle token);
}
