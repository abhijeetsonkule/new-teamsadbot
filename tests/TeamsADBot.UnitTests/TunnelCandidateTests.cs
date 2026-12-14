using System.IO.Compression;
using System.Security.Cryptography;
using TeamsADBot.Core.Tunnel;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class TunnelCandidateTests
{
    private static readonly byte[] Binary=[0x4D,0x5A,1,2,3];
    private static string Hash(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    private static byte[] Zip(string name="ngrok.exe",bool extra=false)
    {
        using var stream=new MemoryStream();
        using(var zip=new ZipArchive(stream,ZipArchiveMode.Create,true))
        {
            using(var entry=zip.CreateEntry(name).Open())entry.Write(Binary);
            if(extra)zip.CreateEntry("extra.txt");
        }
        return stream.ToArray();
    }
    private static AgentRelease Release(byte[] zip)=>new(new Uri("https://bin.equinox.io/c/fixture/ngrok-v3-stable-windows-amd64.zip"),
        "3.39.12",Hash(zip),Hash(Binary),true);
    [Fact]
    public void BothHashesAndExactArchiveLayoutRequired()
    {
        var zip=Zip();var release=Release(zip);
        Assert.Equal(Binary,AgentAcquisition.VerifyArchive(release,zip));
        Assert.Throws<InvalidDataException>(()=>AgentAcquisition.VerifyArchive(release with{Approved=false},zip));
        Assert.Throws<InvalidDataException>(()=>AgentAcquisition.VerifyArchive(release with{ExeSha256=new string('0',64)},zip));
        Assert.Throws<InvalidDataException>(()=>AgentAcquisition.VerifyArchive(release with{ArchiveSha256=new string('0',64)},zip));
    }
    [Theory]
    [InlineData("../ngrok.exe",false)]
    [InlineData("nested/ngrok.exe",false)]
    [InlineData("ngrok.exe",true)]
    public void UnapprovedZipLayoutRejected(string name,bool extra)
    {var zip=Zip(name,extra);Assert.Throws<InvalidDataException>(()=>AgentAcquisition.VerifyArchive(Release(zip),zip));}
    [Theory]
    [InlineData("https://evil.invalid/ngrok-v3-stable-windows-amd64.zip")]
    [InlineData("http://bin.equinox.io/ngrok-v3-stable-windows-amd64.zip")]
    [InlineData("https://bin.equinox.io/ngrok-v3-stable-windows-amd64.zip?x=1")]
    public void UnapprovedDownloadSourceRejected(string url)=>Assert.False((Release(Zip()) with{DownloadUri=new Uri(url)}).IsValid);
    [Fact]
    public void ConfigOnlyUsesFixedLoopbackAndDisablesInspection()
    {
        string config=TunnelLaunchPolicy.BuildConfig(new Uri("https://fixture.ngrok-free.app/"));
        Assert.Contains("addr: http://127.0.0.1:3978",config);Assert.Contains("web_addr: false",config);
        Assert.Contains("inspect: false",config);Assert.Contains("update_check: false",config);
        Assert.Contains("remote_management: false",config);Assert.DoesNotContain("authtoken",config);
    }
    [Theory]
    [InlineData("http://fixture.ngrok-free.app/")]
    [InlineData("https://fixture.ngrok-free.app.evil.invalid/")]
    [InlineData("https://fixture.ngrok-free.app/path")]
    [InlineData("https://fixture.ngrok-free.app:444/")]
    [InlineData("https://user@fixture.ngrok-free.app/")]
    public void UnsafeOriginRejected(string url)=>Assert.Throws<InvalidOperationException>(()=>TunnelLaunchPolicy.BuildConfig(new Uri(url)));
    [Fact]
    public void LaunchRequiresAllEvidenceAndTokenNeverInArguments()
    {
        string exe=Path.Combine(Path.GetTempPath(),"ngrok.exe"),config=Path.Combine(Path.GetTempPath(),"ngrok.yml");
        var evidence=new TunnelLaunchEvidence(true,true,true,true,true,true,true,true);
        Assert.Throws<InvalidOperationException>(()=>TunnelLaunchPolicy.BuildLaunch(exe,config,"fixture-only",evidence with{OwnedProcessLifetimeVerified=false}));
        var launch=TunnelLaunchPolicy.BuildLaunch(exe,config,"fixture-only",evidence);
        Assert.False(launch.UseShellExecute);Assert.Equal("fixture-only",launch.Environment["NGROK_AUTHTOKEN"]);
        Assert.DoesNotContain("fixture-only",launch.ArgumentList);
        Assert.Equal(new[]{"start","teams","--config",config},launch.ArgumentList.ToArray());
    }
    private sealed class FixturePaths(bool approved):IProtectedPathVerifier
    {
        public bool IsApproved(string path,bool directory)=>approved;
    }
    [Fact]
    public void StageVerifiedBinaryAndRefuseOverwrite()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-stage-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            byte[] zip=Zip();var release=Release(zip);var paths=new FixturePaths(true);
            string path=AgentAcquisition.StageNew(release,zip,folder,paths);
            Assert.Equal(Path.Combine(folder,"ngrok.exe"),path);
            Assert.Equal(Binary,File.ReadAllBytes(path));
            Assert.True(AgentAcquisition.VerifyExisting(release,path,paths));
            Assert.Throws<IOException>(()=>AgentAcquisition.StageNew(release,zip,folder,paths));
            Assert.Single(System.IO.Directory.GetFiles(folder));
            File.WriteAllBytes(path,[0x4D,0x5A,9]);
            Assert.False(AgentAcquisition.VerifyExisting(release,path,paths));
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
    [Fact]
    public void UnapprovedStagingPathLeavesNoFiles()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-stage-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            byte[] zip=Zip();var release=Release(zip);
            Assert.Throws<InvalidOperationException>(()=>AgentAcquisition.StageNew(release,zip,folder,new FixturePaths(false)));
            Assert.Empty(System.IO.Directory.GetFiles(folder));
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
    [Fact]
    public void RestartDelayIsBounded()
    {
        Assert.Equal(TimeSpan.FromSeconds(2),TunnelLaunchPolicy.RetryDelay(1,0));
        Assert.Equal(TimeSpan.FromSeconds(60),TunnelLaunchPolicy.RetryDelay(100,1000));
    }

    [Fact]
    public void PublisherDenialPreventsPromotionAndExistingBinaryIsPreserved()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-stage-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var zip=Zip();var release=Release(zip);var paths=new FixturePaths(true);
            Assert.Throws<InvalidDataException>(()=>AgentAcquisition.StageNewApproved(release,zip,folder,paths,()=>true,_=>false));
            Assert.Empty(System.IO.Directory.GetFiles(folder));
            Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisition.StageNewApproved(release,zip,folder,paths,()=>false,_=>true));
            string final=AgentAcquisition.StageNewApproved(release,zip,folder,paths,()=>true,_=>true);
            Assert.Throws<IOException>(()=>AgentAcquisition.StageNewApproved(release,zip,folder,paths,()=>true,_=>true));
            Assert.Equal(Binary,File.ReadAllBytes(final));
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
    [Fact]
    public void ReleaseApprovalBindsHostInstallationVersionHashAndExpiry()
    {
        var release=Release(Zip());var install=Guid.NewGuid();
        var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
        byte[] bytes=System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new{version=1,approvalId=Guid.NewGuid(),installationId=install,
            provenanceReference=Guid.NewGuid(),termsReference=Guid.NewGuid(),endpointProtectionReference=Guid.NewGuid(),host="FIXTURE",
            issuedUtc=now.ToString("O"),expiresUtc=now.AddMinutes(30).ToString("O"),downloadUri=release.DownloadUri.ToString(),
            agentVersion=release.Version,archiveSha256=release.ArchiveSha256,exeSha256=release.ExeSha256,allowUnsigned=false});
        var approved=AgentAcquisitionApproval.Parse(bytes,"FIXTURE",install,release.Version,release.ExeSha256,now);
        Assert.False(approved.AllowUnsigned);
        Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisitionApproval.Parse(bytes,"OTHER",install,release.Version,release.ExeSha256,now));
        Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisitionApproval.Parse(bytes,"FIXTURE",Guid.NewGuid(),release.Version,release.ExeSha256,now));
        Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisitionApproval.Parse(bytes,"FIXTURE",install,"3.1.0",release.ExeSha256,now));
        Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisitionApproval.Parse(bytes,"FIXTURE",install,release.Version,new string('0',64),now));
        Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisitionApproval.Parse(bytes,"FIXTURE",install,release.Version,release.ExeSha256,now.AddHours(1)));
    }

    [Fact]
    public void NativeStagingWriterRunsOnlyAfterCurrentApprovalAndRetainsUncertainFile()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-native-stage-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var zip=Zip();var release=Release(zip);var paths=new FixturePaths(true);int created=0;
            FileStream NewFile(string path){created++;return new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None);}
            Assert.Throws<UnauthorizedAccessException>(()=>AgentAcquisition.StageNewApproved(release,zip,folder,paths,()=>false,_=>true,NewFile));
            Assert.Equal(0,created);
            Assert.Throws<InvalidDataException>(()=>AgentAcquisition.StageNewApproved(release,zip,folder,paths,()=>true,_=>false,NewFile));
            Assert.Equal(1,created);
            Assert.False(File.Exists(Path.Combine(folder,"ngrok.exe")));
            Assert.Single(System.IO.Directory.GetFiles(folder));
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
    [Fact]
    public void ApprovalRevocationDuringTrustCheckPreventsPromotion()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-revoked-stage-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var zip=Zip();var release=Release(zip);bool current=true;
            Assert.Throws<InvalidDataException>(()=>AgentAcquisition.StageNewApproved(release,zip,folder,new FixturePaths(true),
                ()=>current,_=>{current=false;return true;}));
            Assert.False(File.Exists(Path.Combine(folder,"ngrok.exe")));
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }

    [Theory]
    [InlineData(@"C:\Program Files\TeamsADBot\runtime\ngrok.exe",FirstRunAgentSource.OfficialDownload)]
    [InlineData(@"D:\ApprovedVendor\ngrok.exe",FirstRunAgentSource.ExistingProtected)]
    public void FirstRunChoosesOnlyFixedDownloadOrExternalExisting(string path,FirstRunAgentSource expected)
        =>Assert.Equal(expected,FirstRunAgentPath.Select(path,@"C:\Program Files\TeamsADBot",@"C:\ProgramData\TeamsADBot"));

    [Theory]
    [InlineData(@"\\server\share\ngrok.exe")]
    [InlineData(@"\\?\C:\Approved\ngrok.exe")]
    [InlineData(@"C:relative\ngrok.exe")]
    [InlineData(@"C:\Approved\..\ngrok.exe")]
    [InlineData(@"C:\Approved\ngrok.exe:stream")]
    [InlineData(@"C:\Approved.\ngrok.exe")]
    [InlineData(@"C:\ProgramData\TeamsADBot\logs\ngrok.exe")]
    [InlineData(@"C:\Program Files\TeamsADBot\other\ngrok.exe")]
    [InlineData(@"C:\Approved\other.exe")]
    public void FirstRunRejectsUnsafeOrAppOwnedExternalPath(string path)
        =>Assert.Throws<ArgumentException>(()=>FirstRunAgentPath.Select(path,@"C:\Program Files\TeamsADBot",@"C:\ProgramData\TeamsADBot"));

    [Fact]
    public void ExistingAgentAuditBindsModeAndPathDigest()
    {
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-agent-audit-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var ledger=new TeamsADBot.Core.Audit.OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
            var now=new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero);
            const string sid="S-1-5-21-1-2-3-1001";
            var approval=new AgentAcquisitionApproval(Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid(),Guid.NewGuid(),
                "FIXTURE",now,now.AddMinutes(30),Release(Zip()),false);
            string digest=Hash([1,2,3]);
            Assert.Throws<InvalidDataException>(()=>ledger.RecordAgentAcquisition(approval,()=>sid,()=>true,false,now,"EXISTING"));
            ledger.RecordAgentAcquisition(approval,()=>sid,()=>true,false,now,"EXISTING",digest);
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAgentAcquisition(approval,()=>sid,()=>true,true,now,"EXISTING",Hash([4,5,6])));
            Assert.Throws<InvalidOperationException>(()=>ledger.RecordAgentAcquisition(approval,()=>sid,()=>true,true,now));
            Assert.NotEmpty(ledger.RecordAgentAcquisition(approval,()=>sid,()=>true,true,now,"EXISTING",digest));
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
}
