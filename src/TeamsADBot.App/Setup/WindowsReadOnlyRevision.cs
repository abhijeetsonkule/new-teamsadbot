using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Setup;

// All operations run inside the existing elevated mapped-admin stopped/
// disabled maintenance transaction. The baseline is pinned by the caller.
internal static class WindowsReadOnlyRevision
{
    private static string PathFor(ServiceRegistrationPlan plan)=>Path.Combine(plan.Layout.DataRoot,ReadOnlyRuntimeRevision.FileName);
    internal static bool Footprint(InstallLayoutPlan layout)
    {
        try{_=File.GetAttributes(Path.Combine(layout.DataRoot,ReadOnlyRuntimeRevision.FileName));return true;}
        catch(FileNotFoundException){return false;}catch(DirectoryNotFoundException){return false;}catch{return true;}
    }
    private static bool Protected(ServiceRegistrationPlan plan,string path)=>
        new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid).IsApproved(path,false)&&
        WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
    private static byte[] Read(FileStream f,int max)
    {
        if(f.Length<1||f.Length>max)throw new InvalidDataException("READ_ONLY_REVISION_SIZE");
        f.Position=0;byte[] bytes=new byte[(int)f.Length];f.ReadExactly(bytes);return bytes;
    }
    private static (ReadOnlyRuntimeRevision? Revision,string Digest) Current(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> baseline,OperationLedger ledger)
    {
        string hash=ReadOnlyRuntimeRevision.Digest(baseline.Span);
        if(!Footprint(plan.Layout))
        {
            if(ledger.HasReadOnlyRevisionHistory())throw new InvalidOperationException("READ_ONLY_REVISION_MISSING");
            return (null,hash);
        }
        string path=PathFor(plan);
        if(!Protected(plan,path))throw new UnauthorizedAccessException("READ_ONLY_REVISION_ACL");
        using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        byte[] bytes=Read(f,ReadOnlyRuntimeRevision.MaxBytes);string digest=ReadOnlyRuntimeRevision.Digest(bytes);
        var package=ReadOnlyRuntimeRevision.Parse(bytes);
        if(package.BaselineSha256!=hash||!Protected(plan,path)||!ledger.IsCurrentReadOnlyRevision(digest))
            throw new InvalidOperationException("READ_ONLY_REVISION_RECONCILE");
        return (package,digest);
    }
    internal static IReadOnlyList<EngineerCandidate> ReadRoster(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> baseline,OperationLedger ledger)
    {
        var (prior,_)=Current(plan,baseline,ledger);
        if(prior is null||prior.Revoked)return EngineerDraftRevision.Read(baseline);
        byte[] plain=ProtectedConfigurationEnvelope.Decrypt(prior.ConfigEnvelope!);
        try{ReadOnlyRuntimeRevision.ValidateAgainst(baseline,plain,prior.Revision);return ReadOnlyRuntimeRevision.ReadRoster(plain);}
        finally{CryptographicOperations.ZeroMemory(plain);}
    }
    internal static string Prepare(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> baseline,IReadOnlyList<EngineerCandidate> candidates,
        OperationLedger ledger,Func<bool> authorized,string sid)
    {
        if(!authorized())throw new UnauthorizedAccessException();
        var (prior,oldDigest)=Current(plan,baseline,ledger);
        long revision=checked((prior?.Revision??1)+1);
        byte[] plain=ReadOnlyRuntimeRevision.Build(baseline,revision,candidates);
        byte[]? encrypted=null;
        try
        {
            encrypted=ProtectedConfigurationEnvelope.Encrypt(plain);
            string digest=ReadOnlyRuntimeRevision.Digest(encrypted);
            Guid key=Guid.NewGuid();string path=Path.Combine(plan.Layout.DataRoot,"diagnostics","read-only-candidate-"+key.ToString("N")+".enc");
            string? Admin()=>authorized()?sid:null;
            ledger.RecordManagerChange(key,"ENGINEER_DRAFT","PREPARED",oldDigest,digest,Admin,authorized,DateTimeOffset.UtcNow);
            if(!authorized())throw new UnauthorizedAccessException();
            using(var f=new FileInfo(path).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))
            {f.Write(encrypted);f.Flush(true);}
            if(!WindowsLocalInstallApproval.ProtectedPath(path,plan.AccountSid))throw new UnauthorizedAccessException();
            using var read=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(ReadOnlyRuntimeRevision.Digest(Read(read,512*1024))!=digest)throw new IOException("READ_ONLY_CANDIDATE_READBACK");
            ledger.RecordManagerChange(key,"ENGINEER_DRAFT","APPLIED",oldDigest,digest,Admin,authorized,DateTimeOffset.UtcNow);
            return "Candidate only; revision "+revision+"; encrypted SHA-256 "+digest+"; file "+path+". Obtain independent scoped approval before publishing.";
        }
        finally{CryptographicOperations.ZeroMemory(plain);if(encrypted is not null)CryptographicOperations.ZeroMemory(encrypted);}
    }
    internal static string Apply(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> baseline,LocalRoleApproval local,
        string candidatePath,string approvalPath,OperationLedger ledger,Func<bool> authorized,string sid)
    {
        if(!authorized()||!WindowsLocalInstallApproval.ProtectedPath(candidatePath,plan.AccountSid)||
            !WindowsLocalInstallApproval.ProtectedPath(approvalPath,plan.AccountSid))throw new UnauthorizedAccessException();
        using var candidate=new FileStream(candidatePath,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var approval=new FileStream(approvalPath,FileMode.Open,FileAccess.Read,FileShare.Read);
        byte[] encoded=Read(candidate,512*1024),evidence=Read(approval,32768);
        byte[] plain=ProtectedConfigurationEnvelope.Decrypt(encoded);
        try
        {
            var (prior,digest)=Current(plan,baseline,ledger);
            long revision=checked((prior?.Revision??1)+1);
            ReadOnlyRuntimeRevision.ValidateAgainst(baseline,plain,revision);
            string configHash=ReadOnlyRuntimeRevision.Digest(encoded),approvalHash=ReadOnlyRuntimeRevision.Digest(evidence);
            var policy=ReadOnlyPilotPolicy.Parse(evidence,plain,Environment.MachineName,plan.AccountSid,local.InstallationReference,
                plan.ExecutableSha256.ToUpperInvariant(),configHash,DateTimeOffset.UtcNow);
            bool Approved()=>authorized()&&DateTimeOffset.UtcNow<policy.ExpiresUtc&&
                WindowsLocalInstallApproval.ProtectedPath(candidatePath,plan.AccountSid)&&WindowsLocalInstallApproval.ProtectedPath(approvalPath,plan.AccountSid)&&
                ReadOnlyRuntimeRevision.Digest(Read(candidate,512*1024))==configHash&&ReadOnlyRuntimeRevision.Digest(Read(approval,32768))==approvalHash;
            var next=new ReadOnlyRuntimeRevision(revision,ReadOnlyRuntimeRevision.Digest(baseline.Span),encoded,evidence);
            return Publish(plan,next,prior,digest,ledger,Approved,sid,policy.ApprovalId);
        }
        finally{CryptographicOperations.ZeroMemory(plain);CryptographicOperations.ZeroMemory(encoded);}
    }
    internal static string Revoke(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> baseline,OperationLedger ledger,Func<bool> authorized,string sid)
    {
        if(!authorized())throw new UnauthorizedAccessException();
        var (prior,digest)=Current(plan,baseline,ledger);
        if(prior is null||prior.Revoked)return "No active runtime revision.";
        return Publish(plan,new(checked(prior.Revision+1),prior.BaselineSha256,null,null),prior,digest,ledger,authorized,sid,Guid.NewGuid());
    }
    private static string Publish(ServiceRegistrationPlan plan,ReadOnlyRuntimeRevision next,ReadOnlyRuntimeRevision? prior,string oldDigest,
        OperationLedger ledger,Func<bool> authorized,string sid,Guid key)
    {
        string path=PathFor(plan),pending=Path.Combine(plan.Layout.DataRoot,"read-only-"+key.ToString("N")+".pending");
        string backup=Path.Combine(plan.Layout.DataRoot,"diagnostics","read-only-prior-"+key.ToString("N")+".json");
        byte[] bytes=next.Encode();string digest=ReadOnlyRuntimeRevision.Digest(bytes);
        string? Admin()=>authorized()?sid:null;
        bool Matches(string file,string expected)
        {
            if(!Protected(plan,file))return false;
            using var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
            return ReadOnlyRuntimeRevision.Digest(Read(f,ReadOnlyRuntimeRevision.MaxBytes))==expected;
        }
        if(!authorized())throw new UnauthorizedAccessException();
        ledger.RecordManagerChange(key,"READ_ONLY_CONFIG","PREPARED",oldDigest,digest,Admin,authorized,DateTimeOffset.UtcNow);
        try
        {
            if(!authorized())throw new UnauthorizedAccessException();
            using(var f=new FileInfo(pending).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,
                EmergencyMarkerProvisioning.BuildSecurity(plan.AccountSid))){f.Write(bytes);f.Flush(true);}
            if(!authorized()||!Matches(pending,digest))throw new UnauthorizedAccessException();
            if(prior is null)
            {
                if(Footprint(plan.Layout))throw new InvalidOperationException("READ_ONLY_REVISION_CHANGED");
                File.Move(pending,path,false);
            }
            else
            {
                if(!Matches(path,oldDigest)||File.Exists(backup))throw new InvalidOperationException("READ_ONLY_REVISION_CHANGED");
                File.Replace(pending,path,backup,false);
            }
            if(!Matches(path,digest)||!authorized())throw new InvalidOperationException("READ_ONLY_REVISION_READBACK");
            string receipt=ledger.RecordManagerChange(key,"READ_ONLY_CONFIG","APPLIED",oldDigest,digest,Admin,authorized,DateTimeOffset.UtcNow);
            if(!ledger.IsCurrentReadOnlyRevision(digest))throw new InvalidOperationException("READ_ONLY_REVISION_RECEIPT");
            return (next.Revoked?"Revoked; closed mode on next START.":"Approved read-only revision published; next START required.")+
                " Revision "+next.Revision+"; receipt "+receipt+". Writes remain disabled.";
        }
        catch
        {
            try{ledger.RecordManagerChange(key,"READ_ONLY_CONFIG","OUTCOME_UNKNOWN",oldDigest,digest,Admin,authorized,DateTimeOffset.UtcNow);}catch{}
            throw;
        }
    }
}
