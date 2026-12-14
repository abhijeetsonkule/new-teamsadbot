using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Setup;

internal static class WindowsEngineerDraft
{
    internal static string Stage(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,IReadOnlyList<EngineerCandidate> candidates,
        OperationLedger ledger,Func<bool> authorized,string sid)
    {
        var layout=plan.Layout;string folder=Path.Combine(layout.DataRoot,"diagnostics");
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        bool Current()=>authorized()&&dirs.VerifyDirectory(folder,InstallDirectoryAccess.AdministratorsOnly);
        string? Admin()=>Current()?sid:null;
        if(!Current())throw new UnauthorizedAccessException();
        byte[] next=EngineerDraftRevision.Build(draft,candidates);
        byte[]? encrypted=null;
        try
        {
            string oldHash=Convert.ToHexString(SHA256.HashData(draft.Span)),newHash=Convert.ToHexString(SHA256.HashData(next));
            Guid key=Guid.NewGuid();
            ledger.RecordManagerChange(key,"ENGINEER_DRAFT","PREPARED",oldHash,newHash,Admin,Current,DateTimeOffset.UtcNow);
            encrypted=ProtectedConfigurationEnvelope.Encrypt(next);
            string name="engineer-proposal-"+key.ToString("N")+".enc",file=Path.Combine(folder,name);
            if(!Current())throw new UnauthorizedAccessException();
            using(var stream=new FileInfo(file).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,BackupFilePolicy.BuildSecurity()))
            {stream.Write(encrypted);stream.Flush(true);}
            if(!Current()||!WindowsLocalInstallApproval.ProtectedPath(file,plan.AccountSid))throw new UnauthorizedAccessException();
            using var read=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read);
            BackupFilePolicy.VerifyCiphertext(read,encrypted.Length,Convert.ToHexString(SHA256.HashData(encrypted)));
            string receipt=ledger.RecordManagerChange(key,"ENGINEER_DRAFT","APPLIED",oldHash,newHash,Admin,Current,DateTimeOffset.UtcNow);
            return name+"; receipt "+receipt+". Proposal only; installed config unchanged.";
        }
        finally{CryptographicOperations.ZeroMemory(next);if(encrypted is not null)CryptographicOperations.ZeroMemory(encrypted);}
    }
}
