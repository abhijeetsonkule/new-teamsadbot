using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Management;

namespace TeamsADBot.App.Setup;

// Protected bootstrap candidate. No caller or permission activation. Pending
// or promoted files without complete current-policy proof are retained for
// explicit reconciliation; never adopt or overwrite them.
[SupportedOSPlatform("windows")]
internal static class WindowsLocalRoleRecordStore
{
    internal const string PendingName="local-roles.enc.pending";
    internal const string FinalName="local-roles.enc";
    internal static string StageInitial(ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        LocalManagerRoleRecord record,Func<LocalManagerRoleRecord,bool> approved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(mutex);
        ArgumentNullException.ThrowIfNull(record);ArgumentNullException.ThrowIfNull(approved);
        string root=plan.Layout.DataRoot;
        string pending=Path.Combine(root,PendingName);
        string final=Path.Combine(root,FinalName);
        var verifier=new WindowsConfigPathVerifier(root,plan.AccountSid);
        void Check()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            if(!mutex.IsHeld()||impersonated is not null||identity.User?.Value!=record.ActorSid||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)||
                record.Snapshot.ServiceSid!=plan.AccountSid||record.Snapshot.Revision!=1||
                !record.Snapshot.Grants.Values.Contains(LocalManagerRole.Administrator)||
                !plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)||
                !new InstallDirectoryAcl(plan.AccountSid).VerifyDirectory(root,InstallDirectoryAccess.ServiceRead)||
                LocalPreflight.ReadServiceState()!=ObservedServiceState.Stopped||
                !approved(record))
                throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_BLOCKED");
            RequireAbsent(final);
        }
        Check();RequireAbsent(pending);
        byte[] encoded=record.Encode();
        try
        {
            Check();
            using(var file=new FileInfo(pending).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,
                4096,FileOptions.WriteThrough,EmergencyMarkerProvisioning.BuildSecurity(plan.AccountSid)))
            {
                file.Write(encoded);file.Flush(true);
                file.Position=0;byte[] actual=new byte[encoded.Length];
                try
                {
                    if(file.Length!=encoded.Length)throw new IOException("LOCAL_ROLE_RECORD_READBACK");
                    file.ReadExactly(actual);
                    if(!CryptographicOperations.FixedTimeEquals(encoded,actual)||
                        !record.SameAs(LocalManagerRoleRecord.Decode(actual,plan.AccountSid)))
                        throw new IOException("LOCAL_ROLE_RECORD_READBACK");
                }
                finally{CryptographicOperations.ZeroMemory(actual);}
            }
            Check();
            // Explicit protected ACL, no inherited or additional grants.
            if(!verifier.IsApproved(pending,false)||!ExactFileAcl(pending,plan.AccountSid))
                throw new UnauthorizedAccessException("LOCAL_ROLE_RECORD_ACL");
            using var read=new FileStream(pending,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(read.Length!=encoded.Length||!CryptographicOperations.FixedTimeEquals(SHA256.HashData(read),SHA256.HashData(encoded)))
                throw new IOException("LOCAL_ROLE_RECORD_READBACK");
            Check();
            return Convert.ToHexString(SHA256.HashData(encoded));
        }
        finally{CryptographicOperations.ZeroMemory(encoded);}
    }
    // Native candidate: no SCM changes and no role reader. The independently
    // reviewed stopped/disabled service ownership and effective parent rights
    // must be supplied by a trusted local maintenance caller, not GUI input.
    // Any failure after the move leaves the final file for reconciliation.
    internal static void PromoteInitial(ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,
        PreparedLocalRoleBootstrap receipt,Func<LocalManagerRoleRecord,string,bool> approved,
        Func<bool> stoppedServiceOwnershipVerified,Func<string,bool> effectiveParentApproved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(mutex);
        ArgumentNullException.ThrowIfNull(receipt);ArgumentNullException.ThrowIfNull(approved);
        ArgumentNullException.ThrowIfNull(stoppedServiceOwnershipVerified);ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        var record=receipt.Record;
        string root=plan.Layout.DataRoot;
        string pending=Path.Combine(root,PendingName),final=Path.Combine(root,FinalName);
        var verifier=new WindowsConfigPathVerifier(root,plan.AccountSid);
        var dirs=new InstallDirectoryAcl(plan.AccountSid);
        var auditPolicy=new AuditStorageFilePolicy(plan.AccountSid);
        LocalManagerPeer? CurrentPeer()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return impersonated is null&&identity.User is not null
                ?new LocalManagerPeer(identity.User.Value,new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)):null;
        }
        bool Current()=>mutex.IsHeld()&&CurrentPeer()==new LocalManagerPeer(record.ActorSid,true)&&
            record.Snapshot.ServiceSid==plan.AccountSid&&record.Snapshot.Revision==1&&
            record.Snapshot.Grants.Values.Contains(LocalManagerRole.Administrator)&&
            plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories)&&
            effectiveParentApproved(root)&&dirs.VerifyDirectory(root,InstallDirectoryAccess.ServiceRead)&&
            LocalPreflight.ReadServiceState()==ObservedServiceState.Stopped&&stoppedServiceOwnershipVerified()&&
            auditPolicy.VerifyExisting(plan.Layout)&&approved(record,receipt.PendingSha256);
        void Check()
        {
            if(!Current())throw new UnauthorizedAccessException("LOCAL_ROLE_BOOTSTRAP_APPLY_BLOCKED");
        }
        void VerifyFile(string path)
        {
            Check();
            if(!verifier.IsApproved(path,false)||!ExactFileAcl(path,plan.AccountSid))
                throw new UnauthorizedAccessException("LOCAL_ROLE_RECORD_ACL");
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <1 or >LocalManagerRoleRecord.MaximumEnvelope)throw new IOException("LOCAL_ROLE_RECORD_READBACK");
            byte[] bytes=new byte[(int)file.Length];
            try
            {
                file.ReadExactly(bytes);
                if(Convert.ToHexString(SHA256.HashData(bytes))!=receipt.PendingSha256||
                    !record.SameAs(LocalManagerRoleRecord.Decode(bytes,plan.AccountSid)))
                    throw new IOException("LOCAL_ROLE_RECORD_READBACK");
                Check();
            }
            finally{CryptographicOperations.ZeroMemory(bytes);}
        }
        bool FinalVerified()
        {
            RequireAbsent(pending);VerifyFile(final);return true;
        }
        Check();RequireAbsent(final);VerifyFile(pending);
        var ledger=OperationLedger.ForRetainedStorage(plan.Layout.AuditDatabase,Current);
        if(!ledger.HasPreparedLocalRoleBootstrap(receipt))
            throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_INTENT_MISSING");
        Check();RequireAbsent(final);VerifyFile(pending);
        // Same-directory move, no overwrite. Service remains stopped. If a
        // later check or commit fails, never retry or roll back blindly.
        File.Move(pending,final,false);
        if(!FinalVerified())throw new IOException("LOCAL_ROLE_RECORD_READBACK");
        ledger.RecordAppliedLocalRoleBootstrap(receipt,CurrentPeer,approved,Current,FinalVerified,DateTimeOffset.UtcNow);
        if(!ledger.HasAppliedLocalRoleBootstrap(receipt)||!FinalVerified())
            throw new InvalidOperationException("LOCAL_ROLE_BOOTSTRAP_RECONCILE");
    }
    private static void RequireAbsent(string path)
    {
        try{_=File.GetAttributes(path);}
        catch(FileNotFoundException){return;}
        catch(DirectoryNotFoundException){return;}
        throw new InvalidOperationException("LOCAL_ROLE_RECORD_EXISTS");
    }
    private static bool ExactFileAcl(string path,string sid)
    {
        var actual=new RawSecurityDescriptor(new FileInfo(path)
            .GetAccessControl(AccessControlSections.Owner|AccessControlSections.Access).GetSecurityDescriptorBinaryForm(),0);
        var expected=new RawSecurityDescriptor(EmergencyMarkerProvisioning.BuildSecurity(sid).GetSecurityDescriptorBinaryForm(),0);
        if(actual.Owner is null||actual.Owner.Value is not ("S-1-5-32-544" or "S-1-5-18")||
            (actual.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||
            actual.DiscretionaryAcl is not RawAcl acl||expected.DiscretionaryAcl is not RawAcl required||acl.Count!=required.Count)return false;
        var masks=new Dictionary<string,int>(StringComparer.Ordinal);
        foreach(GenericAce item in required)
        {
            if(item is not CommonAce ace)return false;
            masks.Add(ace.SecurityIdentifier.Value,ace.AccessMask);
        }
        foreach(GenericAce item in acl)
            if(item is not CommonAce ace||ace.IsCallback||ace.AceFlags!=AceFlags.None||ace.AceQualifier!=AceQualifier.AccessAllowed||
                !masks.Remove(ace.SecurityIdentifier.Value,out int mask)||ace.AccessMask!=mask)return false;
        return masks.Count==0;
    }
}
