using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Security;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;

namespace TeamsADBot.App.Setup;

// Concrete first stage of §16.1, not a completed install. No GUI caller yet.
// All native staging steps, including configuration, share the thread-owned mutex.
[SupportedOSPlatform("windows")]
internal static class WindowsFreshInstallStaging
{
    internal static FreshStagingResult Stage(ServiceRegistrationPlan plan,Func<bool> installationApproved,
        Func<string,bool> effectiveParentApproved,Func<bool> artifactApproved,ReadOnlyMemory<byte> disabledDraft,
        Func<bool> configurationApproved,Func<bool> retainedAuditProvisioningApproved)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(installationApproved);
        ArgumentNullException.ThrowIfNull(effectiveParentApproved);ArgumentNullException.ThrowIfNull(artifactApproved);
        ArgumentNullException.ThrowIfNull(configurationApproved);ArgumentNullException.ThrowIfNull(retainedAuditProvisioningApproved);
        if(disabledDraft.IsEmpty||disabledDraft.Length>256*1024)throw new InvalidDataException("INSTALL_CONFIG_SIZE");
        byte[] draft=disabledDraft.ToArray();
        try
        {
            using var mutex=WindowsInstallerMutex.Acquire();
            return StageOwned(plan,mutex,installationApproved,effectiveParentApproved,artifactApproved,draft,configurationApproved,retainedAuditProvisioningApproved);
        }
        finally{CryptographicOperations.ZeroMemory(draft);}
    }
    private static FreshStagingResult StageOwned(ServiceRegistrationPlan plan,WindowsInstallerMutex mutex,Func<bool> installationApproved,
        Func<string,bool> effectiveParentApproved,Func<bool> artifactApproved,ReadOnlyMemory<byte> draft,
        Func<bool> configurationApproved,Func<bool> retainedAuditProvisioningApproved)
    {
        bool Current()
        {
            using var impersonated=WindowsIdentity.GetCurrent(true);
            using var identity=WindowsIdentity.GetCurrent();
            return mutex.IsHeld()&&impersonated is null&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)&&
                installationApproved()&&artifactApproved()&&configurationApproved()&&retainedAuditProvisioningApproved()&&LocalPreflight.ReadServiceState()==ObservedServiceState.Absent;
        }
        void Precheck()
        {
            if(!OperatingSystem.IsWindowsVersionAtLeast(10,0,22000)||
                RuntimeInformation.OSArchitecture!=Architecture.X64||RuntimeInformation.ProcessArchitecture!=Architecture.X64||
                !plan.Layout.Directories.SequenceEqual(LocalPreflight.Layout().Directories))
                throw new InvalidOperationException("INSTALL_PLATFORM_OR_LAYOUT_INVALID");
            WindowsFreshInstallConfiguration.VerifyIdentity(plan,draft);
            string sourcePath=Environment.ProcessPath??throw new InvalidOperationException("INSTALL_SOURCE_UNAVAILABLE");
            using var source=new FileStream(sourcePath,FileMode.Open,FileAccess.Read,FileShare.Read);
            InstallArtifactCopy.Verify(source,plan.ExecutableSha256);
            foreach(string root in new[]{plan.Layout.ProgramRoot,plan.Layout.DataRoot})
            {
                if(File.Exists(root)||System.IO.Directory.Exists(root)||!effectiveParentApproved(Path.GetDirectoryName(root)!))
                    throw new InvalidOperationException("INSTALL_EXISTING_OR_PARENT_UNAPPROVED");
                var drive=new DriveInfo(Path.GetPathRoot(root)!);
                if(drive.DriveFormat!="NTFS"||drive.AvailableFreeSpace<source.Length+128L*1024*1024)
                    throw new InvalidOperationException("INSTALL_STORAGE_UNAVAILABLE");
            }
        }
        return FreshInstallStaging.Run(Current,Precheck,
            ()=>WindowsInstallDirectories.CreateFresh(plan.Layout,plan.AccountSid,effectiveParentApproved,Current()),
            ()=>WindowsEmergencyMarkerProvisioning.CreateFresh(plan.Layout,plan.AccountSid,Current(),effectiveParentApproved),
            ()=>WindowsInstallArtifact.CopyCurrentExecutable(plan,Current,effectiveParentApproved,artifactApproved),()=>VerifyStagedFiles(plan,draft),
            ()=>WindowsFreshInstallConfiguration.WriteFresh(plan,draft,Current,effectiveParentApproved),
            ()=>WindowsFreshInstallAudit.CreateFresh(plan,Current,effectiveParentApproved),
            ()=>WindowsFreshInstallAudit.PrepareRetainedServiceFiles(plan,mutex,Current,effectiveParentApproved));
    }
    private static void VerifyStagedFiles(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> draft,bool requireEmpty=true)
    {
            var acl=new InstallDirectoryAcl(plan.AccountSid);
            if(plan.Layout.Directories.Any(d=>!acl.VerifyDirectory(d.Path,d.Access)))
                throw new InvalidOperationException("INSTALL_DIRECTORY_ACL_MISMATCH");
            var program=new WindowsConfigPathVerifier(plan.Layout.ProgramRoot,plan.AccountSid);
            var data=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
            if(!program.IsApproved(plan.Layout.Executable,false)||!data.IsApproved(plan.Layout.EmergencyMarker,false)||!data.IsApproved(plan.Layout.Config,false))
                throw new InvalidOperationException("INSTALL_FILE_ACL_MISMATCH");
            using var image=new FileStream(plan.Layout.Executable,FileMode.Open,FileAccess.Read,FileShare.Read);
            InstallArtifactCopy.Verify(image,plan.ExecutableSha256);
            using var marker=new FileStream(plan.Layout.EmergencyMarker,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(marker.Length!=1||marker.ReadByte()!=1)throw new InvalidOperationException("INSTALL_STOP_MARKER_INVALID");
            using var config=new FileStream(plan.Layout.Config,FileMode.Open,FileAccess.Read,FileShare.Read);
            FreshInstallConfiguration.Verify(config,draft,plan.AccountSid);
            if(requireEmpty)WindowsFreshInstallAudit.VerifyRetained(plan);
            else if(!new AuditStorageFilePolicy(plan.AccountSid).VerifyExisting(plan.Layout))
                throw new UnauthorizedAccessException("INSTALL_AUDIT_ACL_MISMATCH");
    }

    // Connected write-disabled transaction. All mutation and verification run
    // synchronously under one acquired native mutex. Local approval entry supplies current independent evidence.
    internal static DisabledInstallResult StageAndRegisterDisabled(ServiceRegistrationPlan plan,SecureString password,
        ReadOnlyMemory<byte> disabledDraft,Func<bool> installationApproved,Func<string,bool> effectiveParentApproved,
        Func<bool> artifactApproved,Func<bool> configurationApproved,Func<bool> retainedAuditProvisioningApproved,
        Func<bool> registrationApproved,Func<WindowsInstallerMutex,ServiceRegistrationEvidence> independentEvidence,Func<bool> serviceLogonProbeApproved,InstallAuditBinding auditBinding,Func<bool>? startupTrialApproved=null,Func<bool>? autoStartApproved=null,WindowsFreshAgentSession? agent=null)
    {
        ArgumentNullException.ThrowIfNull(plan);ArgumentNullException.ThrowIfNull(password);ArgumentNullException.ThrowIfNull(auditBinding);
        ArgumentNullException.ThrowIfNull(installationApproved);ArgumentNullException.ThrowIfNull(effectiveParentApproved);
        ArgumentNullException.ThrowIfNull(artifactApproved);ArgumentNullException.ThrowIfNull(configurationApproved);
        ArgumentNullException.ThrowIfNull(retainedAuditProvisioningApproved);ArgumentNullException.ThrowIfNull(registrationApproved);
        ArgumentNullException.ThrowIfNull(independentEvidence);ArgumentNullException.ThrowIfNull(serviceLogonProbeApproved);
        if(autoStartApproved is not null&&(startupTrialApproved is null||!autoStartApproved()))
            throw new UnauthorizedAccessException("SCM_AUTOSTART_UNAPPROVED");
        WindowsServiceRegistration.ValidatePassword(password);
        if(disabledDraft.IsEmpty||disabledDraft.Length>256*1024)throw new InvalidDataException("INSTALL_CONFIG_SIZE");
        byte[] draft=disabledDraft.ToArray();
        try
        {
            using var mutex=WindowsInstallerMutex.Acquire();
            bool Approved()
            {
                using var impersonated=WindowsIdentity.GetCurrent(true);
                using var identity=WindowsIdentity.GetCurrent();
                return mutex.IsHeld()&&impersonated is null&&new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)&&
                    installationApproved()&&artifactApproved()&&configurationApproved()&&retainedAuditProvisioningApproved()&&registrationApproved()&&serviceLogonProbeApproved();
            }
            OperationLedger? ledger=null;
            bool intentCommitted=false,outcomeCommitted=false,agentAcquired=false;
            bool AuditStorageCurrent()
            {
                using var impersonated=WindowsIdentity.GetCurrent(true);
                using var identity=WindowsIdentity.GetCurrent();
                return mutex.IsHeld()&&impersonated is null&&identity.User?.Value==auditBinding.AdministratorSid&&
                    new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)&&
                    new AuditStorageFilePolicy(plan.AccountSid).VerifyExisting(plan.Layout);
            }
            ServiceRegistrationEvidence Evidence()
            {
                if(!Approved())throw new UnauthorizedAccessException("SCM_PREREQUISITES_BLOCKED");
                var evidence=independentEvidence(mutex);
                if(!evidence.Ready)throw new UnauthorizedAccessException("SCM_PREREQUISITES_BLOCKED");
                if(!effectiveParentApproved(Path.GetDirectoryName(plan.Layout.ProgramRoot)!)||
                    !effectiveParentApproved(Path.GetDirectoryName(plan.Layout.DataRoot)!)||
                    !effectiveParentApproved(plan.Layout.ProgramRoot)||!effectiveParentApproved(plan.Layout.DataRoot))
                    throw new UnauthorizedAccessException("SCM_PARENT_UNAPPROVED");
                WindowsFreshInstallConfiguration.VerifyIdentity(plan,draft);
                VerifyStagedFiles(plan,draft,!intentCommitted);
                if(agentAcquired&&agent?.VerifyInstalled()!=true)throw new UnauthorizedAccessException("AGENT_INSTALL_READBACK");
                if(!Approved())throw new UnauthorizedAccessException("SCM_PREREQUISITES_BLOCKED");
                // Never synthesize independent effective ACL, audit or logon evidence.
                return evidence;
            }
            bool TrialApproved()=>Approved()&&(agent is null||agentAcquired&&agent.VerifyInstalled())&&startupTrialApproved is not null&&startupTrialApproved()&&independentEvidence(mutex).Ready&&
                effectiveParentApproved(Path.GetDirectoryName(plan.Layout.ProgramRoot)!)&&
                effectiveParentApproved(Path.GetDirectoryName(plan.Layout.DataRoot)!)&&
                effectiveParentApproved(plan.Layout.ProgramRoot)&&effectiveParentApproved(plan.Layout.DataRoot);
            bool FinalApproved()=>TrialApproved()&&autoStartApproved is not null&&autoStartApproved();
            var result=DisabledInstallTransaction.Run(()=>Approved()&&(startupTrialApproved is null||startupTrialApproved())&&
                (autoStartApproved is null||autoStartApproved()),
                ()=>StageOwned(plan,mutex,Approved,effectiveParentApproved,artifactApproved,draft,configurationApproved,retainedAuditProvisioningApproved),
                ()=>
                {
                    if(LocalPreflight.ReadServiceState()!=ObservedServiceState.Absent)
                        throw new InvalidOperationException("SCM_EXISTING_OR_UNKNOWN");
                    _=Evidence();
                    ledger=OperationLedger.ForRetainedStorage(plan.Layout.AuditDatabase,AuditStorageCurrent);
                    if(!Approved())throw new UnauthorizedAccessException("INSTALL_AUDIT_UNAPPROVED");
                    ledger.PrepareInstallAudit(auditBinding,DateTimeOffset.UtcNow);
                    intentCommitted=true;
                    if(agent is not null)
                    {
                        agent.Acquire(ledger,Approved,auditBinding.AdministratorSid);
                        agentAcquired=true;
                        _=Evidence();
                    }
                    if(!Approved())throw new UnauthorizedAccessException("INSTALL_AUDIT_UNAPPROVED");
                    WindowsServiceLogonProof.VerifyOnce(plan,password,draft,mutex,()=>Approved()&&independentEvidence(mutex).Ready);
                    WindowsServiceRegistration.RegisterDisabled(plan,password,mutex,Evidence,
                        startupTrialApproved is null?null:TrialApproved,draft,autoStartApproved is null?null:FinalApproved,
                        ()=>
                        {
                            if(!Approved()||(startupTrialApproved is not null&&!TrialApproved())||(autoStartApproved is not null&&!FinalApproved()))
                                throw new UnauthorizedAccessException("INSTALL_AUDIT_UNAPPROVED");
                            ledger.FinishInstallAudit(auditBinding,autoStartApproved is not null?InstallAuditOutcome.RunningWriteDisabled:
                                startupTrialApproved is not null?InstallAuditOutcome.TrialVerifiedStopped:InstallAuditOutcome.RegisteredDisabled,DateTimeOffset.UtcNow);
                            outcomeCommitted=true;
                        });
                });
            if(!result.RegisteredDisabled&&intentCommitted&&!outcomeCommitted&&ledger is not null)
            {
                try{ledger.FinishInstallAudit(auditBinding,InstallAuditOutcome.ReconciliationRequired,DateTimeOffset.UtcNow);outcomeCommitted=true;}
                catch(Exception ex) when(ex is not OutOfMemoryException){/* preserve unresolved intent; no fabricated receipt */}
            }
            bool registered=result.RegisteredDisabled&&outcomeCommitted;
            return result with{ApprovalAuditIntentRecorded=intentCommitted,ApprovalAuditOutcomeRecorded=outcomeCommitted,
                ReconciliationRequired=result.ReconciliationRequired||(result.RegisteredDisabled&&!outcomeCommitted),
                RegisteredDisabled=registered&&autoStartApproved is null,
                StartupTrialVerified=registered&&startupTrialApproved is not null,
                RunningWriteDisabled=registered&&autoStartApproved is not null};
        }
        finally{CryptographicOperations.ZeroMemory(draft);}
    }
}
