# P5 verified test results — frozen development build
Date: 2026-12-15. Original plan §7; SOT v2.1 §27. This is independent verification of the already executed combined Windows run #97, not a fresh test execution. Build inputs unchanged: Git tree comparison from `4694b14a787c9b2a29eb0599e1a226fc14ddd2be` to `f80c63a9baf369daee3f130d0279604a0419714c` showed only README, CHANGELOG, PROJECT_STATUS, two acceptance docs and CI evidence changed, no deleted paths. Reuse the exact verified final development artifact; no new CI run or new feature work.

- Run: [#97](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712), job 152718144529. Source `4694b14a787c9b2a29eb0599e1a226fc14ddd2be`; Windows hosted runner x64 (OS version 10.0.26100 as reported by SDK, not a clean approved Windows 11 workstation).
- Release build succeeded at 16:48:18 UTC, 0 compiler errors/warnings. TRX timestamps start 2026-12-15T16:48:20.6729862Z, finish 2026-12-15T16:48:56.3358862Z. TRX counters total 631, executed 631, passed 631, failed/error/timeout/aborted/notExecuted all 0. Independently parsed all 631 UnitTestResult elements: each Passed, grouped into 71 classes. TRX SHA-256 874ed94be499b92f611d0ba30929e7ef7042f2722851473352985a477504157f.
- Smoke passed at 16:49:11 UTC; native SQLite smoke, 127.0.0.1:3978 only, invalid/missing bearer rejected, unapproved routes unavailable. Scope: uninstalled process mode, not actual SCM, WPF, official channel JWT or live AD acceptance.
- [Downloaded evidence ZIP](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712/artifacts/16905997286) SHA-256 a72a0f014b8c690f49b32b1a6381cfdf97eeea6b28af6e5d89e7682a3dcf63f7 matched GitHub metadata. [Downloaded EXE ZIP](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712/artifacts/16905942571) SHA-256 3d7e51321886372232688df8cfd79a4c2cda029307f3e5d515ba8e2038b9eebf matched metadata. Archive contains exactly one file TeamsADBot.exe, 81,074,349 bytes. Extracted EXE SHA-256 independently matched CI: `93BBC8CE7938788D07EA004283DDD1F4F79C8B9A8E8373025A4E5CBD1CF32229`. PE signature, AMD64 machine 0x8664 and PE32+ magic 0x20b independently inspected. Not executed in Linux verification environment. Signature/approved internal distribution and clean Windows acceptance pending.
- No credentials, production AD, tenant, provider, actual SCM/UI or approved lab host used. Reviewer: assistant evidence review, not release owner; separate approval references unavailable. See [full acceptance status](P5_ACCEPTANCE_STATUS.md). Test names/class counts reflect actual TRX, not proof of every SOT scenario.

| Actual TRX class | Passed |
|---|---:|
| AuditBackupTests | 10 |
| AuditBindingTests | 4 |
| AuditCsvFilePolicyTests | 7 |
| AuditCsvTests | 13 |
| AuditLifecycleTests | 12 |
| AuditStorageFilePolicyTests | 9 |
| BackupFilePolicyTests | 8 |
| BrowserHttpFixtureTests | 1 |
| BrowserResetBindingTests | 12 |
| BrowserResetCoordinatorTests | 8 |
| ChannelJwtTests | 8 |
| ConfigurationDraftTests | 10 |
| DirectoryCoreTests | 15 |
| DisabledInstallTransactionTests | 6 |
| DisabledServiceTrialTests | 8 |
| DisabledStartupPolicyTests | 2 |
| DisabledStartupReceiptTests | 13 |
| EmergencyDisableTransactionTests | 5 |
| EmergencyMarkerProvisioningTests | 7 |
| EmergencyWriteLatchTests | 9 |
| EntraBrowserRegistrationTests | 7 |
| FoundationTests | 2 |
| FreshInstallAuditTests | 10 |
| FreshInstallConfigurationTests | 8 |
| FreshInstallReviewTests | 8 |
| FreshInstallStagingTests | 7 |
| FreshRetainedAuditTests | 9 |
| FreshRetainedStagingSequenceTests | 5 |
| InitialLocalRolePolicyTests | 8 |
| InitialRoleBootstrapTransactionTests | 7 |
| InstallApprovalAuditTests | 7 |
| InstallArtifactCopyTests | 8 |
| InstallLayoutTests | 16 |
| LedgerTests | 5 |
| LocalAuditSearchTests | 14 |
| LocalInstallApprovalTests | 6 |
| LocalManagerClientProtocolTests | 12 |
| LocalManagerPipePolicyTests | 10 |
| LocalManagerProtocolTests | 10 |
| LocalManagerRoleChangeTests | 10 |
| LocalManagerRoleRecordTests | 8 |
| LocalManagerServiceProofTests | 13 |
| LocalPreflightReportTests | 8 |
| LocalRoleApprovalTests | 14 |
| LocalRoleBootstrapAuditTests | 13 |
| MutationCoordinatorTests | 9 |
| NativeResetPlanTests | 6 |
| NativeScopeTests | 18 |
| OperationalRetainedAuditTests | 8 |
| PasswordPolicyTests | 8 |
| ProtectedConfigurationTests | 9 |
| RestrictedWindowsAuditTests | 2 |
| RetainedStartupAccessTests | 5 |
| SdkHttpFixtureTests | 1 |
| ServiceLogonAccessProbeTests | 6 |
| ServiceRecoveryPolicyTests | 11 |
| ServiceRegistrationPlanTests | 13 |
| SetupDirectoryCandidateTests | 12 |
| SetupDraftBuilderTests | 7 |
| TeamsAuthorizationTests | 21 |
| TeamsCardTests | 7 |
| TeamsPackageTests | 14 |
| TeamsRouterTests | 7 |
| TeamsSdkRoutingTests | 1 |
| TunnelCandidateTests | 33 |
| TunnelOwnershipTests | 8 |
| TunnelSupervisorTests | 8 |
| WalRetentionProviderTests | 4 |
| WindowsConfigAclTests | 9 |
| WindowsOwnedJobTests | 4 |
| WriteDisabledAutoStartTests | 8 |
| Total | 631 |
