# P4 checklist reconciliation — development checkpoint

Basis: 5-Hour Implementation Plan §6 (16 checklist items); SOURCE_OF_TRUTH.md v2.1 §§5.3,16,20–24,26–28. Reviewed repository source at 8df4837cedff97b80d6952ed362c0512326299e5. This is a source/evidence review, not execution on a target host. No item is counted as production-accepted.

| # | Plan checklist | Existing development component | Remaining implementation / acceptance |
|---|---|---|---|
| 1 | Six-screen WPF setup wizard | SetupWizardWindow, six pages, disabled draft validation/save | Complete install action and approved Windows UI workflow |
| 2 | Domain auto-detection | WindowsDirectoryDiscovery, joined-domain locator | Actual target-host discovery and review |
| 3 | DC selection and connectivity test | SetupDirectoryCandidate, TCP 389 and signed/sealed wizard-identity RootDSE | Dedicated service identity proof, approved target connectivity |
| 4 | Azure Bot credential configuration | SetupWizardWindow and configuration draft validator | Real token/tenant checks and approved active configuration |
| 5 | Authorized engineer management | Proposed engineer entries, typed configuration | Authenticated local role management, durable audited changes, revocation |
| 6 | Encrypted configuration storage | ProtectedConfigurationEnvelope, ProtectedDraftStore, WindowsConfigPathVerifier | Effective ACL and exclusive ownership, install/rotation/recovery validation |
| 7 | ngrok installation detection and approved acquisition | AgentAcquisition and approved hash/ZIP policy candidate | Actual supported vendor acquisition/version and setup integration |
| 8 | ngrok process supervision | TunnelSupervisor, ownership lease and Windows job/process candidates | Real provider acceptance, startup/shutdown and service integration |
| 9 | Windows Service registration | WindowsServiceRegistration, disabled-only candidate | Install transaction, approved start/stop, reboot and real SCM acceptance |
| 10 | Dedicated service account | ServiceRegistrationPlan identity checks and SecureString registration | Approved account/logon and actual service-context proof |
| 11 | ProgramData ACLs | InstallLayoutPlan, InstallDirectoryAcl, WindowsInstallDirectories | Actual provisioning, effective ACL, SQLite WAL/SHM storage without broad parent Modify |
| 12 | Native extraction and SCM environment | Private cache/temp plan and service-specific registry candidate | Actual pre-start provisioning and bundled native load in SCM |
| 13 | Teams app ZIP generator | TeamsPackageBuilder and setup export UI | Official schema validation and actual tenant/client acceptance |
| 14 | Basic management dashboard | ManagerWindow and LocalPreflight, read-only | Authenticated local IPC, role-filtered data and controls |
| 15 | Preflight, emergency stop, repair/uninstall | Local preflight and protected stop-marker candidates | Authorized service controls, durable emergency-stop integration, repair/uninstall, actual tests |
| 16 | Audit export and backup/restore | Audit CSV preparation, JSONL outbox, encrypted backup and rehearsal verified in #47; protected backup persistence candidate pending #49 | Protected CSV delivery, actual fixed-path backup, key/retention policy, manifest, scheduled backup, true stopped-service restore and lab acceptance |

Priority after corrective CI: authenticated local manager/control and install transaction are required for P4 exit, not optional polish. Protected export delivery remains pending. No arbitrary file/process IPC methods, broad ACL changes, public manager routes, or production AD mutation.

Latest observed #49: job 151268640397, setup/checkout succeeded, restore/build/test/publish still in progress; no new verified EXE. #47 remains last verified successful build: 317 tests. Original five-hour deadline elapsed; continuation does not reset it.

Update: run #49 subsequently passed 325 tests; see p4-ci-run-49.md. Protected CSV delivery candidate added after this review; fixed-path deployment acceptance remains pending.

Update: run #53 verified 364 tests; local IPC protocol/client/ACL policy candidates have compiled and synthetic tests passed. #54 installed-service identity proof pending. Local manager integration, approved role store, effective proof rights and actual native connectivity remain incomplete; see p4-local-manager-integration-review.md.

Update: run #55 verified 387 tests including local role proposal and audit intent. Fresh executable staging candidate added; native installation, actual approved role persistence, IPC and SCM integration remain incomplete.

Update: run #56 verified 395 tests, including eight artifact-copy cases. Protected installer mutex and connected fresh directory/stop-marker/EXE staging candidate added; full configuration/audit/SCM transaction and native acceptance remain incomplete.

Update: run #57 verified 402 tests, including seven mutex/staging cases. Required initial encrypted configuration candidate integrated into fresh staging; actual native install, config/service-context proof, SQLite/WAL/SHM rights and SCM transaction remain incomplete.

Update: run #58 verified 410 tests, including eight config/staging cases. Admin-only fresh audit initialization candidate integrated under existing mutex; final service-effective DB/WAL/SHM permissions, actual installation and SCM readiness remain open.

Update: run #59 fresh audit initialization failed compilation due to a namespace collision; corrected candidate pending CI. Latest verified #58 (410 tests). No service readiness or P4 exit.

Update: run #60 verified 420 tests, correcting #59. Audit ACL structural guard now proposed; persistent sidecar lifecycle, effective identity access and actual installer/SCM integration remain incomplete.

Update: run #61 verified 429 tests including audit ACL policy. Four locked-provider WAL/SHM lifecycle experiments submitted; final effective service access and P4 exit remain pending.

Update: run #62 verified 433 tests including four WAL lifecycle experiments. Fresh retained provisioning candidate submitted; final effective service access, operational retention, installer and P4 exit remain pending.

Update: run #63 verified 442 tests including fresh retained provisioning; opt-in operational retained connection and maintenance checkpoint candidate submitted, actual service identity/installer/manager acceptance still pending.

Update: run #64 verified 450 tests including retained operational ledger. Actual restricted runner token NTFS fixture submitted; CI pending, intended service identity and P4 exit remain blocked.

Update: run #65 verified 452 tests including actual restricted Windows runner token NTFS access. Retained storage provision connected to fresh staging, with approval and final verification. Actual full installer/SCM/manager and target lab acceptance pending.

Update: run #66 failed compilation due to omitted retained-audit approval parameter on private StageOwned; corrected signature pending CI. Latest verified #65 (452 tests); no P4 exit.

Update: run #67 verified 457 tests, recovered #66. Connected disabled SCM registration candidate under same installer mutex submitted; six sequence tests pending. Actual registration, startup, environment acceptance, wizard/manager integration and full P4 exit remain incomplete.

Update: run #68 verified 463 tests including six connected disabled installer sequence cases. Bounded SCM recovery candidate submitted, eleven policy cases pending. Actual disabled registration, recovery execution, startup, identity and full P4 exit remain unverified.

Update: run #69 verified 474 tests including eleven bounded recovery policy cases. Installed disabled-service startup preflight connected to FoundationHost before listener; seven synthetic cases pending. Actual SCM start, independent artifact/identity approvals, service-context access/extraction, setup and manager remain unverified; no P4 exit.

Update: run #70 verified 481 tests including startup policy and retained access probe. Process-bound disabled readiness receipt/outbox and host integration submitted; seven tests pending. Actual SCM startup, identity, controller proof/rollback, setup and manager remain incomplete.

Update: run #71 verified 488 tests including seven disabled startup receipt cases. Independent pinned-process receipt verification candidate submitted; six additional cases pending. Actual SCM start/stop/rollback, auto-start, setup and manager remain incomplete.

Update: run #72 verified 494 tests including six independent receipt verification cases. Optional same-handle first-start trial and disable/stop rollback candidate submitted; eight synthetic cases pending. Actual SCM execution, final auto-start/running proof, setup and manager incomplete.

Update: run #73 verified 502 tests including eight first-start trial sequence cases. Final write-disabled auto-start/running candidate submitted; eight synthetic cases pending. Actual SCM execution, wizard/manager, maintenance and complete acceptance remain incomplete.

Update: run #74 verified 510 tests including eight final auto-start sequence cases. Final WPF screen preliminary installation review submitted; eight synthetic cases pending. Actual approval acquisition, installer invocation, target SCM/manager/maintenance and full acceptance remain incomplete.

Update: run #75 verified 518 tests including preliminary review policy. Dedicated service logon/effective-access candidate integrated before SCM create; six synthetic policy cases pending. Actual dedicated account, independent approvals, installed SCM token, wizard/manager and lab acceptance remain incomplete.

Update: run #76 verified 524 tests. Protected scoped local approval record and WPF installer invocation candidate submitted; six policy cases pending. Actual local approvals, WPF/SCM execution, approval audit, target identity/permissions, manager and maintenance remain incomplete. No P4 exit.

Update: run #77 verified 530 tests including six local approval policy cases. Approval-linked retained installer audit candidate submitted; seven tests pending. Early staging failures, uncertain commit/rollback, cross-process recovery, actual WPF/SCM, manager and maintenance remain unverified. No P4 exit.

Update: run #78 verified 537 tests including seven installation audit cases. Protected pending local role record candidate submitted; eight tests pending. Durable bootstrap and activation, current role reader, actual manager/IPC, effective ACL and lab acceptance incomplete. No P4 exit.
