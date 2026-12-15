# P4 closure assessment — consolidated batch 4

Date: 2026-12-15. Basis: supplied Teams AD Bot — 5-Hour Implementation Plan, §6–12; SOURCE_OF_TRUTH v2.1 §§5,9,16–24,26–28; repository source at `73a7285cd89a4b6a380f13e1022618eb428d5ee4`; Windows CI #97 source `4694b14a787c9b2a29eb0599e1a226fc14ddd2be`. The original timebox elapsed. All four consolidated batches have a recorded checkpoint. Stop optional refinements and proceed with available-environment validation/handoff, not a production activation or a waiver of P4 exit criteria.

## Combined build evidence
- [CI #97](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712): locked restore, Release build, 631 passed / 0 failed / 0 skipped, zero warnings/errors, exactly one published self-contained win-x64 EXE, inactive loopback process smoke. See [evidence](../evidence/p4-ci-run-97.md).
- [EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712/artifacts/16905942571) (CI retention through 2026-12-22 per metadata); SHA-256 reported by CI: `93BBC8CE7938788D07EA004283DDD1F4F79C8B9A8E8373025A4E5CBD1CF32229`. The ZIP is a CI transport container, not an additional application dependency. Binary not independently downloaded/hashed.
- All 631 tests are existing regression tests. Passing CI is not evidence that newly composed native SCM/IPC/lifecycle flows were actually exercised. Smoke explicitly does not register SCM or interact with WPF, official Teams auth, AD, or ngrok.

## Original P4 16-item checklist (source paths, not production acceptance)
Definitions: CANDIDATE = implementation path exists and solution compiles, actual host/external verification pending; PARTIAL = mandatory functionality missing or known integration gap. No native acceptance PASS inferred.
| # | Original checklist item | Assessment | Evidence / gap |
|---|---|---|---|
| 1 | Six-screen WPF setup wizard | CANDIDATE | SetupWizardWindow; actual interactive clean Windows test pending. |
| 2 | Domain auto-detection | CANDIDATE | Setup wizard detects joined domain/DC candidate; real joined host pending. |
| 3 | DC selection and connectivity test | CANDIDATE | Wizard TCP389 and Kerberos signed/sealed RootDSE preliminary check; service-context writable DC verification pending. |
| 4 | Azure Bot credential configuration | CANDIDATE | Secure fields and disabled draft; real SDK token/channel validation pending. |
| 5 | Authorized engineer management | PARTIAL | Manager reads and edits inactive candidate roster, saves encrypted proposal; approved active add/edit/revoke and immediate invalidation not implemented in installed runtime. |
| 6 | Encrypted configuration storage | CANDIDATE | ProtectedConfigurationEnvelope, FreshInstallConfiguration, ProtectedDraftStore; installed live revision promotion still unavailable. |
| 7 | ngrok detection and approved acquisition | CANDIDATE | First-run official download or existing path, approved archive/exe hash, x64 PE and trust checks; real download/version/publisher/EDR acceptance pending. |
| 8 | ngrok process supervision | PARTIAL | TunnelSupervisor, WindowsNgrokFactory/WindowsOwnedJob exist but no installed-host registration, approved protected agent config/lease composition or actual provider probe. |
| 9 | Windows Service registration | CANDIDATE | Native registration/trial/auto-start/control source; actual Windows service test pending. |
| 10 | Dedicated service account | CANDIDATE | Exact SID/account checks, secure SCM credential collection; delegated identity/logon acceptance pending. |
| 11 | ProgramData ACLs | CANDIDATE | Structural per-directory ACL verification, restricted storage; effective permissions and actual service identity pending. |
| 12 | Native extraction directory and SCM environment | CANDIDATE | InstallLayoutPlan and registry service environment before start; actual SCM startup/reboot pending. |
| 13 | Teams app ZIP generator | CANDIDATE | Local generation only; official manifest schema and tenant upload acceptance pending. |
| 14 | Basic management dashboard | PARTIAL | WPF diagnostics, maintenance, read-only IPC composition, service controls; ordinary-user IPC cannot work as designed under current ACL/proof access. Full runtime health and last verified message absent. |
| 15 | Preflight, emergency stop, repair and uninstall | PARTIAL | Read-only checks, stop marker and external approved copy lifecycle paths; no native execution, partial lifecycle recovery/ownership checks remain; preflight report persistence and full shutdown/drain acceptance not established. |
| 16 | Basic audit export and backup/restore | PARTIAL | Search CSV/JSONL, outbox worker, encrypted backup and in-memory restore rehearsal; actual live restore, scheduled backups, partial JSONL recovery, retention/backlog enforcement and native acceptance remain pending. |

Count: 11 candidate paths, 5 partial requirements, 0 clean-host accepted items in this assessment. Counts are checklist classifications, not a project-completion percentage. Original exit: same EXE supports setup, dashboard and background service; ngrok acquisition and actual supervision required. Same-EXE paths compile, but original P4 functional exit remains BLOCKED. Consolidated development review is closed with gaps. No new optional P4 batches.

## Hard implementation blockers vs external evidence
| ID | Type | Blocker / required resolution | Owner |
|---|---|---|---|
| B1 | Code | FoundationHost still registers FoundationClosed with always-false authorization; actual native AD/official channel/OIDC composition not registered. Integrate guarded status/unlock/reset under applicable approvals; do not enable until gates. | Development |
| B2 | Code + lab | Installed manager IPC: WindowsServiceRegistration.ApplyRestrictedServiceDacl allows only SYSTEM/Admin, while WindowsInstalledServiceProof.Open requests SCM QUERY_CONFIG/QUERY_STATUS, protected EXE read and process-token proof. Non-elevated client and service identity are not granted those rights as currently provisioned; no usable ordinary-user manager proof established. Design a least-privilege authenticated service verification boundary without granting ordinary users config/audit/process control or bypassing role checks; test native IPC, remote denial, revocation. | Development + host/security |
| B3 | Code + external | TunnelSupervisor and owned factory are unregistered in FoundationHost. Compose exact approved binary/config and lease, real approved origin probe, fail-closed cancellation, no 4040 or inspector, no auto-spend. Verify provider terms and endpoint. | Development + ngrok/security |
| B4 | Code + external | Installed active operator role/allowlist revisions and revoked outstanding confirmations not connected. Proposals are not grants. Require independent approval and safe audit/revision application. | Development + M365/AD/security |
| B5 | Code + lab | Full restoration, upgrade/rollback, scheduled backup, retention and partial JSONL recovery incomplete. Repair/uninstall only for stopped disabled exact installation; no resumable cleanup; unknown files block; retained ProgramData intentionally prevents automatic fresh overwrite. | Development + host/security |
| B6 | External | Clean approved Windows 11 x64 joined host, exact dedicated identity, effective ACLs, service native extraction/SCM/logoff/reboot, authorized maintenance and EDR approval. No host access via current tool environment. | IT/host owner |
| B7 | External | Actual Kerberos service-context, delegation, protected scope, tenant operator identity, Azure/Teams upload/real message, Entra OIDC and provider data path acceptance. Do not request repeated discovery or commit local evidence/secrets. | AD/M365/security/account owners |
| B8 | External/release | Approved signing or explicit hash distribution, license/dependency record and applicable acceptance gates; no production release. | Release/security |

PK01–PK10, NET01–NET04, OPS01–OPS05, AU06–AU09 and other applicable SOT acceptance cases remain open to the extent not supported by exact test evidence. Do not blanket mark these PASS. See [P5 available-environment checklist](P5_ACCEPTANCE_CHECKLIST.md). Use the existing 631-test suite and latest verified artifact, not new optional abstractions. P5 can record synthetic results and prepare actual acceptance while unresolved P4 blockers remain; P6 may hand off an inactive development artifact only. No production AD changes or new external spend.

## Closure decision
Batch 1 compiled (#95), batch 2 compiled (#96), batch 3 compiled (#97), batch 4 assessment completed here. Original P4 exit NOT MET. Original 300-minute limit and later proposed recovery budget do not justify an indefinite implementation loop or false PASS. Preserve remaining mandatory requirements as explicit blocked work; no promise of background execution.
