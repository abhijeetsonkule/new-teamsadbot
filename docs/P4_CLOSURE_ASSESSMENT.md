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

## Recovery reconciliation — 2026-12-16 IST
The above table is the historical #97 assessment, not a current assertion that the recovery code is absent. The original P4 exit is still BLOCKED. Current evidence and dependency order:

| Blocker | Recovery evidence / remaining requirement |
|---|---|
| B1 | #104 compiled installed read-only Teams/AD candidate. FoundationHost selects the read-only branch only from a separately approved runtime package; no native mutation session or browser reset route. Real channel/AD acceptance and installed unlock/reset composition still blocked. |
| B2 | #100 compiled SCM/IPC access policy candidate, 633 tests. Native ordinary-user/service identity proof, effective ACLs, revocation and manager operations require approved Windows host tests. |
| B3 | #103 compiled closed-endpoint tunnel pilot and per-child probe correction (638 tests); no public read-only path. FoundationHost makes closed-only pilot and read-only runtime mutually exclusive. An independent approved read-only endpoint composition and native/provider acceptance are required; never repurpose a closed-only approval. |
| B4 | #105 is compiling/testing the encrypted revision publication and offline revocation candidate (649 expected, not yet verified). No hot role update, external approval issuance or native publication evidence. Confirm current candidate before any next implementation. |
| B5 | Restore, lifecycle, retention/backlog and audit recovery gaps remain open; no new evidence in this checkpoint. |
| B6–B8 | Approved joined Windows 11 host, actual delegation and Kerberos, genuine Teams/OIDC/ngrok and exact artifact approval remain external blockers. All applicable SOT gates and acceptance IDs stay open. |

Next implementation dependency: verify #105 build/test/smoke result. If green, address B3/B1 by designing the approved read-only public data path with exact origin, independent approval binding, current role/config/SCM evidence and owned-agent cleanup. No activation or implicit acceptance. If red, fix the specific build/test failure first. Preserve independent action-specific gates for unlock and reset and do not substitute a connectivity probe for real Teams authorization.

## Subsequent recovery checkpoint — CI #105 verified
B4: revision publication/offline revocation compiled and passed 649 tests in #105; native and actual role acceptance pending. B3/B1: separately approved read-only endpoint composition now authored, not yet compiled; exact runtime-bound approval and public proof gate required. B5–B8 remain open. Original P4 exit remains BLOCKED; no acceptance status promoted.

## Subsequent recovery checkpoint — CI #106 verified
B1/B3: separately approved read-only public endpoint candidate compiled (655 tests); actual native/provider/Teams acceptance still blocked. Next unlock prerequisite is a confirmation-bound disposable session and current actor/target checks, source authored awaiting CI. Independent write approval and safe activation, native dispatch integration, browser reset and B5–B8 remain blocked. P4 original exit not met.

## Subsequent recovery checkpoint — CI #108 verified
Confirmation-bound unlock prerequisite compiled (659 tests) after #107 naming collision. Independent unlock-only approval parser/composition now authored, awaiting CI. Protected activation/revocation transaction, native factory registration and genuine isolated delegation acceptance still blocked. No change to 79 acceptance IDs or original P4 exit; production release remains blocked.

## Subsequent recovery checkpoint — CI #109 verified
Independent unlock-only approval policy compiled (673 tests). Protected Windows approval reader and durable activation receipts candidate authored, pending CI. Actual native activation/revocation orchestration, STOP release/rollback, process binding, authenticated installed unlock and browser reset remain blocked. No native acceptance or change to original P4 exit.

## Subsequent recovery checkpoint — CI #110 verified
Protected unlock approval reader/durable receipts compiled (682 tests). Native activation transaction and marker rollback candidate authored, awaiting CI. Service-owned challenge, service-side fail-closed acknowledgement and crash recovery, installed native unlock, browser reset and actual native lab acceptance remain blocked. Original P4 exit and 79 acceptance IDs unchanged.

## Subsequent recovery checkpoint — CI #111 verified
Native activation transaction/rollback candidate compiled (691 tests). Service-owned acknowledgement and sticky denial candidate authored, pending CI. Authenticated local IPC and marker-independent tunnel readiness, native unlock registration and actual local crash recovery/SCM/AD acceptance remain blocked. No change to original P4 exit or 79 acceptance IDs.

## Subsequent recovery checkpoint — CI #113 verified
Service-owned acknowledgement compiled (703 tests). Bounded authenticated local administrator IPC server candidate and wire codec authored, awaiting CI. Native elevated client and installed registration, independent runtime/tunnel readiness, native unlock and browser reset remain blocked. Original P4 exit and 79 acceptance IDs unchanged.

## Subsequent recovery checkpoint — CI #114 verified
Bounded administrator IPC server compiled (712 tests). Elevated local client and activation/acknowledgement recovery candidate authored; CI pending. Installed registration, independent runtime/tunnel readiness, native unlock, browser reset and actual acceptance remain blocked. Original P4 exit and 79 acceptance IDs unchanged.

## Subsequent recovery checkpoint — CI #115 verified
Elevated client candidate compiled (721 tests). Actual installed tunnel STOP handle correction and exact current scope extraction authored, awaiting CI. The prior lifetime STOP read prevented exclusive emergency writer access. Transition-aware supervisor, guarded installed router/activation IPC, browser reset and native acceptance remain blocked. Original P4 exit and 79 acceptance IDs unchanged.

## Subsequent recovery checkpoint — CI #116 verified
STOP handle and exact scope correction compiled (729 tests). Guarded installed unlock composition (manager pipe, tunnel transition, native unlock router, sticky revoke) authored, awaiting CI. Elevated admin UI/independent admin-side proof, browser reset, remaining installer UX and actual native lab acceptance still blocked. Original P4 exit and 79 acceptance IDs unchanged.

## Subsequent recovery checkpoint — CI #118 verified
Guarded installed unlock and deferred reads compiled (736 tests). Elevated admin-side protected scope and WPF confirmation authored; CI pending. Actual live UI/SCM/IPC/AD/tunnel verification, reset/OIDC and remaining installer acceptance still blocked; original P4 exit and 79 acceptance IDs unchanged.

## Subsequent checkpoint — #119 validation passed, publication blocked
Elevated approval review compiled and 737/737 tests passed; artifact quota prevented publication. Browser boundary and explicit CSRF identity/revocation checks authored; awaiting validation-only CI. Native SCM/AD/Teams/provider, G09, installed reset policy/keyring and 79 acceptance cases remain blocked. No live activation.

## Subsequent checkpoint — CI #121 verified
Browser proxy/CSRF correction compiled (747 tests) and inactive smoke passed. Validation-only workflow successful, no artifact publication. Optional protected OIDC key-ring candidate added, not provisioned or registered. Durable receipt/current scope, native SCM user-profile DPAPI, Microsoft.Identity.Web, independent reset approval, real Entra/provider and AD acceptance remain blocked; 79 cases unchanged.
