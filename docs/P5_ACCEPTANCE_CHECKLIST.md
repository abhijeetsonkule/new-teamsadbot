# P5 acceptance checklist — available-environment handoff

Basis: original plan §7 (35-minute testing phase) and Source of Truth v2.1 §§27–28. This is an **available-environment evidence map**, not a new test execution or a waiver. The actual downloaded TRX has now been independently parsed: 631 Passed entries in 71 classes. See [verified test results](P5_TEST_RESULTS.md) and [full acceptance ID status](P5_ACCEPTANCE_STATUS.md). Latest combined run #97: 631 passed, 0 failed, 0 skipped, clean Release build, locked restore, one win-x64 EXE and inactive process smoke. Source `4694b14a787c9b2a29eb0599e1a226fc14ddd2be`. The original plan contains 17 textual testing items; all 17 are retained below (corrected prior miscount). Full SOT acceptance matrix remains authoritative.

| Original plan item | Available evidence | Remaining actual test |
|---|---|---|
| Complete solution build | PASS #97 | Final release approval |
| All existing automated tests | PASS #97, 631/631 | No claim of new native end-to-end coverage |
| Account status workflow | Synthetic regression suite (DirectoryCore, SDK HTTP fixtures) | Native service-context Kerberos, approved lab account, actual Teams |
| Unlock workflow | Synthetic mutation/SDK tests | Approved isolated AD account; same-DC readback |
| Password reset workflow | Synthetic browser reset/native plan/coordinator tests | Approved lab AD, real OIDC same-actor POST/reveal and provider |
| Unauthorized engineer rejection | Synthetic TeamsAuthorization/ChannelJwt/SDK HTTP tests | Real tenant membership and active roster/runtime |
| Protected account rejection | Synthetic DirectoryCore/NativeScope tests | Approved lab protected accounts and group scope |
| Approved OU restrictions | Synthetic NativeScope/DirectoryCore tests | Actual selected DC and approved target OU |
| Replay and duplicate rejection | Synthetic Ledger/MutationCoordinator/BrowserReset tests | Native dispatch uncertainty and restart |
| Password leakage prevention | Synthetic browser/SDK fixtures; redacted audit paths | Actual Teams/browser/provider capture and process/log evidence |
| Audit failure blocks writes | Synthetic ledger/mutation tests | Actual installed failure injection and backlog policy |
| Encrypted configuration | ProtectedConfiguration/ConfigurationDraft fixture tests | Clean host, wrong-host/tamper, actual revision and restore |
| Service account and native extraction startup | Process smoke only; SCM/config/identity fixtures | Actual Windows 11 SCM, service context, reboot/logoff |
| Setup wizard and management dashboard | Compiles; core policy tests | Interactive WPF, ordinary-user IPC, elevated controls, repair/uninstall |
| ngrok failure handling | TunnelSupervisor/ownership/candidate/job fixture tests | Actual provider/agent composition, no orphan/4040, restart/quota |
| Emergency write-disable | EmergencyWriteLatch/Transaction fixture tests | Actual running service acknowledgement, restart, zero writes |
| Single EXE publish | PASS #97 | Approved hash/signing and delivery verification |

Fixture families identify source coverage areas, not independent per-case execution or production acceptance. Full [P4 blocker assessment](P4_CLOSURE_ASSESSMENT.md) lists required implementation and owners. P5 status: available-environment validation and evidence handoff complete; integrated/native/live full acceptance BLOCKED. No production writes. No actual Windows 11 host, corporate credentials or approvals were used. Do not start real testing against corporate AD without explicit approved lab scope. Preserve redacted evidence per test case, actual actor/scope, timestamp, source/artifact hashes and approver; any failed or unavailable mandatory case stays blocked. P6 can hand off the latest inactive build and evidence without claiming release approval.
