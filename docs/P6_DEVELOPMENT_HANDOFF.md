# P6 final development handoff — TeamsADBot 0.1.0

Date: 2026-12-15. Original implementation directive §8/§12: stop feature development at handoff; deliver latest verified artifact, source and real status; no extensions or production-readiness claim. The original five-hour target was exceeded. Consolidated recovery checkpoints are now closed; mandatory gaps remain. This is an **inactive development artifact**, not a fully working AD helpdesk application, not a production release, not a permission to install on a corporate host.

## Exact delivered application
| Field | Value |
|---|---|
| Application | TeamsADBot.exe |
| Application version | 0.1.0 (project file) |
| Build target | net10.0-windows, win-x64, self-contained single-file, WPF/SCM |
| Size | 81,074,349 bytes |
| Exact build source | `4694b14a787c9b2a29eb0599e1a226fc14ddd2be` |
| Build / verification | [CI #97](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712), 631/631 tests, 0 failures/skips, zero compiler errors/warnings |
| Download | [Verified EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712/artifacts/16905942571) (ZIP transport contains only TeamsADBot.exe) |
| SHA-256 | `93BBC8CE7938788D07EA004283DDD1F4F79C8B9A8E8373025A4E5CBD1CF32229` |
| Evidence | [CI evidence ZIP](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712/artifacts/16905997286), [test results](P5_TEST_RESULTS.md) |
| SDK | .NET 10.0.404 pinned; lock-based restore; Windows runner OS 10.0.26100 |
| Major package pins | Microsoft 365 Agents SDK 1.6.150, SQLite 10.0.14, OIDC 10.0.16, Microsoft.Bcl.Cryptography 10.0.16, DirectoryServices.Protocols 10.0.14 |
| ngrok | No bundled vendor binary; no approved actual version or provider runtime verified |
| Distribution approval | Pending enterprise signing or explicitly approved hash distribution |
| Actual supported Windows acceptance | Target Windows 11 x64, not actual tested approved workstation |
| Artifact retention | GitHub metadata expiry 2026-12-22 16:49:12 UTC; independently extracted copy delivered in chat |
| Source | Private repository main; [frozen build source](https://github.com/r8898278453-coder/new-teamsadbot/tree/4694b14a787c9b2a29eb0599e1a226fc14ddd2be); subsequent docs-only commits |

The actual downloaded archive digest and extracted executable hash were independently checked, PE AMD64/PE32+ inspected; no EXE execution here. Preserve checksum separately; compare on approved lab using `Get-FileHash -Algorithm SHA256 -LiteralPath .\TeamsADBot.exe`. No release signing asserted. No external agent redistributed; Teams ZIP is generated locally by candidate wizard, not a second required application file. No new dependency changes. Complete license/dependency security review and current vulnerability evidence remain open; zero build warnings are not proof of zero vulnerabilities.

## Original P6 12-item handoff checklist
| Requirement | Result |
|---|---|
| Freeze new feature development | DONE at consolidated closure |
| Final Release compilation | PASS #97 reused; build source unchanged, no unnecessary rebuild |
| Locked dependency restore and validation | PASS locked restore and existing reviewed pin check; full release security/license review pending |
| Publish self-contained Windows x64 EXE | PASS #97 |
| Exactly one distributable application EXE | Independently verified from actual downloaded ZIP |
| SHA-256 checksum | Independently calculated and matched |
| Actual test result summary | [Verified TRX results](P5_TEST_RESULTS.md) |
| Update PROJECT_STATUS.md | Included in handoff commit |
| Update README.md and CHANGELOG.md | Included in handoff commit |
| Known issues and external blockers | [P4 assessment](P4_CLOSURE_ASSESSMENT.md), [all 79 SOT cases](P5_ACCEPTANCE_STATUS.md), [recovery](RECOVERY_RUNBOOK.md) |
| Commit and push source | Exact code checkpoint already on private main; final docs-only handoff pushed separately |
| Final artifact and release evidence | Development artifact delivered; production sign-offs not satisfied |

## Remaining required work (not optional polish)
1. Actual installed guarded Teams SDK authentication, native Kerberos/AD and same-actor OIDC reset/handover composition. Current FoundationClosed route rejects all live requests, so status/unlock/reset are unavailable.
2. Least-privilege SCM/manager IPC proof redesign for ordinary users and service identity; native controls and role revision activation/revocation.
3. Approved real ngrok supervision/lease, origin and provider tests; no auto-spend.
4. Native approved Windows 11 install/reboot/service/ACL/lifecycle/restore/upgrade and full audit/backlog/retention recovery; complete actual lab integration and approval matrix.
5. Exact artifact signing or approved hash-distribution, current dependency/license and release sign-offs.

The next productive engineering effort is a separate mandatory-integration and approved-lab completion effort, not repeating documentation/CI checkpoints. Keep live features disabled. No approval or credentials requested again here, no production operation, no new quota or spending changes. [Project status](../PROJECT_STATUS.md) records the final disposition. No background work scheduled.
