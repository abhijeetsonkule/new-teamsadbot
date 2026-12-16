# TeamsADBot — mandatory integration recovery (0.1.0)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 consolidated closure assessment is complete but the original functional exit is blocked. P5 available-environment evidence validation and P6 inactive development artifact handoff are complete; integrated acceptance and production release remain blocked. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #118](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49660703291): 736 passing tests, zero compiler warnings/errors, locked restore and inactive smoke. Guarded installed unlock compiled; elevated administrator review UI awaits CI.
- [Run #118 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49660703291/artifacts/16935582997) (CI retention applies); SHA-256 reported by CI: `95F6BE39A2B26218015146800C34BEE9839F58B79B3DCDE1323739D9F9931185`. Not independently downloaded; inactive development artifact only.

## Locked development build

On an approved Windows x64 development machine (not a production DC), install the SDK pinned in global.json, use NuGet connectivity and PowerShell. Review committed central package pins/locks and current vulnerabilities. From repository root, archive earlier output and run:

```powershell
powershell -NoProfile -File .\packaging\build-p0.ps1
powershell -NoProfile -File .\packaging\smoke-p0.ps1
```

Do not initialize new locks unless intentionally reviewing a dependency change. Do not run smoke on a host already using port 3978. The Windows workflow checks for the exact global.json SDK, uses a commit-pinned official setup-dotnet action if absent, and verifies the selected version before restore/build. The private GitHub Windows workflow supports manual dispatch and push of its own workflow file on main; it has no deployment job or corporate credentials. Check runner availability and quota. Exact build/test evidence and artifacts are linked in PROJECT_STATUS. Do not treat a successful CI run as clean Windows 11 installation, actual Teams authentication, AD permission or production approval.

## Closure and acceptance

- [P4 original checklist, closure decision and blockers](docs/P4_CLOSURE_ASSESSMENT.md)
- [P5 acceptance checklist](docs/P5_ACCEPTANCE_CHECKLIST.md), [verified TRX results](docs/P5_TEST_RESULTS.md), [all 79 acceptance IDs](docs/P5_ACCEPTANCE_STATUS.md)
- [P6 final development artifact handoff](docs/P6_DEVELOPMENT_HANDOFF.md)
- [Recovery runbook](docs/RECOVERY_RUNBOOK.md)
- [Closed-endpoint connectivity pilot](docs/TUNNEL_CONNECTIVITY_PILOT.md)
- [Installed read-only runtime candidate](docs/READ_ONLY_RUNTIME_PILOT.md)

## Safety and remaining work

Keep live status/unlock/reset disabled pending applicable gates. Do not commit corporate environment evidence or credentials. Do not weaken Kerberos, role, protected-account, audit or handover controls. No ngrok binary redistributed. Installer transaction, actual Windows service, protected SQLite storage, manager IPC and audit/backup/restore, real Teams/ngrok/AD acceptance and final release are outstanding.

See [CHANGELOG.md](CHANGELOG.md), [DECISION_LOG.md](DECISION_LOG.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md).

Independent designated-account unlock pilot approval candidate: [scope and activation requirements](docs/UNLOCK_PILOT.md). Not registered in the installed host.

### Latest development validation / artifact quota
[CI #119](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49895201712) compiled, 737 tests and inactive smoke passed, but workflow failed at artifact storage quota (no artifact uploaded). [CI #118 EXE](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49660703291/artifacts/16935582997) remains the latest downloadable inactive artifact. Routine pushes now validate without uploading; explicit manual workflow input `publish_artifacts=true` requests publication only with available quota. No deletion/billing change. Browser boundary candidate pending CI; installed reset remains OFF.

### CI #121 and protected key-ring checkpoint
[CI #121](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49899675368) passed 747 tests, zero compiler warnings/errors, locked restore and inactive smoke. Validation-only (no downloadable artifact); #118 remains the latest published inactive EXE. Optional G09 key-ring provisioning/DPAPI repository guard awaits CI. Reset remains OFF.
