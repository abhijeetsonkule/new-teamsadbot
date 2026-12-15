# TeamsADBot — mandatory integration recovery (0.1.0)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 consolidated closure assessment is complete but the original functional exit is blocked. P5 available-environment evidence validation and P6 inactive development artifact handoff are complete; integrated acceptance and production release remain blocked. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #100](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49603934710): 633 passing tests, zero warnings/errors, locked restore, inactive EXE and smoke passed. Consolidated repair/uninstall compiled. Native Windows acceptance remains pending. SCM/IPC permission integration compiled and passed #100. Approved closed-only tunnel connectivity pilot candidate awaits CI. #97 remains latest verified artifact.
- [Run #100 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49603934710/artifacts/16910372441) (CI retention applies); SHA-256 reported by CI (not independently downloaded in this checkpoint): `FE76CF4664652D0F81E680634379208AE2310DE13C17A4AA47B1AC62916D9D75`. Inactive development artifact only. Historical #97 artifact and TRX were independently verified; #100 is the latest CI-verified development build.

## Locked development build

On an approved Windows x64 development machine (not a production DC), install the SDK pinned in global.json, use NuGet connectivity and PowerShell. Review committed central package pins/locks and current vulnerabilities. From repository root, archive earlier output and run:

```powershell
powershell -NoProfile -File .\packaging\build-p0.ps1
powershell -NoProfile -File .\packaging\smoke-p0.ps1
```

Do not initialize new locks unless intentionally reviewing a dependency change. Do not run smoke on a host already using port 3978. The private GitHub Windows workflow supports manual dispatch and push of its own workflow file on main; it has no deployment job or corporate credentials. Check runner availability and quota. Exact build/test evidence and artifacts are linked in PROJECT_STATUS. Do not treat a successful CI run as clean Windows 11 installation, actual Teams authentication, AD permission or production approval.

## Closure and acceptance

- [P4 original checklist, closure decision and blockers](docs/P4_CLOSURE_ASSESSMENT.md)
- [P5 acceptance checklist](docs/P5_ACCEPTANCE_CHECKLIST.md), [verified TRX results](docs/P5_TEST_RESULTS.md), [all 79 acceptance IDs](docs/P5_ACCEPTANCE_STATUS.md)
- [P6 final development artifact handoff](docs/P6_DEVELOPMENT_HANDOFF.md)
- [Recovery runbook](docs/RECOVERY_RUNBOOK.md)
- [Closed-endpoint connectivity pilot](docs/TUNNEL_CONNECTIVITY_PILOT.md)

## Safety and remaining work

Keep live status/unlock/reset disabled pending applicable gates. Do not commit corporate environment evidence or credentials. Do not weaken Kerberos, role, protected-account, audit or handover controls. No ngrok binary redistributed. Installer transaction, actual Windows service, protected SQLite storage, manager IPC and audit/backup/restore, real Teams/ngrok/AD acceptance and final release are outstanding.

See [CHANGELOG.md](CHANGELOG.md), [DECISION_LOG.md](DECISION_LOG.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md).
