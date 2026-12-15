# TeamsADBot — mandatory integration recovery (0.1.0)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 consolidated closure assessment is complete but the original functional exit is blocked. P5 available-environment evidence validation and P6 inactive development artifact handoff are complete; integrated acceptance and production release remain blocked. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #97](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712): 631 passing tests, zero warnings/errors, locked restore, inactive EXE and smoke passed. Consolidated repair/uninstall compiled. Native Windows acceptance remains pending. Subsequent mandatory SCM/IPC permission integration candidate is not yet verified: #98 workflow failure corrected; #99 reached compilation but reported CA1416 errors in new Windows-specific test class. Annotation corrected; follow-up CI pending. #97 remains latest verified artifact.
- [Run #97 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712/artifacts/16905942571) (CI retention applies); SHA-256 independently verified from downloaded EXE and matched CI: `93BBC8CE7938788D07EA004283DDD1F4F79C8B9A8E8373025A4E5CBD1CF32229`. Inactive development artifact only. Actual downloaded ZIP contains exactly one TeamsADBot.exe (81,074,349 bytes); verified PE AMD64/PE32+. Actual TRX has 631 Passed entries across 71 classes.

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

## Safety and remaining work

Keep live status/unlock/reset disabled pending applicable gates. Do not commit corporate environment evidence or credentials. Do not weaken Kerberos, role, protected-account, audit or handover controls. No ngrok binary redistributed. Installer transaction, actual Windows service, protected SQLite storage, manager IPC and audit/backup/restore, real Teams/ngrok/AD acceptance and final release are outstanding.

See [CHANGELOG.md](CHANGELOG.md), [DECISION_LOG.md](DECISION_LOG.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md).
