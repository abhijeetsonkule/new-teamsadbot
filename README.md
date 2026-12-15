# TeamsADBot — mandatory integration recovery (0.1.0)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 consolidated closure assessment is complete but the original functional exit is blocked. P5 available-environment evidence validation and P6 inactive development artifact handoff are complete; integrated acceptance and production release remain blocked. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #101](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49621496023): 638 passing tests, zero warnings/errors, locked restore and inactive smoke. Initial closed-only tunnel connectivity pilot compiled. #102 (per-child proof correction) blocked before compilation by missing .NET SDK 10.0.404; exact SDK setup correction awaits CI. Native Windows acceptance pending.
- [Run #101 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49621496023/artifacts/16918084879) (CI retention applies); SHA-256 reported by CI: `58031AE385EF121A57292B6500B5415780E8EF0C4B744EAC850BA2C887B7F8ED`. Historical/superseded development build, not recommended for tunnel pilot because the later per-child proof fix is absent. Use [#100 inactive artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49603934710/artifacts/16910372441) for previously verified pre-pilot baseline; #97 historical handoff was independently downloaded/hashed. #101 hash not independently recalculated here.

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

## Safety and remaining work

Keep live status/unlock/reset disabled pending applicable gates. Do not commit corporate environment evidence or credentials. Do not weaken Kerberos, role, protected-account, audit or handover controls. No ngrok binary redistributed. Installer transaction, actual Windows service, protected SQLite storage, manager IPC and audit/backup/restore, real Teams/ngrok/AD acceptance and final release are outstanding.

See [CHANGELOG.md](CHANGELOG.md), [DECISION_LOG.md](DECISION_LOG.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md).
