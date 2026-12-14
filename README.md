# TeamsADBot — development checkpoint (P4)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 installer, management and maintenance integration is in progress. P5 acceptance and P6 final release are incomplete. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #86](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49391666673): 587 passing tests, zero warnings/errors, locked restore, inactive EXE and smoke passed. Elevated initial role provisioning UI compiled and review-binding tests passed. Manual encrypted audit backup and bound restore rehearsal UI candidate awaits CI.
- [Run #86 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49391666673/artifacts/16807828773) (CI retention applies); SHA-256 reported by CI: `BBDB10AC7BB9FFA0E192B86D66C5BA8B172077F7007A61839D33AF32A52B1103`. Inactive development artifact only.

## Locked development build

On an approved Windows x64 development machine (not a production DC), install the SDK pinned in global.json, use NuGet connectivity and PowerShell. Review committed central package pins/locks and current vulnerabilities. From repository root, archive earlier output and run:

```powershell
powershell -NoProfile -File .\packaging\build-p0.ps1
powershell -NoProfile -File .\packaging\smoke-p0.ps1
```

Do not initialize new locks unless intentionally reviewing a dependency change. Do not run smoke on a host already using port 3978. The private GitHub Windows workflow supports manual dispatch and push of its own workflow file on main; it has no deployment job or corporate credentials. Check runner availability and quota. Exact build/test evidence and artifacts are linked in PROJECT_STATUS. Do not treat a successful CI run as clean Windows 11 installation, actual Teams authentication, AD permission or production approval.

## Safety and remaining work

Keep live status/unlock/reset disabled pending applicable gates. Do not commit corporate environment evidence or credentials. Do not weaken Kerberos, role, protected-account, audit or handover controls. No ngrok binary redistributed. Installer transaction, actual Windows service, protected SQLite storage, manager IPC and audit/backup/restore, real Teams/ngrok/AD acceptance and final release are outstanding.

See [CHANGELOG.md](CHANGELOG.md), [DECISION_LOG.md](DECISION_LOG.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md).
