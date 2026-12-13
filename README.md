# TeamsADBot — development checkpoint (P4)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 installer, management and maintenance integration is in progress. P5 acceptance and P6 final release are incomplete. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #44](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49171144939): 310 passing tests, no failures/skips, zero compiler warnings/errors, locked restore, inactive EXE and smoke passed. Run #43 CSV compile failure recovered.
- [Run #44 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49171144939/artifacts/16700017438) (CI retention applies); SHA-256 reported by CI: `950EE416A7B7001FD1335D010A0148F85530CA59C3D7AB2CA8C85A3F87FD8117`. Inactive development artifact only.

Run #45 failed the test analyzer; run #46 corrected compilation but failed three backup runtime cases (313/316 passed). Private WAL snapshot format correction awaiting CI; run #44 remains the latest verified executable.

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
