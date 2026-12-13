# TeamsADBot — P0 source draft

**Not a functioning release. No EXE included. No live AD operations.**

Authoritative requirements: `SOURCE_OF_TRUTH.md` v2.1. This checkout implements only an uncompiled first-phase foundation: a sole .NET 10 Windows x64 WPF entry project, draft SCM/ASP.NET Core host, SDK route wiring with unconditional deny, and explicitly synthetic local status / SQLite smoke. The live service is not installed or configured. `--service` is an inactive foundation host, not a validated SCM deployment. No AD adapter or credentials exist.

## First real build

Use an approved Windows x64 development machine (not a production DC), stable .NET 10 SDK, NuGet connectivity, and PowerShell. Review candidate package versions against current vulnerability advisories and the matching SDK sample. The candidates have not been restored in this environment. Run from repository root:

```powershell
powershell -NoProfile -File .\packaging\build-p0.ps1 -InitializeLocks
```

Review generated `global.json`, all `packages.lock.json` files and actual build/test logs. Subsequent builds use `build-p0.ps1` without `-InitializeLocks` after archiving any earlier publish output. Never claim P0 passed on compilation alone: validate the exact Windows binary, UI, SQLite native load, SCM behavior and actual official authenticated SDK fixture. The current P0 closed authentication is intentionally NOT Microsoft JWT authentication; P0 remains incomplete until that is implemented and tested. Do not remove its deny guard to test with unauthenticated public requests.

See `PROJECT_STATUS.md` for phase status and blockers. Do not copy local-only infrastructure reports into this source tree or commit credentials. No ngrok agent is bundled; one distributed application EXE remains the target, not a delivered artifact.

## Optional Windows CI bootstrap (development only)

The manual-dispatch workflow `.github/workflows/p0-windows-build.yml` uses a GitHub-hosted Windows runner and no corporate credentials. It requires an approved dedicated private repository with Actions enabled and available minutes, and a stable .NET 10 SDK already available on the runner; check the pinned action revisions and candidate dependencies before use. It records the runner's exact SDK in `global.json`, creates candidate dependency locks, runs locked restore/build/tests, publishes the single EXE and executes `packaging/smoke-p0.ps1`. Review and commit verified lock candidates rather than silently updating them. If the runner lacks the required SDK or a candidate dependency is unavailable, fail and correct on the approved Windows build environment. No deploy, push, corporate network access or release job is included. Successful CI would establish only an inactive development build, not the official authenticated SDK fixture, SCM acceptance or production readiness. Local Windows developers can run the smoke script after publishing. Do not run on a machine already hosting port 3978. CI is unexecuted as of this handoff.

### P0 bootstrap recovery
The build script selects an installed stable .NET 10 SDK explicitly, even when a newer major SDK is installed. It refuses to overwrite existing SDK/lock candidates. If initial restore/locked restore fails, newly created candidate files are moved to `artifacts/failed-bootstrap-*` for review; retry initialization only after the cause is corrected. Interrupted processes may leave partial candidates, which must be reviewed and archived before retry. A later build failure retains successfully restored locks for review and locked retry. The smoke script checks invalid synthetic bearer denial and unapproved routes in addition to native SQLite and loopback startup. These Windows scripts are not executed in the current environment.

### Repository CI trigger
In the designated private repository, the P0 workflow also runs when its own workflow file changes on `main`. Other commits do not auto-trigger it. Manual dispatch remains available; review actual Actions results and account usage before further runs. No deploy or production access is configured.

### First successful development build and current auth work
Run #1 passed build, two unit tests and inactive process smoke. The development EXE and evidence ZIP are available from [Run #1](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49101251376); see evidence/p0-ci-run-1.md for checksum and limitations. This is not the final app. The new public-channel JWT registration and isolated synthetic fixture are not wired into the release host; that host still denies all callers. The new test graph needs actual CI restore and verification. Actual Microsoft-issued channel authentication and full P0 exit criteria remain pending.

### Current P0 evidence
Run #2 passed 10 tests and inactive single-EXE smoke. Exact SDK 10.0.404 and package locks are now committed; use the normal locked build, not `-InitializeLocks`. The newly added SDK HTTP fixture must pass CI before claiming it works. See `evidence/p0-ci-run-2.md` and current PROJECT_STATUS. No production readiness.
