# PROJECT_STATUS — P0 CI IN PROGRESS

Specification: v2.1. Time-box limit: 300 minutes; no claim that 300 minutes were spent. Execution ends in this conversation turn, not a background job.

| Phase | Status | Evidence / next step |
|---|---|---|
| P0 | IN PROGRESS — Windows CI | Run #1 started; actual restore/build/tests/publish result pending. Official channel JWT validation remains pending. |
| P1 | PENDING | Strict compile-first gate not met. No AD mutation primitives or durable audit implemented. |
| P2 | PENDING | No live Teams auth/RBAC/commands. |
| P3 | PENDING | No browser OIDC or password handover. |
| P4 | PENDING | No full wizard, SCM installation, ngrok or Teams ZIP. |
| P5 | PENDING | No C# runtime tests, Windows or approved lab acceptance. |
| P6 | BLOCKED — partial handoff | Source only; EXE and its checksum unavailable. |

Actual executed checks: `python evidence/static-checks.py` (see evidence/static-results.txt). These are static/XML/SQL specification checks, not C# test results. Two C# fixture tests are authored, neither executed. No dependency locks or global.json created; package versions are provisional. No live external service connected or AD changed. All G01–G12 and applicable acceptance matrix cases remain PENDING/BLOCKED. No production approval.

Local Git initialized for this source draft. No push; no approved target repository selected. See Git history/bundle for exact commit. No real corporate evidence included. Next action: approved Windows runner, actual dependency restore and authenticated SDK compile-first check. Do not advance P1 until P0 exit criteria are evidenced.

Handoff evidence collected at 2026-12-13T00:53:10Z. The actual SDK/network probe output is in `evidence/build-probe.txt`. Static checks rerun after final source edits. No EXE exists, so no EXE hash can be supplied.

## P0 continuation — Windows build path prepared, not run
- Rechecked environment: Linux x64, `dotnet` unavailable (127), NuGet DNS failed (6); see `evidence/p0-recheck.txt`. Read-only GitHub searches for the project name across linked accounts returned no matching repository. No remote changes or workflow runs.
- Added explicit official SDK application-options registration and a bundled native SQLite startup probe. Authentication remains closed to every HTTP caller; official channel JWT authentication and authenticated fixture remain PENDING. All live operations remain absent/disabled.
- Added manual Windows CI bootstrap and bounded local process smoke (loopback ownership, unauthenticated request denial and unavailable diagnostics). CI/PowerShell/C# runtime execution remains PENDING. Bootstrap uses runner-installed stable .NET 10, provisional dependency pins, and exports lock candidates for review. It is not an SCM/clean Windows 11 acceptance test or a release workflow. Action commit references checked; supply-chain review and GitHub runner availability/usage approval pending.
- Source of Truth remains unchanged; phase order unchanged. P0 is BLOCKED, P1–P5 PENDING, P6 BLOCKED. No EXE or EXE SHA-256, no live AD/Teams/ngrok traffic, no production approval. Use a dedicated approved repository or approved Windows development system for the next actual build. No ongoing background task.

## P0 continuation — build bootstrap recovery and negative smoke coverage
- Environment rechecked: Linux x64, no `dotnet`, no PowerShell, no C# compiler; NuGet DNS still fails. Broader connected repository search found no dedicated matching project; an existing separate project's repository was not modified. No Windows runner execution or remote push.
- Revised build script to select stable installed .NET 10 explicitly, reject overwriting existing SDK/lock candidates, archive newly generated failed-bootstrap candidates and use absolute test results path. Added synthetic invalid-bearer and unapproved public-route checks to Windows smoke script. CI now retains failed-bootstrap evidence. These scripts are authored, not executed on Windows.
- Microsoft Learn SDK host registration patterns checked against https://learn.microsoft.com/en-us/dotnet/api/microsoft.agents.hosting.aspnetcore.servicecollectionextensions and https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/quickstart?pivots=dotnet. This is source review only; official channel authentication still absent. No fabricated locks or binaries.
- P0 remains BLOCKED; P1–P5 PENDING, P6 BLOCKED. No production connectivity or mutation attempted. No background task. Next step remains actual approved Windows build; no extension or restart of the 300-minute limit is implied.

## Repository synchronization — 2026-12-13
- User-designated private remote: https://github.com/r8898278453-coder/new-teamsadbot; default branch `main`. GitHub connector confirmed write access.
- Imported all 29 tracked files from local snapshot `f141ac5821610cb3e6b9c04f1bc8ddf70a53f3cf`. Remote import commit `133ce4b8406c3d8214e7c45804279e83635407cf` has the identical Git tree `b391940661a68b26d3ab16a14d7f892c33fcfe6e`. Original local history remains in the supplied Git bundle; the remote has new commit history.
- Source of Truth v2.1 unchanged. Confidential environment evidence and production credentials not imported.
- Windows development workflow is registered and active (workflow ID 452180295). Zero runs observed at verification. Workflow is manual-dispatch only; connected GitHub actions do not expose initial workflow dispatch. Repository owner can start it from Actions after reviewing dependencies, runner availability and included minutes.
- P0 compile/authenticated-fixture gates remain PENDING/BLOCKED until actual evidence; P1–P5 PENDING, P6 BLOCKED. No EXE or EXE checksum generated. No live AD/Teams/ngrok operations. No automatic background work or restart of the 300-minute deadline.
- Use this repository as the authoritative remote for subsequent phase commits. Update PROJECT_STATUS and CHANGELOG with actual build/test evidence at each checkpoint. Do not advance on a failed/unverified compile gate.

## P0 build recovery — 2026-12-13, requested continuation
- Rechecked remote main and Actions: no workflow runs existed before this change. Existing manual-dispatch workflow cannot be dispatched directly through the connected API.
- Add a push trigger limited to changes to the P0 workflow itself on main, retaining manual dispatch. This requests one bounded Windows 2025 development build; documentation and tracking-only changes do not trigger it. No deployment, corporate secrets, or production connectivity. No plan upgrade or spending settings changed; runner quota and billing availability not verified.
- Build result, locked dependencies, tests, and exact EXE hash remain PENDING until GitHub reports evidence. The all-deny foundation still lacks official authenticated SDK fixture and SCM acceptance. Do not start P1 on a mere compile or a queued job.
- Original 300-minute elapsed-time directive is preserved; no reset or extension is assumed. This is a separately requested build-recovery action after the earlier handoff, not a claim that original five-hour delivery succeeded.

### First observed Windows CI run
- Run #1, ID `49101251376`: https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49101251376
- Source commit `b699a90461cd7bc7a19f5e00ba6699da8c5aa1c2`; push-triggered at 2026-12-13 10:59:57 UTC (16:29:57 IST). Observed `in_progress`; job setup completed successfully, checkout in progress, all build/test/publish/smoke steps pending.
- No executable, checksum, passing runtime test, or P0 exit approval claimed. Tracking-only commit does not trigger another build.
- Subsequent check: checkout completed successfully; restore/compile/test/publish step is in progress. No completed result yet.
