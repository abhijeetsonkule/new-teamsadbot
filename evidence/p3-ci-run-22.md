# P3 CI run #22 — failed browser endpoint compilation

- [Run 49117979171](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49117979171), job 151092540117, source `d1c06a884d9bc75fb4c4aa5c3fab9c6998a6b489`, completed 2026-12-13T13:54:16Z, failure.
- Observed `BrowserResetEndpoints.cs(118,40): error CS0246` (StreamWriter type or namespace not found) in TeamsADBot.App.csproj. Build FAILED, 0 warnings, 1 error. No new tests executed; lock emission, EXE smoke and executable artifact upload skipped. Evidence upload succeeded.
- Correction: explicit `using System.IO;` in endpoint source. No package changes, test removal or security bypass. Corrected CI must verify compilation, HTTPS fixture and publish. Run #21 remains last verified build (160 tests). No live AD/Teams/OIDC or production approval.
