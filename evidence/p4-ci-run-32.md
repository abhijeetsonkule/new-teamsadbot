# P4 CI run #32 — ngrok acquisition compilation failure

- [Run 49163505569](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49163505569), source `f6a280cb2f98ba8ef3fd8d4145d3fbb2f019a822`, job 151237630261; completed 2026-12-13T21:04:16Z, failure.
- `AgentAcquisition.cs(87,14): error CS0234` — Exists does not exist in TeamsADBot.Core.Directory. Build failed, zero warnings, one error. Tests, lock emission, EXE smoke and publication skipped; evidence upload succeeded.
- Correction: fully qualify System.IO.Directory.Exists; add two synthetic staging cases, preserve all original tests. Locked rebuild required. Run #31 remains last successful build (193 tests). No vendor acquisition, live process, actual AD or production approval.
