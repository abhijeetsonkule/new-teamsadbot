# P4 Windows CI run #59 — compilation failed
- Run https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49177124537 ; job 151281108605; source ebfc10d573639677517c74ec0c2cef87f0b54604.
- Build failed at 2026-12-13T23:12:04Z: 0 warnings, 1 CS0234 error in FreshAuditInitialization.cs(24,42). Unqualified Directory.Exists resolved to TeamsADBot.Core.Directory instead of System.IO.Directory.
- Tests, publish, inactive EXE smoke and EXE artifact upload skipped. Build evidence upload succeeded. No new verified executable.
- Corrective change: explicitly qualify System.IO.Directory.Exists; retain existing sidecar checks, schema, permissions and all tests.
- Latest verified build #58 remains 410 tests passed, zero warnings/errors and inactive EXE smoke success. Actual service-effective audit access remains unresolved.
