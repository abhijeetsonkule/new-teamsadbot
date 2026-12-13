# P4 Windows CI run #48 — FAIL (platform analyzer)
- Run https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49172698975 ; job 151266980490; source 3a8d805f8fe3d048adf9de17ea500a62f04c8703.
- Build failed at 2026-12-13T22:30:10Z: 0 warnings, 4 errors CA1416 in BackupFilePolicy.cs lines 13–14; SecurityIdentifier and WellKnownSidType calls in private helpers lacked Windows-only annotations.
- Tests, publish, smoke and executable upload skipped; build evidence upload succeeded. No new verified artifact.
- Latest verified run #47: 317 tests, zero warnings/errors, inactive EXE SHA-256 66E3624DCFFEF1B55C8A3F59050E10AC31BE4590C2F116953846B4275F11F00B.
- Correct only platform annotations, retain analyzer enforcement and file ACL policy; no live operations.
