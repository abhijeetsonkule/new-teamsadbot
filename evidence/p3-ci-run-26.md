# P3 CI run #26 — OIDC security remediation verified

- [Run 49120844704](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49120844704), source `3ac72b1e1fe8244ce025a3c3a4321c5e4fe8ec4a`, job 151101562488; completed 2026-12-13T14:23:04Z, success.
- Both app and test graphs resolved Microsoft.Bcl.Cryptography 10.0.16; no NU1903 failure. 168 passed, zero failed/skipped, zero warnings/errors; candidate refresh then locked build and inactive EXE smoke passed. All four generated JSON lock candidates emitted and reviewed; subsequent workflow locked-only. Actual bundled runtime patch review and independent binary rehash pending.
- EXE SHA-256 `36CE09CC7EA7DF6A5F6214F92E20E2D1C65A83AEB032A8B1C5EA7B35FA2D70C3`; artifact 16678609638, evidence 16678603856, expires 2026-12-20. No actual Entra sign-in or live AD/Teams.
