# Decision log
- P0 only: fail closed on every HTTP call until official channel token validation and RBAC are verified. This is a deliberate incomplete compile-first foundation, not a change to the SOT.
- Local Git only: no destination repository/account selected for this project. No remote mutation attempted.
- Candidate versions are not restored or approved dependency locks. The first real Windows restore must confirm them and resolve any vulnerabilities/API mismatches before claiming P0 passed.
- Source-only handoff at current turn end; no five-hour unattended execution or automatic deployment.

- P0 continuation: prepare optional manual GitHub-hosted Windows CI instead of guessing a destination or uploading corporate data. It may consume existing Actions quota; use only an approved repository/runner. No deployment. Process-mode smoke is explicitly not SCM acceptance. SDK remains compile-first, closed auth remains in force, no source phase advancement before required evidence.

- 2026-12-13: permit narrowly scoped workflow-file push trigger on main for initial P0 CI bootstrap because initial manual dispatch is unavailable through the connected interface. Retain manual dispatch, read-only CI permissions, 30-minute job timeout, no credentials, no deployment. This does not change the application specification, enable writes, or authorize a paid upgrade.
