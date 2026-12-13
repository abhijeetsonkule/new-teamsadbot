# P0 CI run #2 — verified evidence

- Source: `41600414637784ea1dbe1f4a2185c4389dd16ec9`; run [49107483707](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49107483707), job `151059327930`; completed success on 2026-12-13.
- Release build: 0 warnings, 0 errors. Tests: 10 passed, 0 failed, 0 skipped. Covers 2 prior fixtures plus 8 JWT registration/middleware cases. Does not establish a genuine Microsoft-issued token or full Teams workflow.
- Single published EXE and inactive process smoke passed. Native SQLite loaded, loopback-only listener, missing/invalid token denied and unapproved routes unavailable.
- CI-reported EXE SHA-256: `C718EDC5F0B44B9F44C7137A0220CBAD1F63D863A6229C88B3723EF43007C279`.
- EXE ZIP artifact `16673556367`, 74990501 bytes, archive SHA-256 `de1f315aca579a4fbfd33635676b583ca58a8993f03ef58b20193e8ea830a64e`; evidence ZIP `16673037889`. Independent EXE rehash not performed. Artifacts expire 2026-12-20.
- SDK 10.0.404, exact generated global.json and three lock files decoded from CI log and JSON/direct package graph reviewed; byte-preserving ASCII/CRLF import. Locked rebuild still required after commit. No claim of independent supply-chain approval.
- SCM/GUI interaction, clean Windows 11 installation, official issued-token validation, real AD/Teams/ngrok and all production gates remain pending. Release host all-deny; synthetic fixtures only.
