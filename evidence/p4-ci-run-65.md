# P4 Windows CI run #65 — verified
- Run https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49179412401 ; job 151288460088; source 91e0d8656ce08de92718b89e9833b8bf7c18a005.
- All steps success; locked compile zero warnings/errors at 2026-12-13T23:34:18Z.
- Tests 2026-12-13T23:34:52Z: 452 passed, 0 failed/skipped; two restricted-token NTFS tests passed.
- CI EXE SHA-256 8C40452B03049DB67C4DF31207A4DE75FD36D852339D658C8D9421F4C5B7A1F8.
- Smoke 2026-12-13T23:35:07Z: bundled SQLite, loopback only, unauthenticated/invalid synthetic bearer denied, unapproved routes unavailable.
- EXE artifact 16704005115; evidence 16703730820; nonexpired when checked. Logs/metadata verified; binary not independently downloaded or hashed.
- Actual restricted CI runner thread token tested against NTFS: ledger write/reopen/checkpoint/deduplication and denial of root creation, DB deletion, config modification, admin-only reads. Not actual domain service identity, separate normal user, SCM, or crash recovery. No deployed paths or production permissions changed.
