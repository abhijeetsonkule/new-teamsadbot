# P4 Windows CI run #62 — verified
- Run https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49178304598 ; job 151284877975; source 8d0f3ef97740ac28b26dbfad7fd961a6aba216d6.
- All steps success; locked Windows compile zero warnings/errors at 2026-12-13T23:23:34Z.
- Tests 2026-12-13T23:24:01Z: 433 passed, 0 failed/skipped; four locked SQLite provider WAL lifecycle experiments passed.
- CI EXE SHA-256 F56F948418702A664BDE9AE34E23C2198600C5212191BFA7E086BF4653C02510.
- Smoke 2026-12-13T23:24:17Z: native SQLite, loopback-only, invalid/unauthenticated bearer denied, unapproved routes unavailable.
- EXE artifact 16703570187; evidence 16703560396; both nonexpired when checked. Logs and artifact metadata verified; binary not independently downloaded/hashed.
- Exact locked provider supports tested NO_CKPT_ON_CLOSE option, explicit checkpoint, repeated reopen and atomic rollback in disposable databases. This is not evidence of restricted service-token access, cross-process crash recovery, actual deployment, or the PERSIST_WAL file-control API.
