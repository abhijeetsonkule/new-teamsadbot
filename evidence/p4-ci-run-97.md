# P4 Windows CI run #97 — verified
- Run https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49593797712 ; job 152718144529; source 4694b14a787c9b2a29eb0599e1a226fc14ddd2be.
- Build succeeded 2026-12-15T16:48:18Z, 0 warnings/errors; 631 tests passed at 16:48:56Z, 0 failed/skipped. Smoke passed 16:49:11Z, loopback only, bundled native SQLite, unauthenticated/invalid bearer denied and unapproved routes unavailable.
- CI EXE SHA-256 93BBC8CE7938788D07EA004283DDD1F4F79C8B9A8E8373025A4E5CBD1CF32229; EXE artifact 16905942571; evidence 16905997286. Logs and artifact metadata verified, binary not independently downloaded or hashed. Native repair/uninstall, SCM/GUI/IPC, ngrok and AD acceptance not exercised.
- Existing build script verifies locked restore, Release solution build/test and exactly one self-contained Windows x64 publish file. Smoke script explicitly tests uninstalled process mode, not actual SCM or official channel authentication.

## Independent artifact verification — 2026-12-15
- Supersedes the earlier limitation above: both exact GitHub ZIP artifacts were downloaded and independently hashed; ZIP digests match metadata. Extracted sole file TeamsADBot.exe (81,074,349 bytes), SHA-256 independently calculated and matched 93BBC8CE7938788D07EA004283DDD1F4F79C8B9A8E8373025A4E5CBD1CF32229. PE AMD64/PE32+ verified; no native execution here. Exact TRX parsed 631 Passed, 71 classes. See ../docs/P5_TEST_RESULTS.md.
