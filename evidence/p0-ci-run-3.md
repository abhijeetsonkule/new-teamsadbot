# P0 CI run #3 — development gate evidence

- [Run 49107778686](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49107778686), job 151060287507, source `4e2193550e94539d9c70d7552783efb495d8f461`, completed 2026-12-13T12:11:12Z, success.
- Windows 2025; locked SDK 10.0.404 and committed NuGet lock files. Build 0 warnings, 0 errors; 11 passed, 0 failed, 0 skipped. Includes test-only Kestrel signed synthetic activity → official Agents SDK adapter → synthetic status; missing/invalid bearer denied. No external channel service.
- Single EXE publish and inactive process smoke passed: native SQLite, loopback only, denied missing/invalid bearer, no unapproved routes. CI EXE SHA-256 `F968D90F1501CF10E5B663AE7C75D38112215DDBC6ACC9338774248A0CAF13ED`. Independent binary rehash not performed.
- EXE artifact 16673692361 (74990516-byte ZIP), archive digest `sha256:b9f7f6268a7863476cc99464e549365e8673a8bc0cef851191b684396bc04d6c`; evidence 16673184160. Expires 2026-12-20.
- P0 development exit per §26 passed. Not production acceptance; genuine Microsoft-issued JWT, tenant/RBAC, WPF interaction, SCM, live AD and clean Win11 pending. Production host closed. No corporate secrets or live writes.
