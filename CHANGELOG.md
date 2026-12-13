# Changelog
## 0.1.0-source-draft
- Added single Windows WPF entry project and draft Windows Service / SDK hosting branch.
- Added isolated local synthetic status and in-memory SQLite smoke code and two unexecuted unit tests.
- Added build scripts, candidate dependency versions and explicit phase blockers.
- No live AD, actual Teams authentication, ngrok, installer, credential handover or verified EXE.

## P0 continuation (uncompiled)
- Added explicit Agents SDK application-options registration, native SQLite startup check, manual Windows CI build path and inactive process smoke script.
- Rechecked build blockers; no Windows build, CI execution or live authentication was performed. No phase advancement.

- P0: explicitly select installed stable .NET 10; preserve failed bootstrap candidates separately; avoid overwriting lock inputs; extend inactive host negative smoke cases. No runtime claims.
