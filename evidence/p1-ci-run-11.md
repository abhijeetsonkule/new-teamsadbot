# P1 CI run #11 — failed protected envelope compilation

- [Run 49110640558](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49110640558), job 151069359757, source `41776a55ce9f15638f40d65c362b1acb7159ce30`, conclusion failure.
- Build failed at 2026-12-13T12:40:44Z: three CA1416 errors in `tests/TeamsADBot.UnitTests/ProtectedConfigurationTests.cs`, lines 49, 58, 59. Windows-only `ProtectedConfigurationEnvelope.Decrypt(ReadOnlySpan<byte>)` invoked from assertion lambdas not recognized as Windows-restricted.
- Actual job steps: checkout successful; restore/compile/test/publish failed; lock emission, smoke and EXE upload skipped; evidence upload successful. No new passing tests or EXE. Run #10 remains last verified build (76 tests).
- Correction: annotate three Windows-only test methods, preserve runtime checks and warnings-as-errors; repeat controlled dependency restore. No production access or activation.
