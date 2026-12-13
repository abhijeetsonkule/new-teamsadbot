# P2 CI run #18 — failed SDK fixture compilation

- [Run 49113127385](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49113127385), job 151077256942, source `9345b5e7826b0c52c78ef14701b8814797e91361`, completed 2026-12-13T13:06:00Z, failure.
- Observed `TeamsSdkRoutingTests.cs(65,43): error CS0246` (IChannelServiceClientFactory unresolved) and `(65,30): error CS0311` (consequent AddSingleton registration type mismatch). Build FAILED, 0 warnings, 2 errors. No new tests executed, no new EXE artifact; evidence upload succeeded.
- Correction: add Microsoft.Agents.Builder import matching previously successful SdkHttpFixtureTests.cs. No new package, no disabled checks. Corrected CI must verify compilation, tests and publish. Run #17 remains last verified build (136 tests). No live access or production approval.
