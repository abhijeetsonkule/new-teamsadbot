# P3 CI run #28 — joined Teams/browser terminal receipt failure

- [Run 49123628948](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49123628948), job 151110328024, source `ebf8e0447c231e315deb147dd8c8807cc08bf23e`; completed 2026-12-13T14:49:18Z, failure.
- Build succeeded (0 warnings/errors). 172 passed, 1 failed, 0 skipped (173 total). `BrowserHttpFixtureTests.HttpsCookieAndAntiforgeryFixtureRevealsOnlyOnce` line 196: expected `Browser response sent` substring absent. Earlier verified outcome/reveal and replay assertions passed in the test sequence; subsequent non-disclosure/status checks not reached. Lock emission, EXE smoke and artifact publication skipped; evidence upload succeeded.
- Fix terminal `HandleSubmit` result to pass ledger HandoverStatus to renderer; preserve ownership and separate AD result. One targeted regression added, joined fixture unchanged. Corrective CI required. Run #27 remains last verified full build (172 tests), no live operations.
