# P1 CI run #13 — encrypted disabled draft store evidence

- [Run 49111156222](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49111156222), source `8bb63f1852a7ae058ea7fc1c7fa71a1c05354efc`, job 151070998559; completed 2026-12-13T12:46:59Z.
- Observed success and 95 passing tests. CI output:
```
2026-12-13T12:46:10.7813357Z Build succeeded.
2026-12-13T12:46:10.7827601Z     0 Warning(s)
2026-12-13T12:46:10.7950339Z     0 Error(s)
2026-12-13T12:46:31.0604965Z Passed!  - Failed:     0, Passed:    95, Skipped:     0, Total:    95, Duration: 14 s - TeamsADBot.UnitTests.dll (net10.0)
2026-12-13T12:46:41.7376525Z Hash      : 1AA957E1443CCC9D68A856A1A88F5530962BD657E2811E91BCCD02742B896810
2026-12-13T12:46:47.9845244Z PASS: bundled development host opened loopback only after native SQLite smoke; unauthenticated and invalid synthetic bearer POST denied; unapproved routes unavailable.
```
- Committed locked graph, encrypted draft store and schema fixtures. Test path approval was synthetic, not real production ACL validation. No AD writes or release approval. Independent EXE rehash pending.
