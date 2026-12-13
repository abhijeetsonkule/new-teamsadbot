# P1 CI run #14 — Windows configuration ACL evidence

- [Run 49111399880](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49111399880), source `19548263146d8fbde4922a53a46a717372571999`, job 151071769834; completed 2026-12-13T12:49:19Z.
- Observed success and 104 passing tests. CI output:
```
2026-12-13T12:48:35.7641377Z Build succeeded.
2026-12-13T12:48:35.7641769Z     0 Warning(s)
2026-12-13T12:48:35.7642088Z     0 Error(s)
2026-12-13T12:48:48.7582633Z Passed!  - Failed:     0, Passed:   104, Skipped:     0, Total:   104, Duration: 10 s - TeamsADBot.UnitTests.dll (net10.0)
2026-12-13T12:49:01.4703647Z Hash      : 943326D7769E58481FC17ED9B6191532D5CEFEDB9EC6E35B664F9B223BC884E3
2026-12-13T12:49:07.1424743Z PASS: bundled development host opened loopback only after native SQLite smoke; unauthenticated and invalid synthetic bearer POST denied; unapproved routes unavailable.
```
- Structural ACL fixtures only; no production effective service-token evidence. No live AD. Independent EXE rehash pending.
