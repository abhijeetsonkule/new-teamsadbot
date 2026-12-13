# P1 CI run #12 — corrected DPAPI evidence

- [Run 49110931357](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49110931357), source `7e596a3c609354c539f229cfa8c28b0c83e28925`, job 151070279493; completed 2026-12-13T12:44:32Z.
- Observed success and 85 passing tests. CI output:
```
2026-12-13T12:43:44.9216800Z Build succeeded.
2026-12-13T12:43:44.9217527Z     0 Warning(s)
2026-12-13T12:43:44.9218130Z     0 Error(s)
2026-12-13T12:44:03.3280036Z Passed!  - Failed:     0, Passed:    85, Skipped:     0, Total:    85, Duration: 12 s - TeamsADBot.UnitTests.dll (net10.0)
2026-12-13T12:44:15.8008518Z Hash      : F0CBC7D071A79BD4FE5EF0E8DF29FE67F67C8B68566CFCBFB11BB656A7085172
2026-12-13T12:44:21.3046119Z PASS: bundled development host opened loopback only after native SQLite smoke; unauthenticated and invalid synthetic bearer POST denied; unapproved routes unavailable.
```
- Exact generated lock candidates decoded from CI and parsed; Core ProtectedData resolved 10.0.7. Committed for development; locked-only rebuild pending. No real configuration/ACL/AD activation; independent EXE rehash pending.
