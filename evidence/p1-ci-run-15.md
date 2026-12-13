# P1 CI run #15 — isolated reset engine and development exit

- [Run 49111646154](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49111646154), source `ed8c9a6f9735ccce0df4a2818c78504f5915a33a`, job 151072563103; completed 2026-12-13T12:51:29Z.
- Observed success and 110 passing tests. CI output:
```
2026-12-13T12:50:54.4757635Z Build succeeded.
2026-12-13T12:50:54.4758092Z     0 Warning(s)
2026-12-13T12:50:54.4759331Z     0 Error(s)
2026-12-13T12:51:09.3495591Z Passed!  - Failed:     0, Passed:   110, Skipped:     0, Total:   110, Duration: 11 s - TeamsADBot.UnitTests.dll (net10.0)
2026-12-13T12:51:17.7311989Z Hash      : 51E602AC37E1B912F40F7D7D5914B8FB0EB24166C7E8735C430215E0EA8F4DDA
2026-12-13T12:51:21.3366701Z PASS: bundled development host opened loopback only after native SQLite smoke; unauthenticated and invalid synthetic bearer POST denied; unapproved routes unavailable.
```
- Plan §3 development exit review: native Kerberos connection/reader/status/guards, unlock and isolated native reset primitive compiled; synthetic status/unlock/reset, protection, durable audit failure/no dispatch, replay, flag and metadata verification tests passed. No plaintext or NTLM fallback path intended. Actual service identity, secure negotiated transport, AD batch behavior and delegation must be proven in approved lab; native reset orchestration and browser delivery P3. No live AD or production approval. Independent EXE rehash pending.
