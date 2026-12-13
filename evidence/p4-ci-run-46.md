# P4 Windows CI run #46 — FAIL (runtime tests)
- Run https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49171913826 ; job 151264435895; source cd946e49bd3491c80cfec7743abcd5b12b466394.
- Compile at 2026-12-13T22:22:37Z: 0 warnings/errors. xUnit analyzer correction cleared.
- Test log 2026-12-13T22:22:59Z: 313 passed, 3 failed, 0 skipped, total 316.
- EncryptedSnapshotRehearsesWithoutOverwritingNewerLedger, CorruptEncryptedImageDeniedWithoutReceipt and RevocationBeforeReceiptBlocksBackup failed due to AUDIT_BACKUP_WAL_IMAGE in SerializeBackup. Last case expected authorization exception but snapshot preparation failed earlier.
- Publish and smoke skipped; no new verified EXE. Job evidence upload still running at first observation.
- Last verified run #44: 310 tests, inactive EXE SHA-256 950EE416A7B7001FD1335D010A0148F85530CA59C3D7AB2CA8C85A3F87FD8117.
- Corrective approach: https://www.sqlite.org/c3ref/deserialize.html and https://www.sqlite.org/fileformat.html explicitly document WAL-format header bytes 18/19 and conversion on the input copy. No change to live source journal mode, security gates or production data.
