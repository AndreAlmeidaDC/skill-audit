# Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-26 | 2026.12.26 | Includes the coverage engine (3.1) that was waiting in a branch since October: explicit coverage gaps and exit code 2. Detects prompt override, stealth and exfiltration written in Portuguese and Spanish. Python analysis follows import aliases, `os.exec*`, `os.popen`, pickle and reflective `getattr`. New `triage` view separates prohibitions such as "do not send credentials". Rating and `--strict` are unchanged by it. Updates are now scripted (`scripts/skill_update.py`): cached check, consented update and rollback, pinned origin and integrity manifest. |
| 2026-10-15 | 2026.10.15 | Engine/report 3.1: explicit incomplete coverage and exit 2, build/hidden/unknown-extension text scanning, bounded inventory/text/archive metadata, linear mixed-script detection, CRLF/BOM support, external report paths and regression fixtures. Archive contents and opaque bytes remain unreviewed; no certification or automatic admission. |
| 2026-09-02 | 2026.09.02 | Rebuilt the auditor around an untrusted-target model. Removed package-controlled suppression and capability-based severity downgrades; added package-integrity, Unicode, AST, dependency, GitHub Actions, capability-diff and attack-chain analysis; added external expiring suppressions, SARIF, sandbox plans, regression tests and CI. |
| 2026-06-11 | 2026.06.11 | Added declared-capability reconciliation and false-positive handling. Superseded because target-controlled declarations and markers could affect severity. |
| 2026-06-10 | 2026.06.10 | Synced shared version-check protocol. |
| 2026-06-02 | 2026.06.02 | Initial standardized public package. |
