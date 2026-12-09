# RC17 — verified results / подтверждённые результаты

Source / источник: `RC17-Complete-20261209-114059186.zip`, 9 December 2026. Raw diagnostics are kept outside Git because they may contain machine-specific data.

- Build 1.0.0.17: successful / успешно.
- EXE SHA-256: `6BC74817D8185341AC31E15DDE8C4A6B8F09BFF57624DFF597B13CF2B3A113C3`.
- Initial journal recovery, seed ordering and failure release, WMI row projection, exact bootstrap, route-index reuse/foreign retention and final cleanup: 6 OK, 0 FAIL, 0 WARN, 0 SKIP.
- Incremental DNSAPI verified; ETW active; bootstrap=1; 95 owned routes cleaned; ledger empty after closing the WPF process.
- CPU after warm-up: 0.586% of one logical processor; enable-to-end: 0.855% over 157.2 seconds. Both below 1%.
- Combined system CPU unavailable due to insufficient counter coverage; active native IPv6 and long-term stability not established.
- `TargetMet = true`; final exit 0.

The `rc17` tag preserves the tested source archive. Subsequent documentation and Git tooling commits do not modify application source code. Historical development notes describe the state before this final report and are retained unedited.
