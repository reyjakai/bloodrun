# Known issues

Ledger for the bounded review loop. One row per issue. Status is one of: `open`, `fixed`, `escalate: neon`, `wontfix (documented non-goal)`.
Severity: high = wrong result or conformance failure, security escape, or data loss; med; low.
Round found: `audit` means carried over from the 45-round review of Dec 30-31, 2026; `baseline` means found by the first `conformance/run` on `loop/conformance-gate`.

| id | severity | area | status | round found | notes |
|---|---|---|---|---|---|
| KI-01 | high | smart-cache false greens | open | audit | Recurring in the 45-round review. Not re-verified here; conformance 08-cache passes a plain save/restore. |
| KI-02 | high | smart-cache: Linux tests 30 and 33 fail | open | baseline | On Orthanc, test 30 "Deferred local composite action replays when downstream step misses" and test 33 "Downstream cache peek-ahead skips docker compose up" fail with `cached` false, expected true. Both are POSIX-only, so Windows skips them. Steps still run, so this looks like lost cache hits rather than a false green; confirm before downgrading. |
| KI-03 | high | symlink confinement | open | audit | Recurring in the review. Not re-verified here. |
| KI-04 | med | expression edge cases | open | audit | Recurring in the review. Conformance 02-env-expressions (format, contains, startsWith, join, fromJSON, github.event_name) passes on both OSes. |
| KI-05 | high | WSL bash.exe hijack on Windows | open | audit | Found in round 24 and again in round 41. Not re-verified here. |
| KI-06 | med | composite-action cache key missing github.token | open | audit | Not re-verified here. |
| KI-07 | med | python3.12 lookup on Windows | open | audit | Not re-verified here. |
| KI-08 | low | Windows skips 53 of 107 tests | open | audit | POSIX-only tests. Windows coverage gaps hide Linux-only regressions and the reverse. |
| KI-09 | low | unsupported features | wontfix (documented non-goal) | baseline | See DROP_IN.md: reusable workflows, job containers, environment rules, OIDC, job-level concurrency, workflow_run/issue_comment/merge_group, cross-repo checkout, cross-OS runs-on, sandbox on Windows/macOS. |
| KI-10 | low | partial features | open | baseline | See DROP_IN.md: fail-fast/max-parallel, setup-node/setup-python, marketplace JS actions, docker:// actions, `--cache`, permissions. |

Baseline gate, Dec 31, 2026:
- Windows (Reyjakai): tests 54 passed / 0 failed / 53 skipped; conformance 12 passed / 0 failed / 1 skipped (13-services-linux, linux only).
- Linux (Orthanc): tests 105 passed / 2 failed / 0 skipped; conformance 13 passed / 0 failed / 0 skipped. Failing tests: 30, 33 (KI-02).
