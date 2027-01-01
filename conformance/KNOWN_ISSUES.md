# Known issues

Ledger for the bounded review loop. One row per issue. Status is one of: `open`, `fixed`, `escalate: neon`, `wontfix (documented non-goal)`.
Severity: high = wrong result or conformance failure, security escape, or data loss; med; low.
Round found: `audit` means carried over from the 45-round review of Dec 30-31, 2026; `baseline` means found by the first `conformance/run` on `loop/conformance-gate`.

| id | severity | area | status | round found | notes |
|---|---|---|---|---|---|
| KI-01 | high | smart-cache false greens | open | audit | Recurring in the 45-round review. Not re-verified here; conformance 08-cache passes a plain save/restore. |
| KI-02 | high | smart-cache: Linux tests 30 and 33 fail | fixed | baseline | Fixed in `23a62df` (`loop r1: KI-02`): `append_github_ctx_for_local_action_cache` (`src/runner.blood:388`) excludes ephemeral per-run `event_path` (event contents remain hashed via `eff_event_sha`). Added cross-OS test 108. Verified green on Windows and Linux CI run 53076638251. |
| KI-03 | high | symlink confinement | open | audit | Recurring in the review. Not re-verified here. |
| KI-04 | med | expression edge cases | open | audit | Recurring in the review. Conformance 02-env-expressions (format, contains, startsWith, join, fromJSON, github.event_name) passes on both OSes. |
| KI-05 | high | WSL bash.exe hijack on Windows | open | audit | Found in round 24 and again in round 41. Not re-verified here. |
| KI-06 | med | composite-action cache key missing github.token | open | audit | Not re-verified here. |
| KI-07 | med | python3.12 lookup on Windows | open | audit | Not re-verified here. |
| KI-08 | low | Windows skips 53 of 107 tests | open | audit | POSIX-only tests. Windows coverage gaps hide Linux-only regressions and the reverse. |
| KI-09 | low | unsupported features | wontfix (documented non-goal) | baseline | See DROP_IN.md: reusable workflows, job containers, environment rules, OIDC, job-level concurrency, workflow_run/issue_comment/merge_group, cross-repo checkout, cross-OS runs-on, sandbox on Windows/macOS. |
| KI-10 | low | partial features | open | baseline | See DROP_IN.md: fail-fast/max-parallel, setup-node/setup-python, marketplace JS actions, docker:// actions, `--cache`, permissions. |
| KI-11 | high | short lines (3-11 chars) of non-PEM multiline secrets leak unmasked | fixed | r1 | Fixed in `44eb13f` (`loop r1: KI-11`): `mask_text_with` (`src/agent.blood:133-145`) now uses `is_pem ? 12u64 : 3u64` matching `register_mask_lines`. Added cross-OS test 109. Verified green on Windows and Linux CI run 53076946807. |
| KI-12 | high | default shell on Windows is `powershell` (5.1) instead of `pwsh` | fixed | r1 | Fixed in `1bd1cbf` (`loop r1: KI-12`): `c/br_exec.c:919-931` now prefers `pwsh` when found on `PATH` and falls back to `powershell`. Added Windows-only test 110. Verified green on Windows and Linux CI run 53077303628. |
| KI-13 | high | `GITHUB_ENV`/`OUTPUT`/`STATE`/`PATH` do not strip UTF-8 BOM | fixed | r1 | Fixed in `a5dcfc9` (`loop r1: KI-13`): added `decode_gh_cmd_file_utf8` in `c/br_exec.c:188-250` stripping UTF-8 BOM and decoding UTF-16LE BOM in `parse_gh_kv_file` and `parse_gh_path_file`. Added cross-OS test 111. Verified green on Windows and Linux CI run 53077636520. |
| KI-14 | high | `on: workflow_call` reusable workflows pass silently | fixed | r1 | Fixed in `a685754` (`loop r1: KI-14`): `dag_validate` (`src/dag.blood:1630-1638`) rejects `on: workflow_call` loudly across `validate`, `run`, and `server`. Added cross-OS test 112. Verified green on Windows and Linux CI run 53077957844. |
| KI-15 | high | `actions/upload-artifact` fails to strip wildcard prefix / LCA | open | r1 | `src/actions.blood:656-660,1892-1949` passes `strip_prefix = ""` for globs and copies full relative paths for multi-path uploads instead of stripping prefix before first wildcard / LCA (GHA v4 behavior). Blocked on existing test 59 (`tests/run_tests.mjs:3663`) which explicitly asserts non-GHA path `out-glob/dist/ok.txt` for `dist/*.txt` + `!dist/*.tmp` (real GHA v4 strips `dist/` -> `out-glob/ok.txt`). Needs agreement before updating test 59. |
| KI-16 | high | empty/whitespace `if:` runs job or step instead of skipping | fixed | r1 | Fixed in `f31fd65` (`loop r1: KI-16`): `parse_if_cond_strict` (`src/dag.blood:502-511`) and composite step `if:` (`src/actions.blood:3127-3135`) map explicit empty/whitespace `if:` to `"false"`. Added cross-OS test 113. Verified green on Windows and Linux CI run 53078284574. |
| KI-17 | high | `strategy.matrix.include` overwrites original values and `exclude`/`include` match case-insensitively | open | r1 | `src/dag.blood:232,357,409,415` compares serialized JSON case-insensitively and calls `kv_set_ci`, overwriting original matrix dimension values via `include` (GHA forbids overwriting original matrix values; `exclude` matches values case-sensitively and JSON structure/number equivalence matters). |
| KI-18 | med | custom `shell:` templates for `powershell`/`pwsh`/`cmd` get `.sh` extension | open | r1 | `c/br_exec.c:935-938,965` only matches bare shell names, not `{0}` templates. |
| KI-19 | med | `parse_gh_kv_file` silently accepts unclosed heredocs | open | r1 | `c/br_exec.c:214-232` lacks `found_delim` check and commits EOF remainder into key without failing the step. |
| KI-20 | med | `--sandbox` on macOS exits `1` instead of `126` in `cmd_run` | open | r1 | `src/runner.blood:6555,3309`, `src/agent.blood:1457`, `src/server.blood:6821` only gate `is_windows_target()`, not `!(std.os.target() is .Linux)`. |
| KI-21 | med | `actions/cache` misses on unnormalized relative `path:` and cross-ref restores | open | r1 | `src/actions.blood:729-734,1357-1400` preserves `./` / trailing `/` / `//` in `PATHSIG` and bakes `REF:` into `scope_meta`. |
| KI-22 | med | server workflow `concurrency:` is case-sensitive and queues unbounded FIFO | open | r1 | `src/server.blood:2140,2216-2222,2266-2278` does not lowercase concurrency group, skips empty group silently, and keeps all waiters instead of at most 1 pending run. |
| KI-23 | med | `actions/upload-artifact` ignores `if-no-files-found: error` on empty dirs and `overwrite: false` | open | r1 | `src/actions.blood:1928-1931,1993-1995` unconditionally increments `matched` for empty dirs and replaces existing artifacts without checking `overwrite`. |
| KI-24 | med | `actions/upload-artifact` uploads dotfiles by default and skips `node_modules` on `**` | open | r1 | `src/actions.blood:638,643` does not implement `include-hidden-files: false` default and excludes `node_modules` unless pattern mentions it. |
| KI-25 | med | workflow/job `env:` mutate `ectx.env` in-place (sibling self-ref & leaked contexts) | open | r1 | `src/runner.blood:2921-2954,3081-3092` allows later sibling `env:` keys to read earlier ones and populates `matrix`/`strategy`/`needs` before workflow `env:`. |
| KI-26 | med | `jobs.<id>.if` exposes `env` context instead of failing closed | open | r1 | `src/runner.blood:2943-2975` sets `ectx.env` before job `if:`, and `src/dag.blood:1562` does not forbid `env.*` in job-level `if:`. |
| KI-27 | med | `needs.<job>.outputs` evaluates to `null` instead of `{}` when dependency has no outputs | open | r1 | `src/runner.blood:5678,5698` and `src/expr.blood:1493-1498` omit empty `outputs` object on `needs.<job>`. |
| KI-28 | low | `toJSON(job)` serializes `job.services.*` as flat dotted keys | open | r1 | `src/expr.blood:1357-1363` omits `job` from `kv_subtree_to_json`. |

Baseline gate, Dec 31, 2026:
- Windows (Reyjakai): tests 54 passed / 0 failed / 53 skipped; conformance 12 passed / 0 failed / 1 skipped (13-services-linux, linux only).
- Linux (Orthanc): tests 105 passed / 2 failed / 0 skipped; conformance 13 passed / 0 failed / 0 skipped. Failing tests: 30, 33 (KI-02).
