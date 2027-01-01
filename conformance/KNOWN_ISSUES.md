# Known issues

Ledger for the bounded review loop. One row per issue. Status is one of: `open`, `fixed`, `escalate: neon`, `wontfix (documented non-goal)`.
Severity: high = wrong result or conformance failure, security escape, or data loss; med; low.
Round found: `audit` means carried over from the 45-round review of Dec 30-31, 2026; `baseline` means found by the first `conformance/run` on `loop/conformance-gate`.

| id | severity | area | status | round found | notes |
|---|---|---|---|---|---|
| KI-01 | high | smart-cache false greens | open | audit | Recurring in the 45-round review. Not re-verified here; conformance 08-cache passes a plain save/restore. |
| KI-02 | high | smart-cache: Linux tests 30 and 33 fail | open | baseline | On Orthanc, test 30 "Deferred local composite action replays when downstream step misses" and test 33 "Downstream cache peek-ahead skips docker compose up" fail with `cached` false, expected true. Root cause verified on Windows too: `append_github_ctx_for_local_action_cache` (`src/runner.blood:379-409`) omits `token` and `workspace` but hashes `event_path` (a fresh per-run temp path `br-art-<rnd>/event.json`), busting every local composite action cache key between runs while event contents are already hashed via `eff_event_sha`. |
| KI-03 | high | symlink confinement | open | audit | Recurring in the review. Not re-verified here. |
| KI-04 | med | expression edge cases | open | audit | Recurring in the review. Conformance 02-env-expressions (format, contains, startsWith, join, fromJSON, github.event_name) passes on both OSes. |
| KI-05 | high | WSL bash.exe hijack on Windows | open | audit | Found in round 24 and again in round 41. Not re-verified here. |
| KI-06 | med | composite-action cache key missing github.token | open | audit | Not re-verified here. |
| KI-07 | med | python3.12 lookup on Windows | open | audit | Not re-verified here. |
| KI-08 | low | Windows skips 53 of 107 tests | open | audit | POSIX-only tests. Windows coverage gaps hide Linux-only regressions and the reverse. |
| KI-09 | low | unsupported features | wontfix (documented non-goal) | baseline | See DROP_IN.md: reusable workflows, job containers, environment rules, OIDC, job-level concurrency, workflow_run/issue_comment/merge_group, cross-repo checkout, cross-OS runs-on, sandbox on Windows/macOS. |
| KI-10 | low | partial features | open | baseline | See DROP_IN.md: fail-fast/max-parallel, setup-node/setup-python, marketplace JS actions, docker:// actions, `--cache`, permissions. |
| KI-11 | high | short lines (3-11 chars) of non-PEM multiline secrets leak unmasked | open | r1 | `mask_text_with` (`src/agent.blood:138`) skips multiline secret lines `< 12` chars unconditionally, unlike `register_mask_lines` (`c/br_exec.c:288`, `is_pem ? 12 : 3`). Leaks in `job.outputs`, step names, and job errors (`src/runner.blood:5372,5523,5559`, `src/agent.blood:1147`). |
| KI-12 | high | default shell on Windows is `powershell` (5.1) instead of `pwsh` | open | r1 | `c/br_exec.c:922` hardcodes `shell = "powershell"` on `_WIN32` without checking for `pwsh`. Should prefer `pwsh` when available (matching GHA) and fall back to `powershell` when absent (note: Reyjakai only has `powershell.exe` 5.1 installed). |
| KI-13 | high | `GITHUB_ENV`/`OUTPUT`/`STATE`/`PATH` do not strip UTF-8 BOM | open | r1 | `parse_gh_kv_file` and `parse_gh_path_file` (`c/br_exec.c:190-259`) parse from byte 0 with no `\xEF\xBB\xBF` BOM strip (nor UTF-16LE BOM handling for PS 5.1 `>>`). `Out-File -Encoding utf8 -Append` corrupts the first key/entry. |
| KI-14 | high | `on: workflow_call` reusable workflows pass silently | open | r1 | `src/runner.blood:3049-3052` only rejects `jobs.<id>.uses:`. Neither `src/dag.blood`, `src/runner.blood`, nor `src/server.blood` rejects `on: workflow_call`, violating `DROP_IN.md` fail-closed contract. |
| KI-15 | high | `actions/upload-artifact` fails to strip wildcard prefix / LCA | open | r1 | `src/actions.blood:656-660,1892-1949` passes `strip_prefix = ""` for globs and copies full relative paths for multi-path uploads instead of stripping prefix before first wildcard / LCA (GHA v4 behavior). |
| KI-16 | high | empty/whitespace `if:` runs job or step instead of skipping | open | r1 | `src/dag.blood:502-507` returns `""` for both omitted `if:` and explicit `if: ''`/`""`; `src/expr.blood:2173-2177` treats empty/whitespace as implicit `success()`; `src/runner.blood:2967-2978` skips evaluation when `job.if_cond.is_empty()`. |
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
