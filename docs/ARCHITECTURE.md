# Bloodrun Architecture (`v0.9.2` — Pure Blood `0.0.28`)

<p align="center">
  <img src="assets/architecture.png" alt="Bloodrun v0.9.2 Pure-Blood Architecture" width="100%">
</p>

Bloodrun compiles into a single **2.38 MiB** Linux `x86_64` executable (`blood 0.0.28 --release --opt=3 --lto=thin`, linking only `libc.so.6` and `libm.so.6`) where **74.9% of the codebase (`15,920` lines across 13 modules)** is Pure Blood `0.0.28`, backed by 5 slim C23 OS/kernel/accelerator FFI shims (`5,342` lines).

---

## Execution Pipeline (`bloodrun server` & `bloodrun run`)

```mermaid
flowchart LR
    GH["GitHub Push / PR<br/>(HMAC Webhook or --poll)"] --> SRV["server.blood<br/>(Non-blocking HTTP + Git Mirror)"]
    SRV --> A["yaml.blood + dag.blood<br/>(6.1 us AST + on: Trigger Filter)"]
    A --> B["expr.blood + runner.blood<br/>(1.6 us Eval, Matrix, PoolTasks LPT)"]
    B --> C["Deterministic flock WS<br/>(Isolated -W 1 & Parallel Jobs)"]
    C --> D["scope.blood<br/>(ls-tree -z + status -z)"]
    D --> E{"cache.blood + remote_cache.blood<br/>Local or Remote CAS Hit?"}
    E -- "Hit" --> F["Replay env/path/outputs,<br/>Skip Setup/Docker (0.53 ms)"]
    E -- "Miss" --> G["Speculative fork Overlap,<br/>accel.blood, SHA-256 Node & Shards"]
    F --> ST["Live GitHub Commit Status<br/>+ Built-in UI + Persisted Run JSON"]
    G --> ST
```

---

## Pure-Blood `0.0.28` Core Modules (`src/`, 15,920 lines)

| Module | Responsibilities |
| :--- | :--- |
| [`src/server.blood`](../src/server.blood) | Standalone zero-GitHub-Actions CI server (`bloodrun server`): non-blocking Slowloris-proof HTTP/1.1 server (`std.sys.Net.accept_nonblocking` + deadline-bounded `recv`/`send`), constant-time HMAC-SHA256 `POST /webhook` receiver (`push`, `pull_request`, `deployment_status`) with replay dedup, CSRF-hardened `POST /api/dispatch` (`workflow_dispatch` with `inputs.*` & annotated-tag `^{}` peeling), `--poll` branch poller, `--cron` 5-field UTC scheduler (`git ls-remote --symref` + mirror sync), deterministic `--git-base` bare mirror retaining `refs/heads/*` + zero-token `GIT_CONFIG_*` scoped extraHeader auth + detached checkout, symlink-confined `.bloodrun/workflows/*.yml` discovery, fail-closed fork PR blocking & cache isolation, stable `"repo:<owner/name>"` workspace/cache scope, live per-job GitHub Commit Statuses API reporting, atomic `runs/<id>.json` persistence & startup recovery, `--ui-token` protected HTML/JSON UI with security headers, and integrated `--serve-cas` Remote CAS endpoint. |
| [`src/yaml.blood`](../src/yaml.blood) | Arena-backed YAML 1.2 parser (`6.10 µs/workflow`), block scalars preserving `#`-prefixed comments & shebangs, inline flow maps/lists, `yaml_to_json`. |
| [`src/expr.blood`](../src/expr.blood) | Full `${{ ... }}` expression engine (`1.63 µs/eval`), `eval_if`, `interpolate`, `hashFiles()` (with `./` normalization), `fromJSON`/`toJSON`, case-insensitive property lookup, glob matching, `expr_ctx_clone`. |
| [`src/dag.blood`](../src/dag.blood) | Workflow/Job/Step loader, full `on:` trigger parser (`push`/`pull_request`/`deployment_status`/`workflow_dispatch`/`schedule`, POSIX DOM+DOW OR cron matcher, `branches`/`tags`/`paths`, zero-directory `**/` globbing), two-pass atomic `bloodrun migrate [--copy|--dry-run]` (symlink-confined `.github/workflows/` → `.bloodrun/workflows/`), `.bloodrun/workflows/` auto-discovery, `jobs.<id>.services:` parser, `strategy.matrix` Cartesian product + `exclude`/`include` + `job.name` interpolation, 3-color DFS cycle detection, `validate`, `list`, `graph`, `cache`, and `bench`. |
| [`src/cache.blood`](../src/cache.blood) | Pure-Blood `std.crypto.Sha256` + `std.enc.hex_32` step/artifact/lockfile cache, portable `$BLOODRUN_CACHE/toolchains/...` key normalization, ephemeral `GITHUB_RUN_ID`/`GITHUB_RUN_NUMBER`/`GITHUB_ACTOR` exclusion unless referenced, `0600` `O_NOFOLLOW` private storage, and `cache stats` / `cache clear`. |
| [`src/remote_cache.blood`](../src/remote_cache.blood) | Pure-Blood HTTP/1.1 CAS cache server (`bloodrun cache serve` on `std.sys.Net` + fixed 16-worker `Channel<Fd>` pool, non-blocking deadline-bounded I/O, bounded 32-slot queue with `503` overflow, strict CRLF + duplicate security header `400` + `Transfer-Encoding` rejection, pre-body constant-time Bearer auth, first-writer-wins immutability, schema-validated `exit_code == 0` steps, SHA-256 verified blobs) + client (`--remote-cache`, warm local-hit backfill, remote `compose-ok` markers, secret scanning). |
| [`src/scope.blood`](../src/scope.blood) | Zero-subprocess `.git/HEAD` reader, `git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall`, `lstat`/symlink hashing, ignores `.coverage`/`site/`, strict `docker compose up`/`down` detection, and Tier 3 subtree scope inference. |
| [`src/accel.blood`](../src/accel.blood) | Pure-Blood fail-closed tool accelerators: **Vitest `related`** (snapshot diffing with leading-`-` blocking, config invalidation, `.bin` PATH preservation, automatic full-suite fallback on 0 static matches), **Incremental ESLint** (`>= 8.15`, `--cache-strategy content`, CPU-budgeted `--concurrency`, type-aware `projectService`/`TypeChecked`/`plugin:import` cache-safety guard, `<cache>/tmp` cache files), and **Incremental Prettier** (`>= 3`, `--cache-strategy content`). |
| [`src/actions.blood`](../src/actions.blood) | Native `checkout`, per-key singleflight `actions/cache` (first-writer-wins + isolated-only RO hardlinks for `node_modules`), hermetic `actions/setup-node` (reads `.nvmrc`/`node-version-file`/`engines.node`, auto-provisions & Pure-Blood SHA-256-verifies official `nodejs.org` tarballs on Linux with `--no-same-owner`, atomic rename, and dry peek-ahead path prediction), `setup-python` (symlink-following), `upload`/`download-artifact`, local (`./`, `$/`) & remote `action.yml` runtime, and lockfile `npm ci` singleflight cache. |
| [`src/runner.blood`](../src/runner.blood) | LPT parallel DAG scheduler on `std.tasks.PoolTasks`, automatic `docker compose down --remove-orphans -v` teardown on job exit (preserving `-f`/`-p`/`--env-file`, `env`, `PATH`, and v1/v2 binary), live per-job GitHub Commit Status hooks (`pending`/`success`/`failure` — deferring conditional `if:` jobs & never posting green on dependency failure), real `GITHUB_*` + `github.event.*` injection, `extra_masks` server-secret redaction, native `jobs.<id>.services:` lifecycle, remote + local peek-ahead, speculative Blood `fork` overlap, secret-in-delta cache guard, and job-level `post_caches`. |
| [`src/agent.blood`](../src/agent.blood) | Multi-slot self-hosted GitHub Actions runner agent (`config`, `status`, `remove`, `run --slots N`) on `PoolTasks`, speaking broker/session/`acquirejob`/timeline/logs/`completejob` with fail-closed external action fallback and poll-error backoff. |
| [`src/ffi.blood`](../src/ffi.blood) | Typed `extern "C"` bridge with handle + `copy_free` UTF-8-safe JSON marshaling. |
| [`src/main.blood`](../src/main.blood) | Pure-Blood fail-closed CLI argument parser (`server`, `migrate`, `run`, `agent`, `cache serve`, `validate`, `list`, `graph`, `bench`), secret masking, and 18 native Blood unit tests (`blood test`). |

---

## Slim C23 OS / Accelerator FFI Shims (`c/`, 5,342 lines)

Seven obsolete C engine files (`br_yaml.c`, `br_expr.c`, `br_cache.c`, `br_actions.c`, `br_action_rt.c`, `br_engine.c`, `br_agent.c`) were deleted in `v0.7.0`. Only thin platform primitives remain:

- [`c/br_util.c`](../c/br_util.c): `copy_file_range` / `FICLONE` / hardlink tree copy (`0444`/`0555` RO cache trees), `futimens` mtime preservation, `flock` workspace leases (`O_CLOEXEC | O_NOFOLLOW`, `0700`), `br_write_file_private` (`0600`), and UTF-8-sanitized JSON string escaping.
- [`c/br_exec.c`](../c/br_exec.c): Subprocess execution, inherited host-credential stripping (`BLOODRUN_GITHUB_TOKEN`, `GITHUB_TOKEN`, `BLOODRUN_WEBHOOK_SECRET`, `BLOODRUN_REMOTE_TOKEN`, `BLOODRUN_CAS_TOKEN`, `BLOODRUN_UI_TOKEN`), Linux `unshare` namespace sandboxing (`--sandbox`), Windows Job Objects, and `GITHUB_ENV` / `GITHUB_PATH` / `GITHUB_OUTPUT` / `GITHUB_STATE` capture.
- [`c/br_test_accel.c`](../c/br_test_accel.c): Portable incremental `tsc` (`.bloodrun.<8hex>.tsbuildinfo`), Node `--import` runtime dependency tracer (`module.registerHooks`, `'F'`/`'D'`/`'M'` tracking), and FNV-1a sub-file `node:test` sharding (`--shard-tests auto|<N>`) with automatic serial fallback & hook learning.
- [`c/br_http.c`](../c/br_http.c): Minimal verified HTTP/HTTPS client (dynamic `libssl`/`libcrypto` on Linux, WinHTTP on Windows, RFC 9110 GET/HEAD hygiene & method validation, 64 MiB response cap) for `bloodrun server` GitHub API calls, the self-hosted runner agent, and the remote CAS client.
- [`c/br_ffi.c`](../c/br_ffi.c) & [`c/br_core.h`](../c/br_core.h): C ABI exports for `src/ffi.blood`.
