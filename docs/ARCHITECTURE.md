# Bloodrun Architecture (`v0.8.0` — Pure Blood `0.0.28`)

<p align="center">
  <img src="assets/architecture.png" alt="Bloodrun v0.8.0 Pure-Blood Architecture" width="100%">
</p>

Bloodrun compiles into a single **1.84 MiB** Linux `x86_64` executable (`blood 0.0.28 --release --opt=3 --lto=thin`, linking only `libc.so.6` and `libm.so.6`) where **67.9% of the codebase (`10,474` lines across 12 modules)** is Pure Blood `0.0.28`, backed by 5 slim C23 OS/kernel/accelerator FFI shims (`4,946` lines).

---

## Execution Pipeline

```mermaid
flowchart LR
    A["yaml.blood<br/>(Arena AST, 6.1 us)"] --> B["expr.blood + dag.blood<br/>(1.6 us eval, Matrix + services:)"]
    B --> C["runner.blood<br/>(PoolTasks LPT + Remote Peek)"]
    C --> D["Deterministic flock WS<br/>(Isolated -W 1 & Parallel Jobs)"]
    D --> E["scope.blood<br/>(ls-tree -z + status -z)"]
    E --> F{"cache.blood + remote_cache.blood<br/>Local or Remote CAS Hit?"}
    F -- "Hit" --> G["Replay env/path/outputs,<br/>Verified Blobs & Skip Setup/Docker"]
    F -- "Miss" --> H["Speculative Blood fork Overlap,<br/>accel.blood, SHA-256 Node & Shards"]
    H --> I["Store Private 0600 Cache<br/>(Secret-Guarded) & Push Remote CAS"]
```

---

## Pure-Blood `0.0.28` Core Modules (`src/`, 10,474 lines)

| Module | Responsibilities |
| :--- | :--- |
| [`src/yaml.blood`](../src/yaml.blood) | Arena-backed YAML 1.2 parser (`6.10 µs/workflow`), block scalars preserving `#`-prefixed comments & shebangs, inline flow maps/lists, `yaml_to_json`. |
| [`src/expr.blood`](../src/expr.blood) | Full `${{ ... }}` expression engine (`1.60 µs/eval`), `eval_if`, `interpolate`, `hashFiles()` (with `./` normalization), `fromJSON`/`toJSON`, case-insensitive property lookup, glob matching, `expr_ctx_clone`. |
| [`src/dag.blood`](../src/dag.blood) | Workflow/Job/Step loader, `jobs.<id>.services:` parser (`image`, `ports`, `env`, `options`), `strategy.matrix` Cartesian product + `exclude`/`include`, 3-color DFS cycle detection, `validate`, `list`, `graph`, `cache`, and `bench` commands. |
| [`src/cache.blood`](../src/cache.blood) | Pure-Blood `std.crypto.Sha256` + `std.enc.hex_32` step/artifact/lockfile cache, portable `$BLOODRUN_CACHE/toolchains/...` key normalization, `0600` `O_NOFOLLOW` private storage, and `cache stats` / `cache clear`. |
| [`src/remote_cache.blood`](../src/remote_cache.blood) | Pure-Blood HTTP/1.1 CAS cache server (`bloodrun cache serve` on `std.sys.Net` + fixed 16-worker `Channel<Fd>` pool, bounded 32-slot queue with `503` overflow, strict CRLF + `Transfer-Encoding` rejection, pre-body constant-time Bearer auth, first-writer-wins immutability, schema-validated `exit_code == 0` steps, SHA-256 verified blobs) + client (`--remote-cache`, warm local-hit backfill, remote `compose-ok` markers, secret scanning). |
| [`src/scope.blood`](../src/scope.blood) | Zero-subprocess `.git/HEAD` reader, `git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall`, `lstat`/symlink hashing, ignores `.coverage`/`site/`, strict `docker compose up`/`down` detection, and Tier 3 subtree scope inference. |
| [`src/accel.blood`](../src/accel.blood) | Pure-Blood fail-closed tool accelerators: **Vitest `related`** (snapshot diffing with leading-`-` blocking, config invalidation, `.bin` PATH preservation, automatic full-suite fallback on 0 static matches), **Incremental ESLint** (`>= 8.15`, `--cache-strategy content`, CPU-budgeted `--concurrency`, type-aware `projectService`/`TypeChecked`/`plugin:import` cache-safety guard, `<cache>/tmp` cache files), and **Incremental Prettier** (`>= 3`, `--cache-strategy content`). |
| [`src/actions.blood`](../src/actions.blood) | Native `checkout`, per-key singleflight `actions/cache` (first-writer-wins + isolated-only RO hardlinks for `node_modules`), hermetic `actions/setup-node` (reads `.nvmrc`/`node-version-file`/`engines.node`, auto-provisions & Pure-Blood SHA-256-verifies official `nodejs.org` tarballs on Linux with `--no-same-owner`, atomic rename, and dry peek-ahead path prediction), `setup-python`, `upload`/`download-artifact`, local (`./`, `$/`) & remote `action.yml` runtime, and lockfile `npm ci` singleflight cache. |
| [`src/runner.blood`](../src/runner.blood) | LPT parallel DAG scheduler on `std.tasks.PoolTasks`, native `jobs.<id>.services:` lifecycle (quote-aware allowlisted Docker flags, healthcheck polling, `__BLOODRUN_SERVICES_SIG` cache invalidation, guaranteed `docker rm -f`), remote + local peek-ahead skipping `docker compose`, `services:`, `npm ci`, and Node downloads when all downstream steps are cached, speculative Blood `fork` overlap (`build + tsc`, `docker compose + pure-setup composite`, `eslint + prettier`), secret-in-delta cache guard, and job-level `post_caches`. |
| [`src/agent.blood`](../src/agent.blood) | Multi-slot self-hosted GitHub Actions runner agent (`config`, `status`, `remove`, `run --slots N`) on `PoolTasks`, speaking broker/session/`acquirejob`/timeline/logs/`completejob` with fail-closed external action fallback and poll-error backoff. |
| [`src/ffi.blood`](../src/ffi.blood) | Typed `extern "C"` bridge with handle + `copy_free` UTF-8-safe JSON marshaling. |
| [`src/main.blood`](../src/main.blood) | Pure-Blood CLI argument parser (`run`, `agent`, `cache serve`, `validate`, `list`, `graph`, `bench`), secret masking, and 13 native Blood unit tests (`blood test`). |

---

## Slim C23 OS / Accelerator FFI Shims (`c/`, 4,946 lines)

Seven obsolete C engine files (`br_yaml.c`, `br_expr.c`, `br_cache.c`, `br_actions.c`, `br_action_rt.c`, `br_engine.c`, `br_agent.c`) were deleted in `v0.7.0`. Only thin platform primitives remain:

- [`c/br_util.c`](../c/br_util.c): `copy_file_range` / `FICLONE` / hardlink tree copy (`0444`/`0555` RO cache trees), `futimens` mtime preservation, `flock` workspace leases (`O_CLOEXEC | O_NOFOLLOW`, `0700`), `br_write_file_private` (`0600`), and UTF-8-sanitized JSON string escaping.
- [`c/br_exec.c`](../c/br_exec.c): Subprocess execution, Linux `unshare` namespace sandboxing (`--sandbox`), Windows Job Objects, and `GITHUB_ENV` / `GITHUB_PATH` / `GITHUB_OUTPUT` / `GITHUB_STATE` capture.
- [`c/br_test_accel.c`](../c/br_test_accel.c): Portable incremental `tsc` (`.bloodrun.<8hex>.tsbuildinfo`), Node `--import` runtime dependency tracer (`module.registerHooks`, `'F'`/`'D'`/`'M'` tracking), and FNV-1a sub-file `node:test` sharding (`--shard-tests auto|<N>`) with automatic serial fallback & hook learning.
- [`c/br_http.c`](../c/br_http.c): Minimal verified HTTP/HTTPS client (dynamic `libssl`/`libcrypto` on Linux, WinHTTP on Windows, RFC 9110 method validation, 64 MiB response cap) for the self-hosted runner agent and remote CAS client.
- [`c/br_ffi.c`](../c/br_ffi.c) & [`c/br_core.h`](../c/br_core.h): C ABI exports for `src/ffi.blood`.
