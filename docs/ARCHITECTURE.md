# Bloodrun Architecture (`v0.11.0` — Pure Blood `0.0.28`)

<p align="center">
  <img src="assets/architecture.png" alt="Bloodrun v0.11.0 Pure-Blood Architecture" width="100%">
</p>

Bloodrun compiles into a single **2.94 MiB** Linux `x86_64` executable (`blood 0.0.28 --release --opt=3 --lto=thin`, linking only `libc.so.6` and `libm.so.6`) where **78.1% of the codebase (`20,413` lines across 15 modules)** is Pure Blood `0.0.28`, backed by 5 slim C23 OS/kernel/accelerator FFI shims (`5,718` lines).

---

## Execution Pipeline (`bloodrun server` + `git@` OpenSSH + 4-Case Reconciler)

```mermaid
flowchart LR
    GH["GitHub App Events<br/>(Webhook, --poll, --cron, Re-run)"] --> SRV["server.blood + gh_app.blood<br/>(RS256 App Auth + Smart HTTP)"]
    DEV["git push bloodrun main<br/>(git@ OpenSSH or Smart HTTP)"] --> SSH["ssh.blood<br/>(Forced-Command Zero-Copy Stream)"]
    SSH --> SRV
    SRV --> A["yaml.blood + dag.blood<br/>(on: Triggers + permissions:)"]
    A --> B["expr.blood + runner.blood<br/>(Matrix, PoolTasks LPT, Scoped Tokens)"]
    B --> C["scope.blood + cache.blood<br/>(Local + Remote CAS + Accelerators)"]
    C --> ST["GitHub Checks API<br/>(Step Table, Logs, ::error:: Annotations)"]
    SRV --> REC["Lock-Free 4-Case Reconciler<br/>(FF · Merged · --amend/Cherry · Rescue + Inbound Sync)"]
    REC --> ST
```

---

## Pure-Blood `0.0.28` Core Modules (`src/`, 20,413 lines)

| Module | Responsibilities |
| :--- | :--- |
| [`src/ssh.blood`](../src/ssh.blood) | Native `git@` OpenSSH Git mirror & key manager: `bloodrun ssh-key add|list|remove` (Ed25519/RSA/ECDSA/FIDO2-SK validation, `keys.lock` `flock`, `0600` `keys.json` + live `authorized_keys`), `bloodrun ssh-serve` forced-command zero-copy streaming gateway (`git-upload-pack` lock-free, `git-receive-pack` with strict `SSH_ORIGINAL_COMMAND` allowlist, annotated tag peeling, ephemeral `notify_token`), and `--ssh-bind` hardened managed `sshd` (`AcceptEnv GIT_PROTOCOL`, `sshd -t` validation, `PR_SET_PDEATHSIG(SIGTERM)`). |
| [`src/gh_app.blood`](../src/gh_app.blood) | Native GitHub App & Zero-SPOF engine: RS256 App JWT minting (`b64url_nopad_str`), single-repo-scoped 1-hour installation token cache with `401` & `404` reinstall eviction, least-privilege YAML→REST `permissions:` mapper (fail-closed on `none`/empty), native GitHub Checks API (`POST`/`PATCH /check-runs` with Markdown step tables, masked logs, path-confined `::error`/`::warning` annotations), one-click Manifest setup (`--setup-app`), durable `outbox/` & `pushback/` queues, and Smart HTTP `upload-pack` / `receive-pack` with `GIT_PROTOCOL`. |
| [`src/server.blood`](../src/server.blood) | Standalone zero-GitHub-Actions CI server (`bloodrun server`): Slowloris-proof HTTP/1.1 server, HMAC-SHA256 webhooks (`push`, `pull_request`, `deployment_status`, `check_run` `rerequested`, webhook echo dedupe & rescue-branch ignore), Smart HTTP Git Mirror (`/git/<owner>/<repo>[.git]/*`, `256 MiB` default / `--max-git-pack-mb`, lock-free reads, pre-`100-continue` validation), `POST /api/mirror-notify`, `GET/POST /api/reconcile`, `DELETE /api/reconcile/conflicts/<id>`, `POST /api/catchup`, `POST /api/replay/<id>`, `POST /api/dispatch`, paginated `--poll`, UTC `--cron`, lock-free **4-case Split-Brain Reconciler** (FF, ancestor, `--amend`/rebase `git cherry` with merge-commit guard, rescue branches + `GH006` fallback, annotated tag peeling, HTTP 422 outbox cleanup, and periodic **inbound mirror sync**), and integrated `--serve-cas`. |
| [`src/yaml.blood`](../src/yaml.blood) | Arena-backed YAML 1.2 parser (`6.30 µs/workflow`), block scalars preserving `#`-prefixed comments & shebangs, inline flow maps/lists, `yaml_to_json`. |
| [`src/expr.blood`](../src/expr.blood) | Full `${{ ... }}` expression engine (`1.63 µs/eval`), `eval_if`, `interpolate`, `hashFiles()`, `fromJSON`/`toJSON`, case-insensitive property lookup, glob matching. |
| [`src/dag.blood`](../src/dag.blood) | Workflow/Job/Step loader, full `on:` trigger & POSIX cron matcher, atomic `bloodrun migrate [--copy|--dry-run]`, `.bloodrun/workflows/` discovery, `jobs.<id>.services:`, `strategy.matrix` + `exclude`/`include`, 3-color DFS cycle detection, `validate`, `list`, `graph`, `cache`, and `bench`. |
| [`src/cache.blood`](../src/cache.blood) | Pure-Blood `std.crypto.Sha256` + `std.enc.hex_32` step/artifact/lockfile cache, portable `$BLOODRUN_CACHE/toolchains/...` key normalization, `0600` `O_NOFOLLOW` private storage, and `cache stats` / `cache clear`. |
| [`src/remote_cache.blood`](../src/remote_cache.blood) | Pure-Blood HTTP/1.1 CAS cache server (`bloodrun cache serve` on `std.sys.Net` + 16-worker `Channel<Fd>` pool, pre-body constant-time Bearer auth, first-writer-wins immutability, SHA-256 blob verification) + client (`--remote-cache`). |
| [`src/scope.blood`](../src/scope.blood) | Zero-subprocess `.git/HEAD` reader, `git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall`, `lstat`/symlink hashing, `docker compose` detection, and Tier 3 subtree scope inference. |
| [`src/accel.blood`](../src/accel.blood) | Pure-Blood fail-closed tool accelerators: **Vitest `related`**, **Incremental ESLint**, and **Incremental Prettier**. |
| [`src/actions.blood`](../src/actions.blood) | Native `checkout`, per-key singleflight `actions/cache`, hermetic SHA-256-verified `actions/setup-node`, `setup-python`, `upload`/`download-artifact`, local (`./`, `$/`) & remote `action.yml` runtime (with deferred LIFO `post:` hooks), and lockfile `npm ci` singleflight cache. |
| [`src/runner.blood`](../src/runner.blood) | LPT parallel DAG scheduler on `std.tasks.PoolTasks`, automatic `docker compose down` teardown, outage-aware deferred Check Run reporting (`defer_live_reports`), real `GITHUB_*` + `github.event.*` injection, `jobs.<id>.services:`, peek-ahead, speculative Blood `fork` overlap, and secret-in-delta cache guard. |
| [`src/agent.blood`](../src/agent.blood) | Multi-slot self-hosted GitHub Actions runner agent (`config`, `status`, `remove`, `run --slots N`) on `PoolTasks`. |
| [`src/ffi.blood`](../src/ffi.blood) | Typed `extern "C"` bridge with handle + `copy_free` UTF-8-safe JSON marshaling, cross-process `flock`, `current_username`, and `PR_SET_PDEATHSIG` `sshd` launcher. |
| [`src/main.blood`](../src/main.blood) | Pure-Blood fail-closed CLI argument parser (`server`, `ssh-key`, `ssh-serve`, `migrate`, `run`, `agent`, `cache serve`, `artifact`, `validate`, `list`, `graph`, `bench`) and 20 native Blood unit tests (`blood test`). |

---

## Slim C23 OS / Accelerator FFI Shims (`c/`, 5,718 lines)

Only thin platform primitives remain:

- [`c/br_util.c`](../c/br_util.c): `copy_file_range` / `FICLONE` / hardlink tree copy (`0444`/`0555` RO cache trees), `futimens` mtime preservation, `flock` workspace leases (`O_CLOEXEC | O_NOFOLLOW`, `0700`), `br_write_file_private` (`0600`), and UTF-8-sanitized JSON escaping.
- [`c/br_exec.c`](../c/br_exec.c): Subprocess execution, inherited host-credential stripping, Linux `unshare` namespace sandboxing (`--sandbox`), Windows Job Objects, and `GITHUB_ENV` / `GITHUB_PATH` / `GITHUB_OUTPUT` / `GITHUB_STATE` capture.
- [`c/br_test_accel.c`](../c/br_test_accel.c): Portable incremental `tsc`, Node `--import` runtime dependency tracer, and FNV-1a sub-file `node:test` sharding (`--shard-tests auto|<N>`).
- [`c/br_http.c`](../c/br_http.c): Minimal verified HTTP/HTTPS client & zero-dep RS256 PEM signer (dynamic `libssl`/`libcrypto` on Linux & macOS, WinHTTP + BCrypt on Windows, IPv6 `[host]:port` & RFC 6066 SNI hygiene, strict `Content-Length` & TLS-EOF verification, `EINTR` retry, 64 MiB cap).
- [`c/br_ffi.c`](../c/br_ffi.c) & [`c/br_core.h`](../c/br_core.h): C ABI exports (`br_ffi_flock_open`, `br_ffi_current_username`, `br_ffi_run_sshd_pdeath` with fd-close & `PR_SET_PDEATHSIG(SIGTERM)`).
