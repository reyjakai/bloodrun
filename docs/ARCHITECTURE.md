# Bloodrun Architecture (`v0.11.1` — Pure Blood `0.0.28`)

<p align="center">
  <img src="assets/architecture.png" alt="Bloodrun Pure-Blood Architecture" width="100%">
</p>

Bloodrun compiles into a single compact native executable (`blood 0.0.28 --release --opt=3 --lto=thin`, linking only `libc.so.6` and `libm.so.6` on Linux) where **76.9% of the codebase (`34,547` lines across 15 modules)** is Pure Blood `0.0.28`, backed by 5 slim C23 OS/kernel/accelerator FFI shims (`10,390` lines including `br_core.h`).

---

## Execution Pipeline (`bloodrun server` + `git@` OpenSSH + 4-Case Reconciler)

```mermaid
flowchart LR
    GH["GitHub App Events<br/>(Webhook, --poll, --cron, Re-run)"] --> SRV["server.blood + gh_app.blood<br/>(RS256 App Auth + Smart HTTP + Durable Queue)"]
    DEV["git push bloodrun main<br/>(git@ OpenSSH or Smart HTTP)"] --> SSH["ssh.blood<br/>(Forced-Command Zero-Copy Stream)"]
    SSH --> SRV
    SRV --> A["yaml.blood + dag.blood<br/>(on: Triggers + Fail-Closed Job Validation)"]
    A --> B["expr.blood + runner.blood<br/>(Matrix, PoolTasks LPT, Scoped Tokens, Cancel)"]
    B --> C["scope.blood + cache.blood<br/>(Opt-In Local/Remote CAS + Accelerators)"]
    C --> ST["GitHub Checks API<br/>(Step Table, Logs, ::error:: Annotations)"]
    SRV --> REC["Lock-Free 4-Case Reconciler<br/>(FF · Merged · --amend/Cherry · Rescue + Inbound Sync)"]
    REC --> ST
```

---

## Pure-Blood `0.0.28` Core Modules (`src/`, 34,547 lines)

| Module | Responsibilities |
| :--- | :--- |
| [`src/ssh.blood`](../src/ssh.blood) | Native OpenSSH Git mirror & key manager: `bloodrun ssh-key add|list|remove` (Ed25519/RSA/ECDSA/FIDO2-SK validation, `--read-only` & `--repos` per-repo ACLs, `keys.lock` `flock`, `0600` `keys.json` + live `authorized_keys`), `bloodrun ssh-serve` forced-command zero-copy streaming gateway (`git-upload-pack` lock-free, `git-receive-pack` with strict `SSH_ORIGINAL_COMMAND` & ACL enforcement, annotated tag peeling + `peeled_sha` pushback, ephemeral `notify_token` with retry backoff), and `--ssh-bind` hardened managed `sshd` (`AcceptEnv GIT_PROTOCOL`, `sshd -t` validation, `PR_SET_PDEATHSIG(SIGTERM)`). |
| [`src/gh_app.blood`](../src/gh_app.blood) | Native GitHub App & Zero-SPOF engine: RS256 App JWT minting (`b64url_nopad_str`), single-repo-scoped installation token cache honoring real `expires_at` with `401` & `404` reinstall eviction, least-privilege YAML→REST `permissions:` mapper (fail-closed on `none`/empty/`id-token: write`), native GitHub Checks API (`POST`/`PATCH /check-runs` with Markdown step tables, `GITHUB_STEP_SUMMARY`, masked logs, path-confined `::error`/`::warning` annotations), one-click Manifest setup (`--setup-app`), durable `outbox/` (with `Retry-After` handling) & never-expiring `pushback/` queues, and Smart HTTP `upload-pack` / `receive-pack`. |
| [`src/server.blood`](../src/server.blood) | Standalone zero-GitHub-Actions CI server (`bloodrun server`): deadline-bounded 64-worker HTTP/1.1 server (3s header / 5s webhook body deadlines), reverse-proxy-aware fail-closed auth, browser `/login` `HttpOnly; SameSite=Strict` cookie for `--ui-token`, single-instance `server.lock`, HMAC-SHA256 webhooks (`push`, `pull_request`, `pull_request_target`, `release`, `create`, `delete`, `deployment_status`, `check_run` `rerequested`, persistent delivery dedupe with retry-safe unclaiming & rescue-branch ignore), workflow `concurrency:` (`cancel-in-progress: true` and `false` serialization), `git merge-base` PR `paths:` diffing, Smart HTTP Git Mirror (`/git/<owner>/<repo>[.git]/*`, `256 MiB` default / `--max-git-pack-mb`), durable `<state_dir>/queue/` recovery, configurable `--exec-workers`, `POST /api/runs/<id>/cancel`, lock-free 4-case Split-Brain Reconciler + inbound tag/branch sync, integrated `--serve-cas`, and built-in distributed agent broker (`/api/agent/*` with strict `--ui-token` vs `--agent-token` separation). |
| [`src/yaml.blood`](../src/yaml.blood) | Arena-backed YAML 1.2 parser with anchors (`&`), aliases (`*`), merge keys (`<<`), duplicate-key & tab-indentation rejection, block scalars (`|`/`>` + indent indicators), inline flow maps/lists, strict RFC 8259 numbers, and `yaml_to_json`. |
| [`src/expr.blood`](../src/expr.blood) | Full `${{ ... }}` expression engine with `.*` object/array filter, typed matrix/JSON values, short-circuit `&&`/`||`, GHA coercion rules, `eval_if`, `interpolate`, `hashFiles()`, `fromJSON`/`toJSON`, case-insensitive property lookup, and O(N*M) DP glob matching. |
| [`src/dag.blood`](../src/dag.blood) | Workflow/Job/Step loader (including `jobs.<id>.uses`, `container`, `environment`, `runs-on`, `services`), full `on:` trigger & POSIX cron matcher, atomic `bloodrun migrate [--copy|--dry-run]`, `.bloodrun/workflows/` discovery, `strategy.matrix` + `exclude`/`include`, 3-color DFS cycle detection, `validate`, `list`, `graph`, `cache`, and `bench`. |
| [`src/cache.blood`](../src/cache.blood) | Pure-Blood `std.crypto.Sha256` + `std.enc.hex_32` step/artifact/lockfile cache, separate `default_cache_dir()` (`~/.cache/bloodrun`, `%LOCALAPPDATA%\bloodrun\cache`) and `default_state_dir()` (`~/.local/state/bloodrun`, `%LOCALAPPDATA%\bloodrun\state`), portable `$BLOODRUN_CACHE/toolchains/...` key normalization, `0600` `O_NOFOLLOW` private storage, and `cache stats` / `cache clear`. |
| [`src/remote_cache.blood`](../src/remote_cache.blood) | Pure-Blood HTTP/1.1 CAS cache server (`bloodrun cache serve` on `std.sys.Net` + 32-worker `Channel<Fd>` pool, pre-body constant-time Bearer auth, `env_delta`/`path_delta` safety validation, `flock` first-writer-wins immutability, SHA-256 blob verification) + client (`--remote-cache`). |
| [`src/scope.blood`](../src/scope.blood) | Zero-subprocess `.git/HEAD` reader, `git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall`, `lstat`/symlink hashing, `docker compose` detection, and Tier 3 subtree scope inference. |
| [`src/accel.blood`](../src/accel.blood) | Pure-Blood fail-closed tool accelerators: **Vitest `related`**, **Incremental ESLint**, and **Incremental Prettier**. |
| [`src/actions.blood`](../src/actions.blood) | Fail-closed native actions: `checkout` (rejects cross-repo/custom `ref:`, runs `submodules:` through sandboxed `br_exec_run`), per-key singleflight `actions/cache`, real-version-probing `actions/setup-node` (with SHA-256-verified auto-provisioning) and `actions/setup-python` (with semver range matching & coexisting `python3.x` shim dir), `upload`/`download-artifact`, local (`./`, `$/`) & remote `action.yml` runtime (with deferred LIFO `post:` hooks), and lockfile `npm ci` singleflight cache. |
| [`src/runner.blood`](../src/runner.blood) | LPT parallel DAG scheduler on `std.tasks.PoolTasks`, fail-closed job checks (`uses:`, `container:`, `environment:`, `runs-on:` OS validation), token-aware deploy/publish cache denylist, automatic `docker compose down` teardown, outage-aware deferred Check Run reporting, real `GITHUB_*` + `github.event.*` injection, `jobs.<id>.services:`, peek-ahead, speculative Blood `fork` overlap, default timeout + live `cancel_file` termination, and secret-in-delta cache guard. |
| [`src/agent.blood`](../src/agent.blood) | Multi-slot distributed Bloodrun runner agent (`config`, `status`, `remove`, `run --slots N [--cache] [--sandbox]`) on `PoolTasks` with `PR_SET_DUMPABLE=0`, config-file sandbox masking, same-origin token pinning, and `bloodrun server --agent-token` broker compatibility. |
| [`src/ffi.blood`](../src/ffi.blood) | Typed `extern "C"` bridge with handle + `copy_free` UTF-8-safe JSON marshaling, cross-process `flock`, `current_username`, `PR_SET_DUMPABLE=0`, sandbox mount-mask registration, and `PR_SET_PDEATHSIG` `sshd` launcher. |
| [`src/main.blood`](../src/main.blood) | Pure-Blood fail-closed CLI argument parser (`server`, `ssh-key`, `ssh-serve`, `migrate`, `run`, `agent`, `cache serve`, `artifact`, `validate`, `list`, `graph`, `bench`) and CLI entry point (`21` native Blood unit tests live across `src/` and run via `blood test`). |

---

## Slim C23 OS / Accelerator FFI Shims (`c/`, 10,390 lines)

Only thin platform primitives remain:

- [`c/br_util.c`](../c/br_util.c): `copy_file_range` / `FICLONE` CoW reflink / fast tree copy, `futimens` mtime preservation, `flock` workspace leases (`O_CLOEXEC | O_NOFOLLOW`, `0700`), `br_write_file_private` (`0600`), and UTF-8-sanitized JSON escaping.
- [`c/br_exec.c`](../c/br_exec.c): Subprocess execution with strict host-environment allowlist, Linux `PR_SET_DUMPABLE=0` + `CLONE_NEWUSER|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNS|CLONE_NEWPID` + private `/proc` remount + `PR_SET_NO_NEW_PRIVS` + `RLIMIT_CORE=0` + async-signal-safe FD close + read-only `tmpfs` state/mirror/cache/work/`/tmp` masking (`--sandbox`), Windows Job Objects (with `--sandbox` failing closed with exit `126`), live `cancel_file` process-group termination, and `O_NOFOLLOW`/`S_ISREG`-safe `GITHUB_ENV` / `GITHUB_PATH` / `GITHUB_OUTPUT` / `GITHUB_STATE` / `GITHUB_STEP_SUMMARY` capture.
- [`c/br_test_accel.c`](../c/br_test_accel.c): Portable incremental `tsc`, Node `--import` runtime dependency tracer, and FNV-1a sub-file `node:test` sharding (`--shard-tests auto|<N>`).
- [`c/br_http.c`](../c/br_http.c): Minimal verified HTTP/HTTPS client & RS256 PEM signer (`dlopen` `libssl`/`libcrypto` on Linux & macOS, WinHTTP + BCrypt on Windows, IPv6 `[host]:port` & RFC 6066 SNI hygiene, strict `Content-Length` & TLS-EOF verification, `EINTR` retry, 64 MiB cap).
- [`c/br_ffi.c`](../c/br_ffi.c) & [`c/br_core.h`](../c/br_core.h): C ABI exports (`br_ffi_flock_open`, `br_ffi_current_username`, `br_ffi_set_non_dumpable`, `br_ffi_set_sandbox_mask_*`, `br_ffi_run_sshd_pdeath`).
