# Security Policy

## Security Model (`v0.9.1` — Fail-Closed Pure Blood `0.0.28`)

Bloodrun is designed to execute CI workflows safely on developer machines, self-hosted Linux runners, and standalone `bloodrun server` deployments:

- **Zero-GHA Server & Webhook Hardening (`src/server.blood`, `src/remote_cache.blood`, `src/dag.blood`):**
  - **Fail-Closed Auth on Non-Loopback & Proxied Binds:** `bloodrun server` refuses unauthenticated `POST /webhook` on non-loopback addresses when `--webhook-secret` / `BLOODRUN_WEBHOOK_SECRET` is unset (even when `--poll` is enabled), refuses `--serve-cas` and `bloodrun cache serve` on non-loopback without a Bearer token, guards the HTML dashboard & `/api/runs*` behind `--ui-token` unless `--public-ui` is passed, and **always** requires `Content-Type: application/json` (`415`, blocking browser localhost CSRF) + strict full-document JSON validation (`400`) + `--ui-token` on non-loopback or proxied (`--public-url https://...`) `POST /api/dispatch`. Unknown or typo'd server CLI flags fail closed with exit `2`.
  - **Constant-Time HMAC-SHA256 & Replay Dedup:** Every webhook verifies `X-Hub-Signature-256` in constant time (`std.crypto.Sha256`) before trusting the payload, rejects duplicate security headers (`400`), rejects `Transfer-Encoding` smuggling, and deduplicates `X-GitHub-Delivery` IDs.
  - **Deterministic Clone URLs & Fork PR Isolation:** `bloodrun server` never reads `clone_url` from webhook payloads — it always constructs repository URLs deterministically from `--git-base` + allowlisted `owner/repo`. Fork pull requests (including deleted forks where `head.repo == null`) are refused fail-closed by default; even with `--allow-fork-prs`, server secrets **and** local/remote CAS caching are completely disabled for fork runs to prevent cross-branch cache poisoning.
  - **Zero-Token Git Auth & Host Credential Stripping (`c/br_exec.c`, `src/server.blood`):** Git fetches pass credentials via scoped `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_0=http.<git_base>/.extraHeader` environment variables (never in `argv` or `.git/config`) with a 120 s timeout. Subprocess execution strips `BLOODRUN_GITHUB_TOKEN`, `GITHUB_TOKEN`, `BLOODRUN_WEBHOOK_SECRET`, `BLOODRUN_REMOTE_TOKEN`, `BLOODRUN_CAS_TOKEN`, and `BLOODRUN_UI_TOKEN` from inherited host environments, and masks all server secrets across step logs.
  - **Slowloris-Proof Non-Blocking HTTP I/O:** Both `bloodrun server` and `bloodrun cache serve` use `std.sys.Net.accept_nonblocking` with deadline-bounded `recv_upto` / `send_from` loops and a fixed bounded worker pool (`503` on overflow), plus security response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`).
- **Symlink & Path Confinement (`c/br_util.c`, `c/br_test_accel.c`, `src/dag.blood`, `src/server.blood`):**
  - All workspace, working-directory, cache, artifact, workflow discovery, and `bloodrun migrate` paths are confined via `lstat` / `br_resolve_confined_path()` (rejecting `..` escapes and symlinks).
  - Cache reads, SHA-256 hashing (`br_sha256_file`), and dep-log reads use `O_NOFOLLOW` + regular-file (`S_ISREG`) verification with strict size/entry bounds (`4 MiB` / `16,384` entries).
  - Remote GitHub Marketplace actions (`owner/repo@ref`) are cloned with `-c core.symlinks=false` and strict ref validation (`is_safe_git_ref`).
- **Private Cache, Verified Toolchains & Remote CAS (`src/cache.blood`, `src/remote_cache.blood`, `src/actions.blood`):**
  - Step caches, artifact blobs, dep-logs, run history (`runs/<id>.json`), and agent configs are written atomically with `0600` permissions inside `0700` directories.
  - Deterministic isolated job workspaces live under `/tmp/br-u<uid>` (`0700`, fd-verified via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `fstat` + `fchmod`) guarded by `O_CLOEXEC` `flock` lockfiles.
  - Lockfile `npm-ci-v2` and `actions/cache` `node_modules` slots strip write bits (`0444`, preserving `+x`) before publishing and only hardlink into isolated workspaces, preventing mutation of shared caches.
  - Auto-provisioned `nodejs.org` toolchains verify official `SHASUMS256.txt` via Pure-Blood SHA-256 before extraction (`--no-same-owner`, atomic rename). Remote CAS enforces pre-body constant-time Bearer auth, first-writer-wins immutability, SHA-256 blob verification, and secret-in-delta/blob scanning.
- **Container, Sandbox & Verified TLS (`src/runner.blood`, `c/br_exec.c`, `c/br_http.c`):**
  - `jobs.<id>.services.*.options` enforces a strict flag allowlist (`--health-*`, `--cpus`, `--memory`, `--shm-size`) and rejects `--privileged`, `-v`, `--mount`, and arbitrary Docker flags fail-closed.
  - `--sandbox` enables fail-closed Linux namespace isolation (`unshare`). Unknown third-party `uses:` actions fail closed by default unless `--allow-unsupported-actions` is explicitly passed.
  - All outbound HTTPS calls (`bloodrun server`, `bloodrun agent`, `--remote-cache`, toolchain fetch) enforce full TLS certificate and hostname verification (`libssl` on Linux, `WinHTTP` on Windows) and RFC 9110 method hygiene.

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/reyjakai/bloodrun/security/advisories/new) rather than opening a public issue. Include reproduction steps and affected commit/version.
