# Security Policy

## Security Model

Bloodrun is designed to execute untrusted or semi-trusted CI workflows safely on developer machines and self-hosted Linux runners:

- **Symlink & Path Confinement (`c/br_util.c`, `c/br_test_accel.c`):**
  - All workspace, working-directory, cache, and artifact paths are resolved through `br_resolve_confined_path()` (rejecting `..` escapes and symlink escapes).
  - Cache reads, SHA-256 hashing (`br_sha256_file`), and dep-log reads use `O_NOFOLLOW` + regular-file (`S_ISREG`) verification with strict size/entry bounds (`4 MiB` / `16,384` entries).
  - Remote GitHub Marketplace actions (`owner/repo@ref`) are cloned with `-c core.symlinks=false` and strict ref validation.
- **Private Cache & Lock Permissions (`0600` / `0700`):**
  - Step caches, artifact blobs, dep-logs, and agent registration configs are written atomically with `0600` permissions inside `0700` directories.
  - Deterministic isolated job workspaces live under `/tmp/br-u<uid>` (`0700`, fd-verified via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `fstat` + `fchmod`) guarded by `O_CLOEXEC` `flock` lockfiles so child processes can never inherit or unlock workspace locks.
- **Mutation-Proof Hardlinked `npm-ci-v2` Cache (`c/br_action_rt.c`):**
  - Before publishing a lockfile-keyed `node_modules` slot, Bloodrun recursively strips write bits (`mode & ~0222`, preserving `+x`) on every regular file up to depth 128 (failing closed on any error), ensuring same-filesystem hardlink restores cannot corrupt the shared cache.
- **Secret Masking & Isolation (`c/br_exec.c`):**
  - Secrets passed via `-s` / `::add-mask::` are masked across stdout/stderr (including multiline secret lines), and steps that emit new runtime masks are excluded from persistent step caching.
  - `--sandbox` enables fail-closed Linux namespace isolation (`unshare`), and `NODE_TEST_CONTEXT` is stripped from inherited host env for clean nested Node test execution.
  - Unknown third-party `uses:` actions fail closed by default unless `--allow-unsupported-actions` is explicitly passed.
- **Verified TLS (`c/br_agent.c`):**
  - The multi-slot self-hosted agent enforces full TLS certificate and hostname verification (`libssl` on Linux, `WinHTTP` on Windows).

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/reyjakai/bloodrun/security/advisories/new) rather than opening a public issue. Include reproduction steps and affected commit/version.
