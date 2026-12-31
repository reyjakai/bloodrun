<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Don't Let GitHub Be Your Single Point of Failure" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.11.1"><img src="https://img.shields.io/badge/release-v0.11.1-e11d48?style=flat-square" alt="v0.11.1"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-78.5%25%20(0.0.28)-dc2626?style=flat-square" alt="78.5% Pure Blood">
  <img src="https://img.shields.io/badge/binary-3.06%20MiB%20Linux%20x64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/linked-libc%20%2B%20libm-10b981?style=flat-square" alt="libc + libm">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Don't let GitHub be your single point of failure.**

**Bloodrun** is a **3.06 MiB** Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood) CI runner and standalone server (`78.5%` Blood, linking only `libc + libm` on Linux) that runs `.github/workflows/*.yml` on your own hardware — authenticated as a **native GitHub App**, reporting **GitHub Check Runs**, and backed by a **native `git@` OpenSSH + Smart HTTP Git mirror** with **4-case split-brain reconciliation**.

- **Zero False Greens (Fail-Closed by Default)** — Reusable workflows (`jobs.<id>.uses:`), job-level `container:`, deployment `environment:` rules, OS-mismatched `runs-on:` legs (including `[self-hosted, windows]` on Linux), cross-repo/custom-ref `actions/checkout`, and missing/mismatched `actions/setup-python` or `actions/setup-node` versions all **fail closed loudly** instead of reporting silent greens. `setup-python` shims coexisting `python3.x` binaries and reports actual probed versions.
- **Native `git@` OpenSSH + Smart HTTP Git Mirror** — `git remote add bloodrun ssh://git@...` with real Ed25519/RSA/ECDSA/FIDO2-SK auth (`bloodrun ssh-key add|list|remove`), forced-command zero-copy streaming `bloodrun ssh-serve` (unlimited repo size, Git Protocol v2, live key revocation), managed `--ssh-bind` (`PR_SET_PDEATHSIG`), plus `256 MiB` Smart HTTP (`--max-git-pack-mb`). Full-history `44 MiB` `syntaqx/syntaqx.com` (`1,007` commits) pushes in **`2.36 s`** and clones in **`2.84 s`**.
- **4-Case Bidirectional Split-Brain Reconciliation (`NEVER --force`, Never Expires Commits)** — GitHub down? Push to Bloodrun; CI runs offline immediately and unpushed commits live in `pushback/` until reconciled (never auto-expired). On recovery:
  1. **Fast-forward:** pushes to upstream + replays queued Check Runs.
  2. **Already merged:** detects ancestor & aligns local mirror.
  3. **`--amend` / rebase / cherry-pick:** matches identical tree or `git cherry` patch-id (with merge-commit guard), archives WIP to `refs/bloodrun/superseded/<sha8>`, realigns mirror & drops stale WIP checks.
  4. **True split-brain / protected branch (`GH006`):** pushes non-destructive rescue ref `bloodrun-reconcile/<branch>-<sha8>`, posts `action_required` Check Run & records conflict (`GET/POST /api/reconcile`, `DELETE /api/reconcile/conflicts/<id>`).
- **Native GitHub App + Checks API** — Signs RS256 JWTs natively, mints single-repo 1-hour tokens with least-privilege per-job `permissions:`, posts Check Runs with step tables, masked logs, inline `::error`/`::warning` annotations, annotated-tag SHA peeling, a working GitHub **Re-run** button, durable `queue/` persistence across restarts, default 30-min job timeouts, configurable `--exec-workers`, and `POST /api/runs/<id>/cancel`.
- **Opt-In Caching & Hardened Isolation** — Step caching is **opt-in (`--cache`)** across `run`, `agent`, and `server`, with a token-aware deploy/publish denylist (`npm publish`, `terraform ... apply`, `kubectl ... apply`, `wrangler ... deploy`, `docker ... push`, `git ... push`, deploy-named jobs/actions). Subprocesses inherit a strict minimal host-env allowlist (blocking `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`, `SSH_AUTH_SOCK`, `XDG_RUNTIME_DIR`, `DOCKER_HOST`, `GITHUB_TOKEN`, `BLOODRUN_*`), and Linux `--sandbox` isolates namespaces + `PR_SET_DUMPABLE=0` + read-only `tmpfs` masks over server secrets, mirrors, and (for fork PRs) shared caches ([SECURITY.md](SECURITY.md)).

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun Benchmarks" width="100%">
</p>

### 4 Real Upstream Repositories (2014 4-Core i7-4790K, Zero YAML Edits)

Cold runs are honest bare-metal execution speed (no cache); 1-file edit and warm runs require opt-in `--cache`:

| Repository | GitHub Actions | Bloodrun Cold (no cache) | Bloodrun 1-File Edit (`--cache`) | Remote CAS* (`--cache`) | Bloodrun Warm 0-Edit (`--cache`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis + `.nvmrc` 26)* | `60 s` | `62.4 s` *(~1.0×)* | **`5.78 s`** (`10.4×`) | **`401 ms`** (`150×`) | **`19.2 ms`** |
| **`markedjs/marked`** *(4-job Node 20/`lts`/`latest` matrix)* | `55 s` | **`42.3 s`** (`1.3×`) | **`35.0 s`** (`1.6×`) | **`55.4 ms`** (`994×`) | **`39.1 ms`** |
| **`reyjakai/bloodwright`** *(6 jobs: JS + Python + Blood + Chrome + TruffleHog)* | `213 s` | **`86.9 s`** (`2.5×`) | **`17.5 s`** (`12.1×`) | — | **`63.7 ms`** |
| **`encode/httpx`** *(Python 3.12 + `pytest` + `ruff` + docs)* | `70 s` | **`43.8 s`** (`1.6×`) | — | — | **`4.1 ms`** |

<sub>*<strong>Remote CAS</strong> = fresh clone with empty local cache hydrating from `bloodrun cache serve`. Note: on `syntaqx.com`, cold execution on a 2014 4-core i7-4790K is roughly parity with GitHub's cloud runner (`62.4 s` vs `60 s`); the big speedups come from incremental 1-file edit runs (`vitest related`, incremental `tsc`/ESLint/Prettier, lockfile `npm ci` hardlinks, subtree caching) and warm cache hits.</sub>

### Synthetic Orchestration Overhead vs. OSS Runners (Linux `x86_64`, Median of 5 Runs)

Measured on Orthanc (`i7-4790K`, no-op steps to isolate runner overhead only — reproduce locally with `node benchmarks/compare_oss.mjs`):

| Metric | **`bloodrun v0.11.1`** | `wrkflw v0.9.0` (Rust) | `gitea` (Go) | `forgejo` (Go) | `act` (Go) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Binary Size** | **`3.06 MiB`** | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` |
| **Cold CLI (`--version`)** | **`1.32–1.55 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` |
| **Validate / Dry-Run** | **`1.32 ms`** *(4-job validate)* / **`7.79 ms`** *(7-job dry-run)* | `2.70 ms` / `29.60 ms` | `21.06 ms` | `937.34 ms` | `349.19 ms` |
| **Parallel Host DAG (Cold)** | **`9.53 ms`** *(4 jobs)* / **`11.55 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` | `393.67 ms` | `331.40 ms` |
| **Parallel Host DAG (Warm `--cache`)** | **`7.73 ms`** *(4 jobs)* / **`9.37 ms`** *(7 jobs)* | no step cache | no step cache | no step cache | no step cache |

---

## Runtime Dependencies & External Tools

Bloodrun links only **`libc.so.6`** and **`libm.so.6`** (`ldd ./bloodrun` on Linux), keeping the binary at `3.06 MiB`. At runtime it dynamically loads or invokes standard system components when those features are used:

| Component | How Used | Required For |
| :--- | :--- | :--- |
| **`libc` + `libm`** | Linked directly (`ldd`) | Always |
| **System OpenSSL** (`libssl` / `libcrypto`) | `dlopen()` at runtime on Linux/macOS (WinHTTP + BCrypt on Windows) | HTTPS GitHub API calls, RS256 GitHub App JWT signing, Remote CAS HTTPS |
| **`git`** | Subprocess | Bare mirrors, checkouts, submodules, reconciliation, subtree cache index |
| **`sshd`** (OpenSSH) | Optional managed child (`--ssh-bind`) | `git@` SSH mirror only |
| **`docker`** | Optional subprocess | `jobs.<id>.services:`, `docker://` actions, or user `docker compose` steps |
| **`node`** | Optional subprocess | JavaScript Marketplace actions (`node20`/`node24`), `node --test` / `tsc` / Vitest accelerators |
| **`curl` + `tar`** | Optional subprocess (Linux) | Auto-provisioning a missing Node major version in `actions/setup-node` (SHA-256 verified in Blood) |

---

## Quickstart

Download `bloodrun-linux-x86_64` or `bloodrun.exe` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.11.1), or build with [Blood `0.0.28`](https://github.com/blood-lang/blood):

```bash
blood check && blood test && blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun
```

### 1. Standalone GitHub App + `git@` OpenSSH CI Server

State defaults to `$XDG_STATE_HOME/bloodrun` (`~/.local/state/bloodrun` on Linux, `%LOCALAPPDATA%\bloodrun\state` on Windows) — separate from `~/.cache/bloodrun` so `bloodrun cache clear` never touches server state or unpushed commits.

```bash
# Move .github/workflows/*.yml -> .bloodrun/workflows/*.yml verbatim
bloodrun migrate

# Create & save a least-privilege GitHub App (0600 private key + webhook secret)
bloodrun server --bind 127.0.0.1:8080 --setup-app
# Open http://127.0.0.1:8080/setup -> click "Create Bloodrun GitHub App"

# Register SSH developer keys (live reload, zero shell access)
bloodrun ssh-key add ~/.ssh/id_ed25519.pub --user chase

# Start server with managed OpenSSH mirror + Linux --sandbox + opt-in --cache
export BLOODRUN_UI_TOKEN="ui_..."
bloodrun server \
  --bind 0.0.0.0:8080 --ssh-bind 0.0.0.0:2222 --public-url https://ci.example.com \
  --repo owner/repo --workers 6 --exec-workers 4 --shard-tests auto \
  --sandbox --cache --poll 60 --cron --serve-cas --cas-token "$CAS_TOKEN"

# Add SSH remote — push & run CI even when GitHub is 503!
git remote add bloodrun ssh://git@ci.example.com:2222/owner/repo.git
git push bloodrun main
```

### 2. Local Runner, Remote CAS & Self-Hosted Agent

```bash
bloodrun run .bloodrun/workflows/ci.yml -W 6 --cache --shard-tests auto
bloodrun cache serve --bind 0.0.0.0:8787 --token "$CAS_TOKEN"
bloodrun agent run --slots 6 --cache
```

---

## Known Limitations (Fail-Closed by Design)

Bloodrun intentionally fails closed rather than silently returning green for features it does not yet implement:

- **Reusable workflows (`jobs.<id>.uses:`)** — not supported; fails closed.
- **Job-level `container:`** — not supported on bare host; fails closed.
- **Deployment `environment:` protection rules & environment secrets** — not supported; fails closed unless `--allow-unsupported-actions` is explicitly passed.
- **Cross-OS job routing** — jobs targeting `windows-*` or `macos-*` fail closed on Linux hosts (and vice versa).
- **Cross-repository / custom-ref `actions/checkout`** — `repository:` (other than current repo) and non-matching `ref:` fail closed.
- **Not yet supported:** `concurrency:` groups, OIDC `id-token` minting, `workflow_run` / `issue_comment` / `merge_group` webhook triggers, Windows/macOS namespace sandboxing (`--allow-fork-prs` is Linux `--sandbox` only).
- **Caching caveat:** `--cache` is opt-in and meant for deterministic build/lint/test steps. In monorepos where subdirectory steps import sibling packages outside their `working-directory`, pass `--no-smart-cache` so the full repo tree is hashed.

---

## Docs

<p align="center">
  <img src="docs/assets/architecture.png" alt="Bloodrun Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 15 Pure-Blood `0.0.28` modules (`20,281` lines) + 5 slim C23 FFI shims (`5,543` lines)
- **[SECURITY.md](SECURITY.md)** — Honest threat model, Linux `--sandbox` boundaries, host-env allowlist, forced-command OpenSSH, and GitHub App auth
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Building, running all `78/78` E2E + `21/21` Blood unit tests, and self-CI (`.bloodrun/workflows/ci.yml`)
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
