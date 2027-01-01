<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Don't Let GitHub Be Your Single Point of Failure" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.12.0"><img src="https://img.shields.io/badge/release-v0.12.0-e11d48?style=flat-square" alt="v0.12.0"></a>
  <img src="https://img.shields.io/badge/Blood-76.9%25%20%2B%20C23%2023.1%25-dc2626?style=flat-square" alt="76.9% Blood + 23.1% C23">
  <img src="https://img.shields.io/badge/binary-3.06%20MiB%20Linux%20x64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/linked-libc%20%2B%20libm-10b981?style=flat-square" alt="libc + libm">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Don't let GitHub be your single point of failure.**

**Bloodrun** is a compact [Blood `0.0.28`](https://github.com/blood-lang/blood) + C23 CI runner and standalone server (`76.9%` Blood, `23.1%` C23 OS/FFI shims, linking only `libc + libm` on Linux) that runs `.github/workflows/*.yml` on your own hardware — authenticated as a **native GitHub App**, reporting **GitHub Check Runs**, and backed by a **native OpenSSH + Smart HTTP Git mirror** with **4-case split-brain reconciliation**.

- **Zero False Greens (Fail-Closed by Default)** — Reusable workflows (`jobs.<id>.uses:`), job-level `container:`, deployment `environment:` rules, OIDC `permissions: id-token: write`, OS-mismatched `runs-on:` legs (including `[self-hosted, windows]` on Linux), cross-repo/custom-ref `actions/checkout`, `--sandbox` on Windows (exits `126`), and missing/mismatched `actions/setup-python` or `actions/setup-node` versions all **fail closed loudly** instead of reporting silent greens. `setup-python` shims coexisting `python3.x` binaries and reports actual probed versions.
- **Native OpenSSH + Smart HTTP Git Mirror** — `git remote add bloodrun ssh://<user>@<host>:2222/owner/repo.git` (or `ssh://git@...` when running under a dedicated `git` OS user) with real Ed25519/RSA/ECDSA/FIDO2-SK auth + per-repo & read-only ACLs (`bloodrun ssh-key add <pubkey> --user <u> [--read-only] [--repos a/b,c/d]`), forced-command zero-copy streaming `bloodrun ssh-serve` (unlimited repo size, Git Protocol v2, live key revocation), managed `--ssh-bind` (`PR_SET_PDEATHSIG`), plus `256 MiB` Smart HTTP (`--max-git-pack-mb`).
- **4-Case Bidirectional Split-Brain Reconciliation (`NEVER --force`, Never Expires Commits)** — GitHub down? Push to Bloodrun; CI runs offline immediately and unpushed commits live in `pushback/` until reconciled (never auto-expired). On recovery:
  1. **Fast-forward:** pushes to upstream + replays queued Check Runs.
  2. **Already merged:** detects ancestor & aligns local mirror.
  3. **`--amend` / rebase / cherry-pick:** matches identical tree (when non-empty) or `git cherry` patch-id (with merge-commit guard), archives WIP to `refs/bloodrun/superseded/<sha8>`, realigns mirror & drops stale WIP checks.
  4. **True split-brain / protected branch (`GH006`):** pushes non-destructive rescue ref `bloodrun-reconcile/<branch>-<sha8>`, posts `action_required` Check Run & records conflict (`GET/POST /api/reconcile`, `DELETE /api/reconcile/conflicts/<id>`).
- **Native GitHub App + Checks API + Distributed Agents** — Signs RS256 JWTs natively, mints single-repo 1-hour tokens with least-privilege per-job `permissions:`, posts Check Runs with step tables, `GITHUB_STEP_SUMMARY`, masked logs, inline `::error`/`::warning` annotations, annotated-tag SHA peeling, workflow-level `concurrency:` (`cancel-in-progress: true` and `false` serialization), browser `/login` cookie auth for `--ui-token`, durable `queue/` + single-instance `server.lock`, configurable `--exec-workers`, `POST /api/runs/<id>/cancel`, and built-in distributed worker broker (`/api/agent/*` via `--agent-token`) for `bloodrun agent`.
- **Opt-In Caching & Hardened Isolation** — Step caching is **opt-in (`--cache`)** across `run`, `agent`, and `server`, with a token-aware deploy/publish denylist (`npm publish`, `terraform ... apply`, `kubectl ... apply`, `wrangler ... deploy`, `docker ... push`, `git ... push`, deploy-named jobs/actions) and Remote CAS `env_delta`/`path_delta`/artifact-path validation. Subprocesses inherit a strict minimal host-env allowlist, `GITHUB_*` command files are read with `O_NOFOLLOW` + regular-file verification, and Linux `--sandbox` isolates namespaces (`CLONE_NEWUSER|NEWUTS|NEWIPC|NEWNS|NEWPID` with fresh private `/proc` remount, `RLIMIT_CORE=0`, async-signal-safe FD close) + `PR_SET_DUMPABLE=0` + read-only `tmpfs` masks (plus strict `/tmp` and `<state_dir>/work` isolation for fork PRs; [SECURITY.md](SECURITY.md)).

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

<sub>*<strong>Remote CAS</strong> = fresh clone with empty local cache hydrating from `bloodrun cache serve`. Note: on `syntaqx.com`, cold execution on a 2014 4-core i7-4790K is roughly parity with GitHub's cloud runner (`62.4 s` vs `60 s`); the big speedups come from incremental 1-file edit runs (`vitest related`, incremental `tsc`/ESLint/Prettier, lockfile `npm ci` fast cache, subtree caching) and warm cache hits.</sub>

### Live Head-to-Head Verification (`v0.12.0` on Windows 11, AMD Ryzen 7 5800X3D)

Measured live against GitHub Actions API runs (`eslint/eslint` `#53030045241`, `yargs/yargs-parser` `#50714348324`, `reyjakai/bloodwright` `#52750524477`/`#52913434878`) with zero YAML edits:

| Benchmark | GitHub Actions Cloud | Bloodrun `v0.12.0` | Speedup |
| :--- | ---: | ---: | ---: |
| **Runner orchestration (`checkout` + `setup-node` + setup/post)** | `13.0–15.0 s` | **`30–34 ms`** | **`~400–500×`** |
| **`reyjakai/bloodwright` `windows-daemon` (`npm ci` + `tsc` + `node --test`)** | `~20–35 s` | **`7.68 s` cold / `6.57 s` 1-edit / `128.9 ms` warm** | **`60×` warm** |
| **`npm ci --ignore-scripts` on 1-file edit (`--cache` lockfile fast path)** | `19–33 s` | **`2.6 ms`** | **`>7,000×`** |
| **4-Job Fan-In DAG (`benchmarks/compare_oss.mjs`, median of 5)** | `~15–25 s` | **`324.5 ms` cold / `43.2 ms` warm** | **`>340×`** |
| **Core engine (`bloodrun bench`)** | — | **`6.18 µs` YAML parse / `0.93 µs` expr eval** | — |

<sub>Note: On Windows without Defender exclusions on `%TEMP%`, cold single-threaded Node/Mocha workloads with thousands of small files (e.g. `eslint/eslint` `Test (windows-latest, lts/*)`: `234.4 s` cold vs `136 s` on GHA's Defender-excluded `D:\a` VM) pay real-time antivirus I/O overhead inside the workload itself, even while Bloodrun cuts runner orchestration overhead from `15.0 s` to `0.03 s`.</sub>

### Reproducible Synthetic Orchestration Benchmark (`benchmarks/compare_oss.mjs`)

Run `node benchmarks/compare_oss.mjs` locally to measure only the tools actually installed on your machine (`bloodrun`, `wrkflw`, and `act`) on a 4-job no-op fan-in DAG (median of 5 runs, zero hardcoded baselines):

```bash
node benchmarks/compare_oss.mjs
```

<sub>Note: `compare_oss.mjs` measures synthetic 4-job no-op DAG orchestration overhead only (binary size, `--version`, validate/dry-run, cold 4-job DAG, and warm `--cache` DAG). Real-world CI speed depends on project build/test workload and host hardware.</sub>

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

Download `bloodrun.exe` or build `bloodrun` from source via [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.12.0) and [Blood `0.0.28`](https://github.com/blood-lang/blood):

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

# Register SSH developer keys (live reload, zero shell access; supports --read-only & --repos)
bloodrun ssh-key add ~/.ssh/id_ed25519.pub --user chase --repos owner/repo

# Start server with managed OpenSSH mirror + Linux --sandbox + opt-in --cache
export BLOODRUN_UI_TOKEN="ui_..."
export BLOODRUN_AGENT_TOKEN="agent_..."
bloodrun server \
  --bind 0.0.0.0:8080 --ssh-bind 0.0.0.0:2222 --public-url https://ci.example.com \
  --repo owner/repo --workers 6 --exec-workers 4 --shard-tests auto \
  --sandbox --cache --poll 60 --cron --serve-cas --cas-token "$CAS_TOKEN"

# Add SSH remote (use your server OS username, or `git` if running bloodrun server under a dedicated `git` user)
git remote add bloodrun ssh://$(whoami)@ci.example.com:2222/owner/repo.git
git push bloodrun main
```

### 2. Local Runner, Remote CAS & Distributed Bloodrun Agent

`bloodrun agent` is Bloodrun's native multi-slot distributed worker agent for `bloodrun server --agent-token` (which exposes `POST /api/agent/jobs` and `/api/agent/*` for explicit distributed job dispatch; webhook/poll/cron workflows execute directly in the server's `--exec-workers` pool — not GitHub's proprietary Azure Pipelines runner protocol):

```bash
bloodrun run .bloodrun/workflows/ci.yml -W 6 --cache --shard-tests auto
bloodrun cache serve --bind 0.0.0.0:8787 --token "$CAS_TOKEN"
bloodrun agent config --url https://github.com/owner/repo --api-url https://ci.example.com/api/agent --token "$BLOODRUN_AGENT_TOKEN"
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
- **Not yet supported:** OIDC `id-token: write` minting (fails closed), job-level `concurrency:` (workflow-level `concurrency:` is enforced for both `cancel-in-progress: true` and `false`), `workflow_run` / `issue_comment` / `merge_group` webhook triggers, and Windows/macOS OS namespace sandboxing (`--sandbox` fails closed with exit `126` on Windows; `--allow-fork-prs` is Linux `--sandbox` only).
- **Distributed agent protocol:** `bloodrun agent` speaks Bloodrun's native `/api/agent/*` protocol to `bloodrun server --agent-token` (for jobs submitted via `POST /api/agent/jobs` or compatible custom brokers; webhook/poll/cron server runs execute in `--exec-workers`), not GitHub's proprietary Azure Pipelines runner protocol.
- **Caching caveat:** `--cache` is opt-in and meant for deterministic build/lint/test steps. In monorepos where subdirectory steps import sibling packages outside their `working-directory`, pass `--no-smart-cache` so the full repo tree is hashed.

---

## Docs

<p align="center">
  <img src="docs/assets/architecture.png" alt="Bloodrun Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 15 Blood `0.0.28` modules (`34,547` lines, `76.9%`) + 5 slim C23 FFI shims (`10,390` lines, `23.1%`)
- **[SECURITY.md](SECURITY.md)** — Honest threat model, Linux `--sandbox` boundaries, host-env allowlist, forced-command OpenSSH, and GitHub App auth
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Building, running all `107` E2E tests (`tests/run_tests.mjs`) + `21/21` Blood unit tests, and self-CI (`.bloodrun/workflows/ci.yml`)
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
