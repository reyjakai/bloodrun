<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Don't Let GitHub Be Your Single Point of Failure" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.11.0"><img src="https://img.shields.io/badge/release-v0.11.0-e11d48?style=flat-square" alt="v0.11.0"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-78.1%25%20(0.0.28)-dc2626?style=flat-square" alt="78.1% Pure Blood">
  <img src="https://img.shields.io/badge/binary-2.94%20MiB%20Linux%20x64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Don't let GitHub be your single point of failure.**

**Bloodrun** is a **2.94 MiB** Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood) CI platform (`78.1%` Blood, `libc + libm` only) that runs your exact `.github/workflows/*.yml` files on your own hardware — authenticated as a **native GitHub App**, reporting rich **GitHub Check Runs**, and backed by a **native `git@` OpenSSH + Smart HTTP Git mirror** with **4-case split-brain reconciliation**.

- **Native `git@` OpenSSH + Smart HTTP Git Mirror** — `git remote add bloodrun git@...` with real Ed25519/RSA/ECDSA/FIDO2-SK auth (`bloodrun ssh-key add|list|remove`), zero-copy streaming `bloodrun ssh-serve` (unlimited repo size, Git Protocol v2, live key revocation), managed `--ssh-bind` (`PR_SET_PDEATHSIG` — zero orphan `sshd`), plus `256 MiB` Smart HTTP (`--max-git-pack-mb`). Full-history `44 MiB` `syntaqx/syntaqx.com` (`1,007` commits) pushes in **`2.36 s`** and clones in **`2.84 s`**.
- **4-Case Bidirectional Split-Brain Reconciliation (`NEVER --force`)** — GitHub down? Push to Bloodrun; CI runs offline immediately. On recovery, the lock-free reconciler handles every case cleanly:
  1. **Fast-forward:** pushes straight to upstream + replays queued Check Runs.
  2. **Already merged:** detects ancestor & aligns local mirror.
  3. **`--amend` / rebase / cherry-pick:** matches identical tree OR `git cherry` patch-id (with merge-commit safety), archives local WIP to `refs/bloodrun/superseded/<sha8>`, realigns mirror & drops stale WIP checks — **zero false conflicts, zero spam**.
  4. **True split-brain (or protected branch `GH006`):** pushes non-destructive rescue ref `bloodrun-reconcile/<branch>-<sha8>`, posts `action_required` Check Run & records structured conflict (`GET/POST /api/reconcile`, `DELETE /api/reconcile/conflicts/<id>`). Plus periodic **inbound mirror refresh** & webhook echo dedupe.
- **Native GitHub App + Checks API** — Zero PATs. Signs RS256 JWTs natively, mints single-repo 1-hour tokens with least-privilege per-job `permissions:`, posts Check Runs with step tables, masked logs, inline `::error`/`::warning` annotations, annotated-tag SHA peeling, a working GitHub **Re-run** button, and one-click `--setup-app` Manifest setup.
- **Zero GHA Orchestration & Brutally Fast CI** — `bloodrun migrate` moves `.github/workflows/` → `.bloodrun/workflows/` verbatim (verified **8/8 workflows** on [`syntaqx/syntaqx.com`](https://github.com/syntaqx/syntaqx.com), **0** GHA runs). Subtree caching, `vitest related`, incremental `tsc`/ESLint/Prettier, sub-file `node --test` sharding, singleflight `npm ci`, and built-in HTTP Remote CAS (`55 ms` cold hydration).
- **Fail-Closed Security** — Constant-time HMAC-SHA256 webhooks, forced-command SSH (`restrict,command=...`, zero shell access), full fork-PR isolation, `realpath` symlink confinement, stripped host credentials, and `--ui-token` auth ([SECURITY.md](SECURITY.md)).

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.11.0 Benchmarks" width="100%">
</p>

### 4 Real Upstream Pipelines (2014 4-Core i7-4790K, Zero YAML Edits)

| Repository | GHA | Cold | 1-File Edit | Remote CAS* | Warm |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis + `.nvmrc` 26)* | `60 s` | `62.4 s` | **`5.78 s`** (`10.4×`) | **`401 ms`** (`150×`) | **`19.2 ms`** |
| **`markedjs/marked`** *(4-job Node 20/`lts`/`latest` matrix)* | `55 s` | **`42.3 s`** | **`35.0 s`** (`1.6×`) | **`55.4 ms`** (`994×`) | **`39.1 ms`** |
| **`reyjakai/bloodwright`** *(6 jobs: JS + Python + Blood + Chrome + TruffleHog)* | `213 s` | **`86.9 s`** | **`17.5 s`** (`12.1×`) | — | **`63.7 ms`** |
| **`encode/httpx`** *(Python 3.12 + `pytest` + `ruff` + docs)* | `70 s` | **`43.8 s`** | — | — | **`4.1 ms`** |

<sub>*<strong>Remote CAS</strong> = brand-new clone with an empty local cache hydrating from `bloodrun cache serve`.</sub>

### Live `git@` OpenSSH Mirror, Outage & Full-Repo Proofs (`v0.11.0`)

| Scenario | Verified Result (`v0.11.0`) |
| :--- | :--- |
| **`git@` OpenSSH Full-History Mirror** (`syntaqx/syntaqx.com`, `44 MiB`, `1,007` commits) | **`2.36 s`** cold SSH push (zero-copy streaming) · **`2.84 s`** cold SSH clone (`protocol.version=2`, vs `6.06 s` GitHub HTTPS) · live key revocation · auto `PR_SET_PDEATHSIG` cleanup |
| **Offline Outage + 4-Case Reconciliation** (`reyjakai/bloodrun`, GitHub 503) | **`520 ms`** offline push → **`22.98 s`** 3-job offline CI → **`2.85 s`** auto FF push-back + **3/3** RS256 Check Runs; `--amend` & rebased `git cherry` reconcile with **0 conflicts**; split-brain preserves `bloodrun-reconcile/*` |
| **`syntaqx/syntaqx.com`** (`8/8` workflows, zero YAML edits) | `ci.yml` (`15.4 s` 1-file edit, **`0.21 ms`** warm), `indexnow`, `dependabot-automerge` (`108 ms`), `stale` (`205 ms`), `a11y`, `doc-links`, `scheduled-posts`, `source-gaps` |

### Core Engine vs. OSS Runners (Linux `x86_64`, Median of 5 Runs)

| Metric | **`bloodrun v0.11.0`** | `wrkflw` (Rust) | `gitea` (Go) | `forgejo` (Go) | `act` (Go) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Binary Size** | **`2.94 MiB`** | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` |
| **Cold CLI (`--version`)** | **`1.61 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` |
| **DAG Dry-Run** | **`7.85 ms`** *(7 jobs)* | `29.60 ms` | `21.06 ms` | `937.34 ms` | `349.19 ms` |
| **Parallel Host DAG (Cold)** | **`11.29 ms`** *(7 jobs)* | `211.30 ms` | `224.68 ms` | `393.67 ms` | `331.40 ms` |
| **Parallel Host DAG (Warm)** | **`8.31 ms`** *(7 jobs)* | `211.30 ms` | `224.68 ms` | `393.67 ms` | `331.40 ms` |

---

## Quickstart

Download `bloodrun-linux-x86_64` or `bloodrun.exe` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.11.0), or build with [Blood `0.0.28`](https://github.com/blood-lang/blood):

```bash
blood check && blood test && blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun
```

### 1. One-Click GitHub App + `git@` OpenSSH Zero-SPOF CI Server

```bash
# Move .github/workflows/*.yml -> .bloodrun/workflows/*.yml verbatim
bloodrun migrate

# Create & save a least-privilege GitHub App (0600 private key + webhook secret)
bloodrun server --bind 127.0.0.1:8080 --setup-app
# Open http://127.0.0.1:8080/setup -> click "Create Bloodrun GitHub App"

# Register SSH developer keys (takes effect live, zero shell access)
bloodrun ssh-key add ~/.ssh/id_ed25519.pub --user chase

# Start server with managed OpenSSH mirror + GitHub App + Remote CAS
export BLOODRUN_UI_TOKEN="ui_..."
bloodrun server \
  --bind 0.0.0.0:8080 --ssh-bind 0.0.0.0:2222 --public-url https://ci.example.com \
  --repo owner/repo --workers 6 --shard-tests auto \
  --poll 60 --cron --serve-cas --cas-token "$CAS_TOKEN"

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

## Docs

<p align="center">
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.11.0 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 15 Pure-Blood `0.0.28` modules (`20,413` lines) + 5 slim C FFI shims (`5,718` lines)
- **[SECURITY.md](SECURITY.md)** — Forced-command OpenSSH, GitHub App RS256, 4-case reconciliation, fork-PR isolation & fail-closed model
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Building, running all `72/72` E2E + `20/20` Blood unit tests & PR rules
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
