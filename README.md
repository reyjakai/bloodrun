<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Don't Let GitHub Be Your Single Point of Failure" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.10.0"><img src="https://img.shields.io/badge/release-v0.10.0-e11d48?style=flat-square" alt="v0.10.0"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-76.8%25%20(0.0.28)-dc2626?style=flat-square" alt="76.8% Pure Blood">
  <img src="https://img.shields.io/badge/binary-2.71%20MiB%20Linux%20x64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Don't let GitHub be your single point of failure.**

**Bloodrun** is a **2.71 MiB** Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood) CI platform (`76.8%` Blood, `libc + libm` only) that runs your exact `.github/workflows/*.yml` files on your own hardware — authenticated as a **native GitHub App**, reporting rich **GitHub Check Runs**, and backed by a **bidirectional Smart HTTP Git mirror** that keeps your team shipping even when GitHub is down.

- **Native GitHub App + Checks API** — Zero PATs required. Signs RS256 JWTs natively, mints single-repo 1-hour installation tokens with least-privilege per-job `permissions:`, posts live Check Runs with Markdown step tables, masked logs, inline `::error`/`::warning` annotations, and a working GitHub **Re-run** button — plus one-click `--setup-app` Manifest setup. Works with webhooks **or** zero-port `--poll` / `--cron`.
- **Outage-Proof & Bidirectional Git Mirror** — GitHub down? Push directly to `http://<bloodrun>/git/<owner>/<repo>.git` (supports chunked >1 MiB packs & gzip). CI runs offline immediately from the local mirror (`520 ms` push), durable `pushback/` + `outbox/` queues hold commits and Check Runs, and the reconciler automatically fast-forward pushes commits back to GitHub (`NEVER --force`) and replays every Check Run on recovery. Plus `POST /api/catchup` & `POST /api/replay/<id>`.
- **Zero GHA Orchestration** — `bloodrun migrate` moves `.github/workflows/` → `.bloodrun/workflows/` verbatim. Verified **8/8 workflows** on [`syntaqx/syntaqx.com`](https://github.com/syntaqx/syntaqx.com) with zero YAML edits and **0** GitHub Actions runs queued.
- **Brutally Fast CI** — Subtree caching, `vitest related`, incremental `tsc`/ESLint/Prettier, sub-file `node --test` sharding, singleflight `npm ci`, and built-in HTTP Remote CAS (`55 ms` cold-machine hydration).
- **Fail-Closed Security** — Constant-time HMAC-SHA256 webhooks, full fork-PR isolation (including `check_run` Re-runs & `/api/replay`), `realpath` symlink confinement, stripped host credentials (`BLOODRUN_APP_PRIVATE_KEY` / `GITHUB_TOKEN`), and `--ui-token` auth ([SECURITY.md](SECURITY.md)).

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.10.0 Benchmarks" width="100%">
</p>

### 4 Real Upstream Pipelines (2014 4-Core i7-4790K, Zero YAML Edits)

| Repository | GHA | Cold | 1-File Edit | Remote CAS* | Warm |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis + `.nvmrc` 26)* | `60 s` | `62.4 s` | **`5.78 s`** (`10.4×`) | **`401 ms`** (`150×`) | **`19.2 ms`** |
| **`markedjs/marked`** *(4-job Node 20/`lts`/`latest` matrix)* | `55 s` | **`42.3 s`** | **`35.0 s`** (`1.6×`) | **`55.4 ms`** (`994×`) | **`39.1 ms`** |
| **`reyjakai/bloodwright`** *(6 jobs: JS + Python + Blood + Chrome + TruffleHog)* | `213 s` | **`86.9 s`** | **`17.5 s`** (`12.1×`) | — | **`63.7 ms`** |
| **`encode/httpx`** *(Python 3.12 + `pytest` + `ruff` + docs)* | `70 s` | **`43.8 s`** | — | — | **`4.1 ms`** |

<sub>*<strong>Remote CAS</strong> = brand-new clone with an empty local cache hydrating from `bloodrun cache serve`.</sub>

### Live Zero-SPOF & Full-Repo Verification

| Scenario | Verified Result (`v0.10.0`) |
| :--- | :--- |
| **Offline Outage Proof** (`reyjakai/bloodrun`, GitHub 503 + upstream dead) | **`520 ms`** Smart HTTP push (`4.53 MiB` chunked) → **`22.98 s`** 3-job offline CI (`19/19` tests green) → **`2.85 s`** auto fast-forward push-back + **3/3** RS256 Check Runs replayed on recovery |
| **`syntaqx/syntaqx.com`** (`8/8` workflows, zero YAML edits) | `ci.yml` (`15.4 s` 1-file edit, **`0.21 ms`** warm, 0 Docker leaks), `indexnow.yml` (`7.2 ms` `gh` shim), `dependabot-automerge.yml` (`108 ms`), `stale.yml` (`205 ms`), `a11y.yml` (4-shard), `doc-links`, `scheduled-posts` (`9.8 ms`), `source-gaps` (`419 ms`) |

### Core Engine vs. OSS Runners (Linux `x86_64`, Median of 5 Runs)

| Metric | **`bloodrun v0.10.0`** | `wrkflw` (Rust) | `gitea` (Go) | `forgejo` (Go) | `act` (Go) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Binary Size** | **`2.71 MiB`** | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` |
| **Cold CLI (`--version`)** | **`1.67 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` |
| **DAG Dry-Run** | **`8.22 ms`** *(7 jobs)* | `29.60 ms` | `21.06 ms` | `937.34 ms` | `349.19 ms` |
| **Parallel Host DAG (Cold)** | **`11.69 ms`** *(7 jobs)* | `211.30 ms` | `224.68 ms` | `393.67 ms` | `331.40 ms` |
| **Parallel Host DAG (Warm)** | **`8.80 ms`** *(7 jobs)* | `211.30 ms` | `224.68 ms` | `393.67 ms` | `331.40 ms` |

---

## Quickstart

Download `bloodrun-linux-x86_64` or `bloodrun.exe` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.10.0), or build with [Blood `0.0.28`](https://github.com/blood-lang/blood):

```bash
blood check && blood test && blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun
```

### 1. One-Click GitHub App Setup & Zero-SPOF CI Server

```bash
# Move .github/workflows/*.yml -> .bloodrun/workflows/*.yml verbatim
bloodrun migrate

# Create & save a least-privilege GitHub App (0600 private key + webhook secret)
bloodrun server --bind 127.0.0.1:8080 --setup-app
# Open http://127.0.0.1:8080/setup -> click "Create Bloodrun GitHub App"

# Start the server (auto-loads saved GitHub App creds, or pass --app-id / --app-private-key)
export BLOODRUN_UI_TOKEN="ui_..."
bloodrun server \
  --bind 0.0.0.0:8080 --public-url https://ci.example.com \
  --repo owner/repo --workers 6 --shard-tests auto \
  --poll 60 --cron --serve-cas --cas-token "$CAS_TOKEN"

# GitHub down? Push directly to Bloodrun's Smart HTTP Git mirror:
git push http://bloodrun:$BLOODRUN_UI_TOKEN@ci.example.com/git/owner/repo.git main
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
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.10.0 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 14 Pure-Blood `0.0.28` modules (`18,488` lines) + 5 slim C FFI shims (`5,570` lines)
- **[SECURITY.md](SECURITY.md)** — GitHub App RS256, least-privilege tokens, fork-PR isolation, Smart HTTP auth & fail-closed model
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Building, running all `68/68` E2E + `19/19` Blood unit tests & PR rules
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
