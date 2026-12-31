<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Pure-Blood 0.0.28 Zero-GHA CI Server, Runner & Remote CAS Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.9.2"><img src="https://img.shields.io/badge/release-v0.9.2-e11d48?style=flat-square" alt="v0.9.2"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-74.9%25%20(0.0.28)-dc2626?style=flat-square" alt="74.9% Pure Blood">
  <img src="https://img.shields.io/badge/binary-2.38%20MiB%20Linux%20x64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** replaces GitHub Actions with a single **2.38 MiB** binary written in **Pure [Blood `0.0.28`](https://github.com/blood-lang/blood)** (`74.9%` Blood, `libc + libm` only).

Run `bloodrun migrate`, start `bloodrun server`, and your exact `.github/workflows/*.yml` files execute on your own hardware — with live green GitHub commit checks, team Remote CAS caching, real Marketplace actions, and **`0` GitHub Actions runs**.

- **Zero GHA orchestration** — Moves `.github/workflows/` → `.bloodrun/workflows/` verbatim. Verified **8/8 workflows** on [`syntaqx/syntaqx.com`](https://github.com/syntaqx/syntaqx.com) with zero YAML edits and **2/2 live checks** on [`reyjakai/bloodrun@8bafd40`](https://github.com/reyjakai/bloodrun/commit/8bafd40467e65eb80d002e97e4b852a940ab5f4b) (`0.53 ms` warm, `0` GHA runs).
- **Brutally fast CI** — Subtree caching, `vitest related`, incremental `tsc`/ESLint/Prettier, sub-file `node --test` sharding, singleflight `npm ci`, and built-in HTTP Remote CAS (`55 ms` cold-machine hydration).
- **Real-world compatibility** — Webhooks (`push`, `pull_request`, `deployment_status`), `--poll`, `--cron`, `/api/dispatch`, `jobs.<id>.services:`, auto `docker compose down`, `.nvmrc` auto-Node, persistent cross-run artifacts + `gh` shim, and real Node.js Marketplace actions (`dependabot/fetch-metadata`, `actions/stale`).
- **Fail-closed security** — Constant-time HMAC-SHA256 webhooks, full fork-PR isolation, `realpath` symlink confinement, stripped host tokens (`GITHUB_TOKEN`/`GH_TOKEN`/`BLOODRUN_*`), zero-token Git fetch, and `--ui-token` auth ([SECURITY.md](SECURITY.md)).
- **One binary, zero runtime deps** — Local CLI runner, standalone CI server, HTML/JSON UI, artifact store, CAS server, and multi-slot runner agent in **2.38 MiB** (**7–9× smaller** than `wrkflw`, `act`, `gitea`, and `forgejo`).

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.9.2 Benchmarks" width="100%">
</p>

### 4 Real Upstream Pipelines (2014 4-Core i7-4790K, Zero YAML Edits)

| Repository | GHA | Cold | 1-File Edit | Remote CAS* | Warm |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis + `.nvmrc` 26)* | `60 s` | `62.4 s` | **`5.78 s`** (`10.4×`) | **`401 ms`** (`150×`) | **`19.2 ms`** |
| **`markedjs/marked`** *(4-job Node 20/`lts`/`latest` matrix)* | `55 s` | **`42.3 s`** | **`35.0 s`** (`1.6×`) | **`55.4 ms`** (`994×`) | **`39.1 ms`** |
| **`reyjakai/bloodwright`** *(6 jobs: JS + Python + Blood + Chrome + TruffleHog)* | `213 s` | **`86.9 s`** | **`17.5 s`** (`12.1×`) | — | **`63.7 ms`** |
| **`encode/httpx`** *(Python 3.12 + `pytest` + `ruff` + docs)* | `70 s` | **`43.8 s`** | — | — | **`4.1 ms`** |

<sub>*<strong>Remote CAS</strong> = brand-new clone with an empty local cache hydrating from `bloodrun cache serve`.</sub>

### Live `bloodrun server` Verification (`syntaqx/syntaqx.com` — 8/8 Workflows Verbatim)

| Workflow | Trigger | Verified Result (`v0.9.2`) |
| :--- | :--- | :--- |
| `ci.yml` | `push` | Cold `72.7 s` (`10,875` tests) · 1-file edit **`15.4 s`** (`vitest related` **`1.21 s`**) · Warm **`0.21 / 0.13 / 1.91 ms`** (**0 Docker leaks**) |
| `indexnow.yml` | `workflow_dispatch` | Boolean `dry_run: true` skipped upload; native `gh` shim restored previous manifest in **`7.2 ms`** |
| `dependabot-automerge.yml` | `pull_request` | Real `dependabot/fetch-metadata@v3.1.0` (**`108 ms`**) + `gh pr merge --auto --squash` |
| `stale.yml` | `workflow_dispatch` | Real `actions/stale@v11.0.0` (**`205 ms`**, `exit 0`) |
| `a11y.yml` | `deployment_status` | `gate` (`110 ms`) + 4-shard matrix + `TARGET` interpolation & `/sitemap.xml` fetch |
| `doc-links.yml` / `scheduled-posts.yml` / `source-gaps.yml` | `workflow_dispatch` | All green (`scheduled-posts` **`9.8 ms`**, `source-gaps` **`419 ms`**) |

### Core Engine vs. OSS Runners (Linux `x86_64`, Median of 5 Runs)

| Metric | **`bloodrun v0.9.2`** | `wrkflw` (Rust) | `gitea` (Go) | `forgejo` (Go) | `act` (Go) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Binary Size** | **`2.38 MiB`** | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` |
| **Cold CLI (`--version`)** | **`1.51 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` |
| **DAG Dry-Run** | **`7.92 ms`** *(7 jobs)* | `29.60 ms` | `21.06 ms` | `937.34 ms` | `349.19 ms` |
| **Parallel Host DAG (Cold)** | **`11.19 ms`** *(7 jobs)* | `211.30 ms` | `224.68 ms` | `393.67 ms` | `331.40 ms` |
| **Parallel Host DAG (Warm)** | **`8.38 ms`** *(7 jobs)* | `211.30 ms` | `224.68 ms` | `393.67 ms` | `331.40 ms` |

---

## Quickstart

Download `bloodrun-linux-x86_64` or `bloodrun.exe` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.9.2), or build with [Blood `0.0.28`](https://github.com/blood-lang/blood):

```bash
blood check && blood test && blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun
```

### Zero-GHA CI Server

```bash
# Move .github/workflows/*.yml -> .bloodrun/workflows/*.yml verbatim
bloodrun migrate

# Start the standalone CI server (webhooks + cron + HTML UI + team CAS)
export BLOODRUN_GITHUB_TOKEN="ghp_..."
export BLOODRUN_WEBHOOK_SECRET="whsec_..."
export BLOODRUN_UI_TOKEN="ui_..."

bloodrun server \
  --bind 0.0.0.0:8080 \
  --repo owner/repo \
  --workers 6 --shard-tests auto \
  --public-url https://ci.example.com \
  --cron --job-token "$SCOPED_JOB_TOKEN" \
  --serve-cas --cas-token "$CAS_TOKEN"

# No public IP? Poll GitHub branches instead:
bloodrun server --bind 127.0.0.1:8080 --repo owner/repo --poll 15 --run-initial --workers 6
```

### Local Runner, Remote CAS & Self-Hosted Agent

```bash
# Run locally with caching, test sharding & accelerators
bloodrun validate .bloodrun/workflows/ci.yml
bloodrun run .bloodrun/workflows/ci.yml -W 6 --cache --shard-tests auto

# Shared Remote CAS server + client
bloodrun cache serve --bind 0.0.0.0:8787 --token "$CAS_TOKEN"
bloodrun run .bloodrun/workflows/ci.yml -W 6 --cache --remote-cache http://host:8787 --remote-token "$CAS_TOKEN"

# Optional multi-slot GitHub Actions runner agent
bloodrun agent config --url https://github.com/owner/repo --token <REG_TOKEN> --name fast --labels self-hosted,linux
bloodrun agent run --slots 6 --cache
```

---

## Docs

<p align="center">
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.9.2 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 13 Pure-Blood `0.0.28` modules (`15,920` lines) + 5 slim C FFI shims (`5,342` lines)
- **[SECURITY.md](SECURITY.md)** — Fail-closed threat model, fork-PR isolation, symlink confinement & auth guarantees
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Building, running all `61/61` E2E + `18/18` Blood unit tests & PR rules
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
