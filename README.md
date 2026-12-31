<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Pure-Blood 0.0.28 Zero-GHA CI Server, Runner & Remote CAS Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.9.2"><img src="https://img.shields.io/badge/release-v0.9.2-e11d48?style=flat-square" alt="v0.9.2"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-74.9%25%20(Blood%200.0.28)-dc2626?style=flat-square" alt="74.9% Pure Blood 0.0.28">
  <img src="https://img.shields.io/badge/binary-2.38%20MiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/docs-Architecture-8b5cf6?style=flat-square" alt="Architecture"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-Fail--Closed-059669?style=flat-square" alt="Security"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a **Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood)** standalone **zero-GitHub-Actions CI server**, GitHub Actions workflow runner, shared remote CAS cache server, and multi-slot self-hosted runner agent in a single **2.38 MiB (Linux `x86_64`)** executable — **~7–9× smaller** than **`wrkflw` (Rust)**, **`gitea-runner` (Go)**, **`forgejo-runner` (Go)**, and **`nektos/act` (Go)**, with **zero external runtime dependencies** (`libc` + `libm` only).

Move your exact existing `.github/workflows/*.yml` files into `.bloodrun/workflows/` with `bloodrun migrate`, start `bloodrun server`, and **GitHub Actions orchestration disappears completely**: `bloodrun server` receives GitHub webhooks (HMAC-SHA256 verified for `push`, `pull_request`, and `deployment_status`), polls branches (`--poll`), runs 5-field POSIX UTC crons (`--cron`), accepts authenticated `POST /api/dispatch` triggers (`workflow_dispatch` with typed boolean inputs), evaluates native `on:` triggers (`branches`/`branches-ignore`, `tags`, `paths`/`paths-ignore`, `types`, `schedule`), runs your exact workflows — **including real Node.js Marketplace actions (`dependabot/fetch-metadata`, `actions/stale`) with full `GITHUB_EVENT_PATH` + deferred `post:` hooks, persistent cross-run artifacts with a transparent `gh` shim, and scoped `--job-token` / `--forward-github-token` auth** — with full local & Remote CAS caching + automatic `docker compose down` teardown, posts live per-job `pending`/`success`/`failure` checks straight back to GitHub's Commit Statuses API, and serves a built-in HTML/JSON dashboard — with **`0` GitHub Actions runs queued**.

The entire CI platform — YAML 1.2 arena parser, `${{ }}` expression evaluator, matrix & 3-color DFS DAG engine, `on:` trigger & POSIX cron matcher, `bloodrun migrate`, `bloodrun server` (Slowloris-proof non-blocking HTTP/1.1 webhook/dispatch receiver, branch poller, UTC cron scheduler, Git mirror + detached checkout, live GitHub Status reporter, persistent cross-run artifact store + `bloodrun artifact` CLI & transparent `gh` shim, run-history persistence, HTML/JSON UI, integrated `--serve-cas`), native `jobs.<id>.services:` & automatic `docker compose down` lifecycle, `std.crypto.Sha256` local & remote CAS cache server, Git subtree index, Vitest/ESLint/Prettier tool accelerators, SHA-256-verified `actions/setup-node` auto-provisioning, `action.yml` runtime (composite + Node.js with deferred LIFO `post:` hooks + Docker), `PoolTasks` parallel DAG scheduler with speculative `fork` overlap, and multi-slot GitHub runner agent — is written in **15,920 lines of Pure Blood `0.0.28` across 13 modules (`74.9%` Pure Blood)**, leaving only 5 slim C OS/kernel/accelerator shims (`5,342` lines).

- **Zero GitHub Actions Orchestration (`bloodrun migrate` + `bloodrun server`) — Zero Caveats!** — Keep your exact GitHub Actions YAML syntax in `.bloodrun/workflows/`. Live-verified **8/8 workflows** on [`syntaqx/syntaqx.com`](https://github.com/syntaqx/syntaqx.com) with **zero YAML edits** (`ci.yml`, `indexnow.yml`, `dependabot-automerge.yml`, `stale.yml`, `a11y.yml`, `doc-links.yml`, `scheduled-posts.yml`, `source-gaps.yml`) and live on GitHub at [`reyjakai/bloodrun@8bafd40`](https://github.com/reyjakai/bloodrun/commit/8bafd40467e65eb80d002e97e4b852a940ab5f4b): **2/2 green GitHub commit checks**, **`0.53 ms`** warm jobs, and **`total_count: 0`** on GitHub's `/actions/runs` API!
- **Persistent Cross-Run Artifacts + Transparent `gh` Shim + Real Marketplace Node.js Actions** — `actions/upload-artifact` persists artifacts with retention GC into `<state_dir>/artifacts/<repo>/`, and `bloodrun server` intercepts `gh api repos/<repo>/actions/artifacts` and `gh run download` natively (forwarding every other `gh` call verbatim to real `gh`). Full `GITHUB_EVENT_PATH` (`0600` per-run private dir), `pull_request.*` context (`!draft` boolean coercion), workflow/job `env:` interpolation, typed boolean `workflow_dispatch.inputs`, deferred LIFO Node.js `post:` hooks (`pre-if:`/`post-if:`), and scoped `--job-token` / `--forward-github-token` let real Marketplace actions like `dependabot/fetch-metadata@v3.1.0` (`108 ms`) and `actions/stale@v11.0.0` (`205 ms`) run unmodified!
- **Fail-Closed Security by Default** — Constant-time HMAC-SHA256 webhook verification (refusing unauthenticated non-loopback webhooks & CAS), CSRF-hardened `POST /api/dispatch` (`Content-Type: application/json` + strict JSON + reverse-proxy fail-closed auth), deterministic `--git-base` clone URLs (never trusting webhook `clone_url`), fork PRs refused by default (and secrets, `github.token`, persistent artifacts, shared `actions/cache`, and local/remote CAS completely isolated even under `--allow-fork-prs`), host credential env-stripping (`BLOODRUN_*`/`GITHUB_TOKEN`/`GH_TOKEN`) + log masking, `realpath`-confined symlink copying (blocking lexical symlink-chain escapes), zero-token Git `GIT_CONFIG_*` scoped extraHeader auth, non-blocking deadline-bounded HTTP I/O, two-pass atomic symlink-confined migration, and `--ui-token` dashboard protection.
- **Cross-machine Remote CAS Cache (`bloodrun cache serve` / `bloodrun server --serve-cas`)** — Pure-Blood HTTP/1.1 content-addressed cache server with pre-body constant-time Bearer auth, first-writer-wins immutability, SHA-256 blob verification, secret scanning, and warm local-hit backfill. A brand-new clone with a **100% empty local cache** hydrates **`markedjs/marked`** (`20/20` steps) in **`55.4 ms`** (**994× vs GHA**) and **`syntaqx/syntaqx.com`** (`9/9` steps) in **`401 ms`** (`6.24 ms` across all 3 jobs!).
- **Zero-hack SHA-256-verified `actions/setup-node` auto-provisioning** — Reads `.nvmrc` / `.node-version` / `engines.node` and `node-version`, checks `PATH`, and on Linux auto-fetches & SHA-256-verifies the official tarball from `nodejs.org` once into `<cache>/toolchains/`. Runs `syntaqx/syntaqx.com` (`.nvmrc` = `26`) on a Node 22 host with **zero workflow edits**.
- **Native `jobs.<id>.services:` + Speculative Cold-Run Overlap & Tool Accelerators** — Healthchecked Docker service containers with strict allowlisted `options`, Blood `scope { fork { ... } }` overlap for `docker compose` + setup and `eslint` + `prettier` (`-28.2 s` cold), CPU-budgeted ESLint, Prettier content cache, `vitest related` (`5.78 s` 1-file edit on 10,875 tests — **10.4×** faster than GHA), and sub-file `node --test` sharding (`--shard-tests auto`).
- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc.so.6` and `libm.so.6`.)

---

## Benchmarks & Live Zero-GHA Proof

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.9.0 Live Zero-GHA Proof, Real-World OSS Pipelines & Runner Comparison" width="100%">
</p>

### Live Zero-GHA Verification (`reyjakai/bloodrun@8bafd40`, Orthanc Linux `x86_64`)

Run directly against GitHub via `bloodrun server --repo reyjakai/bloodrun --poll 2 --run-initial` on [`.bloodrun/workflows/ci.yml`](.bloodrun/workflows/ci.yml) (with **no** `.github/workflows/` file):

| Verification Metric | Run #1 (Cold — Poller) | Run #2 (Warm — HMAC Webhook) | Live GitHub API Proof |
| :--- | ---: | ---: | :--- |
| **`Blood Check & Unit Tests`** (`check`) | **`3.10 s`** (`0/2` cached) | **`0.31 ms`** (`2/2` cached) | `Passed in 0.00s (2/3 cached) via bloodrun` |
| **`Release Build & CLI Smoke`** (`verify`) | **`13.16 s`** (`0/2` cached) | **`0.22 ms`** (`2/2` cached) | `Passed in 0.00s (2/3 cached) via bloodrun` |
| **Total Job Execution (`check` + `verify`)** | **`16.26 s`** | **`0.53 ms`** (**30,679× faster**) | `commits/8bafd40.../status` → `state: "success"`, `total_count: 2` |
| **GitHub Actions Runs Created** | **`0`** | **`0`** | `actions/runs?head_sha=8bafd40...` → `{"total_count": 0}` |

### 4 Real-World External & Production GitHub Actions Pipelines (Orthanc Linux `x86_64`)

Measured on a **2014 Intel Core i7-4790K** (4C/8T, `ext4`, Docker `29.9.2`) running upstream `.github/workflows/*.yml` **100% verbatim** against real GitHub Actions run times:

| Repository & Workflow | GHA Baseline | **`bloodrun` Cold** | **`bloodrun` 1-File Edit** | **`bloodrun` Remote CAS*** | **`bloodrun` Warm** | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis + `.nvmrc` 26)* | `60 s`† *(43 s Lint / 23 s TC / 60 s Test)* | **`62.35 s`** *(TC `21.1 s`!)* | **`5.78 s`** (**10.4×**) | **`401 ms`** (**150×**) | **`19.2 ms`** (**3,118×**) | Auto-provisioned real Node `v26.15.1` (SHA-256 verified, zero hacks); `lib/cn.ts` edit: Lint **`5.76 s`**, TC **`3.12 s`**, Test **`3.66 s`** (`vitest related` **`1.73 s`**); Remote CAS hydrated `9/9` steps across all 3 jobs in **`6.24 ms`**! |
| **`markedjs/marked`** *(4 parallel matrix jobs: Node 20/`lts/*`/`latest` + Other)* | `55 s` | **`42.28 s`** (**1.30×**) | **`35.02 s`** (**1.57×**) | **`55.4 ms`** (**994×**) | **`39.1 ms`** (**1,406×**) | Brand-new Clone B (empty local cache) hydrated **`20/20` steps** across all 4 matrix jobs in **`55.4 ms`** — skipping Node 20 download AND `npm ci`! |
| **`reyjakai/bloodwright`** *(6 jobs: TruffleHog + 145 JS + 30 Py + Blood + Chrome)* | `213 s` | **`86.90 s`** (**2.45×**) | **`17.54 s`** (**12.1×**) | — | **`63.7 ms`** (**3,343×**) | `snapshot.js` edit: `python` `0.29 ms` cached, `blood build` `0.07 ms` cached, `npm ci` `0.07 ms` cached, `tsc` `1.54 s`, `npm test` `15.37 s` |
| **`encode/httpx`** *(Python 3.12 + `pytest` + `ruff` + docs + coverage, `-W 1`)* | `70 s` | **`43.77 s`** (**1.60×**) | — | — | **`4.1 ms`** (**17,073×**) | `-W 1` isolated workspaces keep `git status` 100% clean → Run 2 hits **`4.1 ms`** immediately! |

<sub>*<strong>Remote CAS</strong> = brand-new clone on a completely empty `--cache-dir` (no toolchains, no `node_modules`, no Docker containers) hydrating from `bloodrun cache serve` (`904 KiB` total CAS disk usage across both `syntaqx` and `marked`). †`syntaqx/syntaqx.com` GHA push baseline runs 3 separate cloud VMs (`43 s` Lint, `23 s` Typecheck, `60 s` Test); `bloodrun` Cold runs all 3 jobs simultaneously on a single 2014 4-core CPU and already beats GHA Typecheck (`21.1 s` vs `23 s`).</sub>

### Live 8/8 Workflow Zero-YAML-Edit Verification on `syntaqx/syntaqx.com` (`v0.9.2`, Orthanc 2014 4C/8T)

All **8** upstream `.github/workflows/*.yml` files moved verbatim via `bloodrun migrate` (`8 files renamed, 0 insertions, 0 deletions`) and executed end-to-end through `bloodrun server` with **zero caveats**:

| # | Workflow | Trigger | Verified Result (`v0.9.2`) |
| :--- | :--- | :--- | :--- |
| **1** | `ci.yml` *(3 jobs + Redis + 10,875 Vitest)* | HMAC `push` | Cold **`72.67 s`** (`10,875/10,875` tests) · `lib/cn.ts` edit **`15.43 s`** (Lint `5.08 s`, TC `3.04 s`, Test `12.78 s` w/ `vitest related` **`1.21 s`**) · Warm **`0.21 ms` / `0.13 ms` / `1.91 ms`** (**9/9 cached**, **0 Docker leaks**) |
| **2** | `indexnow.yml` *(manifest diff + upload)* | `workflow_dispatch` | Typed boolean `dry_run: true` skipped `actions/upload-artifact@v7.0.2`; native `gh` shim restored previous `indexnow-manifest` via `gh api .../actions/artifacts` + `gh run download` in **`7.22 ms`** |
| **3** | `dependabot-automerge.yml` | HMAC `pull_request` | Real **`dependabot/fetch-metadata@v3.1.0`** ran in **`108.28 ms`**, verified commit signature, emitted `version-update:semver-patch`, and ran `gh pr merge --auto --squash` (`254 ms` job) |
| **4** | `stale.yml` | `workflow_dispatch` | Real **`actions/stale@v11.0.0`** ran in **`204.65 ms`** via `GITHUB_API_URL` + `GITHUB_EVENT_PATH` + scoped `github.token` (`exit 0`) |
| **5** | `a11y.yml` *(gate + 4-shard matrix)* | HMAC `deployment_status` | Skip path (`gate` `186 ms`, 4 shards skipped on Dependabot preview) + Feature PR trigger path (`gate` `110 ms`, all 4 parallel `axe` shards `1/4..4/4` interpolated `TARGET` & fetched `/sitemap.xml`) |
| **6** | `doc-links.yml` | `workflow_dispatch` | Clean E2E execution (`setup` cache hit, `$GITHUB_STEP_SUMMARY`, `$GITHUB_SERVER_URL`, `gh issue` passthrough) |
| **7** | `scheduled-posts.yml` | `workflow_dispatch` | **`9.76 ms`** job wall — fired `POST` to `VERCEL_DEPLOY_HOOK` cleanly |
| **8** | `source-gaps.yml` | `workflow_dispatch` | **`419.14 ms`** job wall — ran `scripts/source-gaps.mjs` + `jq` + `$GITHUB_STEP_SUMMARY` + `gh issue` passthrough |

### Pure-Blood `v0.9.2` Core Engine & 5-Way OSS Runner Comparison (Orthanc Linux `x86_64`)

Median of 5 runs on the same machine (**61/61** Linux integration tests + **18/18** Pure-Blood unit tests verified):

| Benchmark | **`bloodrun v0.9.2`** *(Pure Blood 0.0.28)* | `wrkflw v0.9.0` *(Rust)* | `gitea v6.2.1` *(Go)* | `forgejo v12.13` *(Go)* | `nektos/act v0.2.99` *(Go)* | `bloodrun` Advantage |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Binary Size (Linux `x86_64`)** | **`2.38 MiB`** (`2,438 KiB`) | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` | **7.2×–8.8× smaller** |
| **Cold CLI (`--version`)** | **`1.51 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` | **1.66×–3.34× faster** |
| **DAG Dry-Run / Plan** | **`7.92 ms`** *(7 jobs)* | `29.60 ms` *(4 jobs)* | `21.06 ms` *(4 jobs)* | `937.34 ms` *(4 jobs)* | `349.19 ms` *(4 jobs)* | **2.7×–118× faster** |
| **Parallel Host DAG (Cold)** | **`11.19 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **18.9×–35.2× faster** |
| **Parallel Host DAG (Warm)** | **`8.38 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **25.2×–47.0× faster** |
| **Self-Hosted Agent (6 Jobs E2E)** | **`18.65 ms`** | n/a | n/a | n/a | n/a | `PoolTasks` multi-slot |
| **Pure-Blood YAML Parse (`2000×`)** | **`6.75 µs/op`** | — | — | — | — | Arena AST in `yaml.blood` |
| **Pure-Blood `${{ }}` Eval (`10000×`)** | **`1.64 µs/op`** | — | — | — | — | Native evaluator in `expr.blood` |

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` (or `bloodrun.exe`) from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.9.2), or build from source with [Blood `0.0.28`](https://github.com/blood-lang/blood):

```bash
blood check
blood test
blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun
```

### Zero-GHA Standalone CI Server (`bloodrun migrate` + `bloodrun server`)

Leave GitHub Actions orchestration behind without rewriting a single line of YAML:

```bash
# 1. Move .github/workflows/*.yml -> .bloodrun/workflows/*.yml (verbatim, symlink-safe)
#    Use --copy during transition or omit to move and disable GitHub Actions orchestration
bloodrun migrate

# 2. Start the standalone Pure-Blood CI server (webhooks + optional polling + built-in UI + CAS)
export BLOODRUN_GITHUB_TOKEN="ghp_..."        # repo:status + repo (private repos)
export BLOODRUN_WEBHOOK_SECRET="whsec_..."    # GitHub webhook HMAC-SHA256 secret
export BLOODRUN_UI_TOKEN="ui_..."             # protects HTML dashboard & /api/runs*

bloodrun server \
  --bind 0.0.0.0:8080 \
  --repo owner/repo \
  --workers 6 \
  --shard-tests auto \
  --public-url https://ci.example.com \
  --cron \
  --job-token "$SCOPED_JOB_TOKEN" \
  --serve-cas --cas-token "$CAS_TOKEN"

# Trigger workflow_dispatch manually via authenticated JSON API:
curl -X POST https://ci.example.com/api/dispatch \
  -H "Authorization: Bearer $BLOODRUN_UI_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"repo":"owner/repo","ref":"main","workflow":"doc-links.yml","inputs":{"mode":"full"}}'

# No public inbound IP? Poll GitHub branches instead — zero port forwarding required:
bloodrun server --bind 127.0.0.1:8080 --repo owner/repo --poll 15 --run-initial --workers 6
```

Every `push` / `pull_request` immediately posts live `pending` → `success`/`failure` commit statuses back to GitHub (`<Workflow> / <Job>`) with deep links to `https://ci.example.com/runs/<id>`.

### Local Workflow Runner

```bash
# Validate YAML syntax, expressions & DAG cycles (works on .bloodrun/ or .github/workflows/)
bloodrun validate .bloodrun/workflows/ci.yml

# List jobs, expanded strategy.matrix & dependencies
bloodrun list .bloodrun/workflows/ci.yml --json

# Print a Mermaid dependency graph
bloodrun graph .bloodrun/workflows/ci.yml

# Run all jobs in parallel with subtree caching, artifact blobs, singleflight RO npm ci,
# compose/services peek-ahead, speculative overlap, auto Node provisioning,
# incremental tsc/ESLint/Prettier, Vitest related & sub-file node --test sharding
bloodrun run .bloodrun/workflows/ci.yml -W 6 --cache --shard-tests auto

# Run a single job (automatically runs its `needs:` dependencies first)
bloodrun run .bloodrun/workflows/ci.yml -j build -s API_TOKEN=supersecret

# Enable fail-closed Linux namespace isolation
bloodrun run .bloodrun/workflows/ci.yml --sandbox

# Run built-in Pure-Blood YAML + expression micro-benchmarks
bloodrun bench

# Inspect or clear cache
bloodrun cache stats
bloodrun cache clear
```

### Shared Remote CAS Cache Server (Standalone or Built Into `bloodrun server`)

```bash
# Standalone Pure-Blood HTTP/1.1 CAS cache server (16-worker Channel pool, Bearer auth, SHA-256 verified)
bloodrun cache serve --bind 0.0.0.0:8787 --cache-dir /var/cache/bloodrun-cas --token "$CAS_TOKEN"

# On any developer laptop or CI runner (hydrates remote hits + pushes new passes + backfills warm local hits)
bloodrun run .bloodrun/workflows/ci.yml -W 6 --cache \
  --remote-cache http://cache-host:8787 \
  --remote-token "$CAS_TOKEN"
```

### Multi-Slot GitHub Self-Hosted Runner Agent (Optional GHA Compatibility)

Still want GitHub Actions to orchestrate some repos? Replace `N × 402 MiB` `.NET actions/runner` installs with one `2.18 MiB` multi-slot binary:

```bash
bloodrun agent config \
  --url https://github.com/owner/repo \
  --token <REGISTRATION_TOKEN> \
  --name my-fast-runner \
  --labels self-hosted,linux,bloodrun

bloodrun agent run --slots 6 --cache
bloodrun agent status
bloodrun agent remove
```

---

## Architecture & Docs

<p align="center">
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.9.0 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 13-module Pure-Blood `0.0.28` core (`server`, `yaml`, `expr`, `dag`, `cache`, `remote_cache`, `scope`, `accel`, `actions`, `runner`, `agent`), 5 slim C FFI shims, `PoolTasks` scheduling & fail-closed hardening
- **[SECURITY.md](SECURITY.md)** — Fail-closed security model (HMAC-SHA256 webhooks, fork PR blocking, host secret stripping, zero-token Git auth, Slowloris-proof non-blocking I/O, symlink confinement, `O_NOFOLLOW`, `0600`/`0700`, `O_CLOEXEC`, isolated-only `0444` hardlinks, secret-in-delta & remote-blob secret scanning, constant-time Bearer auth, allowlisted `services.*.options`, SHA-256 toolchain verification, namespaces)
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Build with Blood `0.0.28`, test (`61/61` integration + `18/18` Blood unit tests), and PR expectations
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
