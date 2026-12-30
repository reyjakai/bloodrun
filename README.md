<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Pure-Blood 0.0.28 GitHub Actions Runner & Remote CAS Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.8.0"><img src="https://img.shields.io/badge/release-v0.8.0-e11d48?style=flat-square" alt="v0.8.0"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-67.9%25%20(Blood%200.0.28)-dc2626?style=flat-square" alt="67.9% Pure Blood 0.0.28">
  <img src="https://img.shields.io/badge/binary-1.84%20MiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/docs-Architecture-8b5cf6?style=flat-square" alt="Architecture"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-Fail--Closed-059669?style=flat-square" alt="Security"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a **Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood)** GitHub Actions workflow runner, shared remote CAS cache server, and multi-slot self-hosted runner agent in a single **1.84 MiB (Linux `x86_64`)** executable — **10× smaller** than **`wrkflw` (Rust)**, **`gitea-runner` (Go)**, **`forgejo-runner` (Go)**, and **`nektos/act` (Go)**, with **zero external runtime dependencies** (`libc` + `libm` only).

The entire CI engine — YAML 1.2 arena parser, `${{ }}` expression evaluator, matrix & 3-color DFS DAG engine, native `jobs.<id>.services:` lifecycle, `std.crypto.Sha256` local & HTTP/1.1 remote CAS cache server (`std.sys.Net` + bounded `Channel` pool), Git subtree index, Vitest/ESLint/Prettier tool accelerators, SHA-256-verified `actions/setup-node` auto-provisioning, `action.yml` runtime, `PoolTasks` parallel DAG scheduler with speculative `fork` overlap, and multi-slot GitHub runner agent — is written in **10,474 lines of Pure Blood `0.0.28` across 12 modules (`67.9%` Pure Blood)**, leaving only 5 slim C OS/kernel/accelerator shims (`4,946` lines).

- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc.so.6` and `libm.so.6`.)
- **Cross-machine Remote CAS Cache (`bloodrun cache serve` + `--remote-cache`)** — Pure-Blood HTTP/1.1 content-addressed cache server with pre-body constant-time Bearer auth, first-writer-wins immutability, SHA-256 blob verification, secret scanning, warm local-hit backfill, and portable toolchain keys. A brand-new clone with a **100% empty local cache** (no toolchains, no `node_modules`, no Docker containers) hydrates **`markedjs/marked`** (all 4 matrix jobs, `20/20` steps) in **`55.4 ms`** (**994× vs GHA**) and **`syntaqx/syntaqx.com`** (all 3 jobs, `9/9` steps) in **`401 ms`** (`6.24 ms` across all 3 jobs!) from just **`904 KiB`** of CAS storage!
- **Zero-hack SHA-256-verified `actions/setup-node` auto-provisioning** — reads `node-version-file` (`.nvmrc`, `.node-version`, `package.json` `engines.node`) and `node-version`, checks host `PATH` first, and on Linux auto-fetches & SHA-256-verifies the exact official tarball from `nodejs.org` once into `<cache>/toolchains/`. Runs `syntaqx/syntaqx.com` (`.nvmrc` = `26`) on a Node 22 host with **zero workflow edits** and **zero env workarounds** (`v26.15.1` auto-provisioned)!
- **Native GitHub Actions `jobs.<id>.services:` containers** — parses `image`, `ports`, `env`, and strict allowlisted `options` (`--health-*`, `--cpus`, `--memory`, `--shm-size`; rejects `--privileged`/`-v`/`--mount` fail-closed), polls container healthchecks, includes service config in cache keys, skips containers on warm/remote hits via fail-closed peek-ahead, and guarantees `docker rm -f` teardown.
- **Speculative Cold-Run Overlap & Sound Tool Accelerators (`src/accel.blood`)** — overlaps `docker compose up` + pure-setup local composites (`-8.1 s` cold) and read-only `eslint` + `prettier --check` (`-20.1 s` cold) via Blood `scope { fork { ... } }`; runs CPU-budgeted ESLint `--concurrency` (auto-disabling `--cache` on type-aware `projectService`/`TypeChecked`/`plugin:import` configs), Prettier content cache, and `vitest related` (`5.78 s` 1-file edit on `syntaqx.com`'s 10,875-test suite — **10.4×** faster than GHA's `60 s`!).
- **Sub-file test-case sharding + per-file runtime-traced `node --test` caching (`--shard-tests auto|<N>`)** — deterministically slices large `node:test` files via FNV-1a test-name hashing across a unified work-stealing pool with automatic serial fallback & hook learning.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` `.NET actions/runner` installs with `N` concurrent `PoolTasks` slots in **one** `1.84 MiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol.

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.8.0 Real-World OSS Pipelines & Remote CAS Benchmarks" width="100%">
</p>

### 4 Real-World External & Production GitHub Actions Pipelines (`v0.8.0`, Orthanc Linux `x86_64`)

Measured on a **2014 Intel Core i7-4790K** (4C/8T, `ext4`, Docker `29.9.2`) running upstream `.github/workflows/*.yml` **100% verbatim** against real GitHub Actions run times:

| Repository & Workflow | GHA Baseline | **`bloodrun v0.8.0` Cold** | **`bloodrun v0.8.0` 1-File Edit** | **`bloodrun v0.8.0` Remote CAS*** | **`bloodrun v0.8.0` Warm** | Notes |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis + `.nvmrc` 26)* | `60 s`† *(43 s Lint / 23 s TC / 60 s Test)* | **`62.35 s`** *(TC `21.1 s`!)* | **`5.78 s`** (**10.4×**) | **`401 ms`** (**150×**) | **`19.2 ms`** (**3,118×**) | Auto-provisioned real Node `v26.15.1` (SHA-256 verified, zero hacks); `lib/cn.ts` edit: Lint **`5.76 s`**, TC **`3.12 s`**, Test **`3.66 s`** (`vitest related` **`1.73 s`**); Remote CAS hydrated `9/9` steps across all 3 jobs in **`6.24 ms`**! |
| **`markedjs/marked`** *(4 parallel matrix jobs: Node 20/`lts/*`/`latest` + Other)* | `55 s` | **`42.28 s`** (**1.30×**) | **`35.02 s`** (**1.57×**) | **`55.4 ms`** (**994×**) | **`39.1 ms`** (**1,406×**) | Brand-new Clone B (empty local cache) hydrated **`20/20` steps** across all 4 matrix jobs in **`55.4 ms`** — skipping Node 20 download AND `npm ci`! |
| **`reyjakai/bloodwright`** *(6 jobs: TruffleHog + 145 JS + 30 Py + Blood + Chrome)* | `213 s` | **`86.90 s`** (**2.45×**) | **`17.54 s`** (**12.1×**) | — | **`63.7 ms`** (**3,343×**) | `snapshot.js` edit: `python` `0.29 ms` cached, `blood build` `0.07 ms` cached, `npm ci` `0.07 ms` cached, `tsc` `1.54 s`, `npm test` `15.37 s` |
| **`encode/httpx`** *(Python 3.12 + `pytest` + `ruff` + docs + coverage, `-W 1`)* | `70 s` | **`43.77 s`** (**1.60×**) | — | — | **`4.1 ms`** (**17,073×**) | `-W 1` isolated workspaces keep `git status` 100% clean (zero stray `./test` files) → Run 2 hits **`4.1 ms`** immediately! |

<sub>*<strong>Remote CAS</strong> = brand-new clone on a completely empty `--cache-dir` (no toolchains, no `node_modules`, no Docker containers) hydrating from `bloodrun cache serve` (`904 KiB` total CAS disk usage across both `syntaqx` and `marked`). †`syntaqx/syntaqx.com` GHA push baseline runs 3 separate cloud VMs (`43 s` Lint, `23 s` Typecheck, `60 s` Test); `bloodrun` Cold runs all 3 jobs simultaneously on a single 2014 4-core CPU and already beats GHA Typecheck (`21.1 s` vs `23 s`).</sub>

### Pure-Blood `v0.8.0` Core Engine & 5-Way OSS Runner Comparison (Orthanc Linux `x86_64`)

Median of 5 runs on the same machine (`42/42` Linux integration tests + `13/13` Pure-Blood unit tests verified):

| Benchmark | **`bloodrun v0.8.0`** *(Pure Blood 0.0.28)* | `wrkflw v0.9.0` *(Rust)* | `gitea v6.2.1` *(Go)* | `forgejo v12.13` *(Go)* | `nektos/act v0.2.99` *(Go)* | `bloodrun` Advantage |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Binary Size (Linux `x86_64`)** | **`1.84 MiB`** (`1,886 KiB`) | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` | **9.4×–11.4× smaller** |
| **Cold CLI (`--version`)** | **`1.59 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` | **1.57×–3.18× faster** |
| **DAG Dry-Run / Plan** | **`7.87 ms`** *(7 jobs)* | `29.60 ms` *(4 jobs)* | `21.06 ms` *(4 jobs)* | `937.34 ms` *(4 jobs)* | `349.19 ms` *(4 jobs)* | **2.7×–119× faster** |
| **Parallel Host DAG (Cold)** | **`11.20 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **18.9×–35.1× faster** |
| **Parallel Host DAG (Warm)** | **`8.19 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **25.8×–48.1× faster** |
| **Self-Hosted Agent (6 Jobs E2E)** | **`19.52 ms`** | n/a | n/a | n/a | n/a | `PoolTasks` multi-slot |
| **Pure-Blood YAML Parse (`2000×`)** | **`6.10 µs/op`** | — | — | — | — | Arena AST in `yaml.blood` |
| **Pure-Blood `${{ }}` Eval (`10000×`)** | **`1.60 µs/op`** | — | — | — | — | Native evaluator in `expr.blood` |

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` (or `bloodrun.exe`) from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.8.0), or build from source with [Blood `0.0.28`](https://github.com/blood-lang/blood):

```bash
blood check
blood test
blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun
```

### Local Workflow Runner

```bash
# Validate YAML syntax, expressions & DAG cycles
bloodrun validate .github/workflows/ci.yml

# List jobs, expanded strategy.matrix & dependencies
bloodrun list .github/workflows/ci.yml --json

# Print a Mermaid dependency graph
bloodrun graph .github/workflows/ci.yml

# Run all jobs in parallel with subtree caching, artifact blobs, singleflight RO npm ci,
# compose/services peek-ahead, speculative overlap, auto Node provisioning,
# incremental tsc/ESLint/Prettier, Vitest related & sub-file node --test sharding
bloodrun run .github/workflows/ci.yml -W 6 --cache --shard-tests auto

# Run a single job (automatically runs its `needs:` dependencies first)
bloodrun run .github/workflows/ci.yml -j build -s API_TOKEN=supersecret

# Enable fail-closed Linux namespace isolation
bloodrun run .github/workflows/ci.yml --sandbox

# Run built-in Pure-Blood YAML + expression micro-benchmarks
bloodrun bench

# Inspect or clear cache
bloodrun cache stats
bloodrun cache clear
```

### Shared Remote CAS Cache Server (Team & Runner Fleet)

Spin up a zero-dependency Pure-Blood HTTP/1.1 CAS cache server on any box and point developers or self-hosted runners at it:

```bash
# On cache host (bounded 16-worker Channel pool, Bearer auth, SHA-256 verified, immutable CAS)
bloodrun cache serve --bind 0.0.0.0:8787 --cache-dir /var/cache/bloodrun-cas --token "$CAS_TOKEN"

# On any developer laptop or CI runner (hydrates remote hits + pushes new passes + backfills warm local hits)
bloodrun run .github/workflows/ci.yml -W 6 --cache \
  --remote-cache http://cache-host:8787 \
  --remote-token "$CAS_TOKEN"
```

### Drop Into Any Self-Hosted GitHub Actions Workflow

Keep your existing jobs in `.github/bloodrun-ci.yml` and dispatch them in one parallel shot from `.github/workflows/ci.yml`:

```yaml
jobs:
  ci:
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
      - run: bloodrun run .github/bloodrun-ci.yml -W 6 --cache --shard-tests auto
```

### Multi-Slot GitHub Self-Hosted Runner Agent

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `1.84 MiB` multi-slot binary:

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
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.8.0 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 12-module Pure-Blood `0.0.28` core (`yaml`, `expr`, `dag`, `cache`, `remote_cache`, `scope`, `accel`, `actions`, `runner`, `agent`), 5 slim C FFI shims, `PoolTasks` scheduling & fail-closed hardening
- **[SECURITY.md](SECURITY.md)** — Fail-closed security model (`O_NOFOLLOW`, `0600`/`0700`, `O_CLOEXEC`, isolated-only `0444` hardlinks, secret-in-delta & remote-blob secret scanning, constant-time Bearer auth, allowlisted `services.*.options`, SHA-256 toolchain verification, symlink confinement, namespaces)
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Build with Blood `0.0.28`, test (`42/42` integration + `13/13` Blood unit tests), and PR expectations
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
