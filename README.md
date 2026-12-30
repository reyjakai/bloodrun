<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Pure-Blood 0.0.28 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.7.0"><img src="https://img.shields.io/badge/release-v0.7.0-e11d48?style=flat-square" alt="v0.7.0"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-61.1%25%20(Blood%200.0.28)-dc2626?style=flat-square" alt="61.1% Pure Blood 0.0.28">
  <img src="https://img.shields.io/badge/binary-1.54%20MiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/docs-Architecture-8b5cf6?style=flat-square" alt="Architecture"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-Fail--Closed-059669?style=flat-square" alt="Security"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a **Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood)** GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **1.54 MiB (Linux `x86_64`)** executable — **11.2×–13.6× smaller** than **`wrkflw` (Rust)**, **`gitea-runner` (Go)**, **`forgejo-runner` (Go)**, and **`nektos/act` (Go)**, with **zero external runtime dependencies** (`libc` + `libm` only).

In **`v0.7.0`**, the entire core CI engine — YAML 1.2 arena parser, `${{ }}` expression evaluator, matrix & 3-color DFS DAG engine, `std.crypto.Sha256` content-addressed cache, Git subtree index, `action.yml` runtime, `PoolTasks` parallel DAG scheduler, and multi-slot GitHub runner agent — was rewritten in **8,296 lines of Pure Blood `0.0.28` across 10 modules (`61.1%` Pure Blood)**, deleting 7 obsolete C files and leaving only slim OS/kernel/accelerator shims (`unshare` namespaces, `flock`/`copy_file_range`, Node test tracer, TLS).

- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc.so.6` and `libm.so.6`.)
- **Proven on 4 real-world GitHub Actions pipelines verbatim** — `reyjakai/bloodwright` (6 jobs, live TruffleHog + 145 JS + 30 Python tests), `syntaqx/syntaqx.com` (Next.js 16 + **10,875 Vitest tests** + live Docker Compose Redis), `markedjs/marked` (4 parallel matrix jobs + `npm ci --allow-remote=all`), and `encode/httpx` (Python 3.12, 1,417 tests, 100% coverage).
- **Per-key singleflight `actions/cache` + all-flags lockfile `npm ci` cache** — eliminates multi-GB parallel write storms (`syntaqx.com` cold cut from `145 s` 2/3 to **`81.2 s` 3/3**) and restores sibling `npm ci` matrix jobs (`marked`) in **`331–386 ms` cold** and **`0.8 ms` warm**.
- **Sub-file test-case sharding + per-file runtime-traced `node --test` caching (`--shard-tests auto|<N>`)** — deterministically slices large `node:test` files via FNV-1a test-name hashing across a unified work-stealing pool with automatic serial fallback & hook learning. Cuts a `bloodwright` `snapshot.js` edit across 6 jobs to **`14.67 s`** (**14.5×** vs `213 s` GHA)!
- **Intra-job speculative parallelism + deterministic `flock`-guarded workspaces** — overlaps disjoint standalone builds with read-only `tsc --noEmit` via Blood `scope { fork { ... } }`, preserves source `mtime`s via `futimens`, and persists incremental `.tsbuildinfo` across runs (`tsc` in **`1.1–1.4 s`**).
- **Real `action.yml` runtime (`composite`, `./` & `$/` local actions, `node16`/`node20`/`node24` with `STATE_*`, `docker` / `docker://`)** — executes local and remote marketplace actions (`owner/repo@ref`, cloned with `-c core.symlinks=false`), including live **`trufflesecurity/trufflehog`**.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` `.NET actions/runner` installs with `N` concurrent `PoolTasks` slots in **one** `1.54 MiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol.

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.7.0 Real-World OSS Pipelines & Pure-Blood Engine Benchmarks" width="100%">
</p>

### 4 Real-World External & Production GitHub Actions Pipelines (`v0.7.0`, Orthanc Linux `x86_64`)

Measured on an Intel Core i7-4790K (4C/8T, `ext4`, Docker `29.9.2`) running upstream `.github/workflows/*.yml` verbatim against real GitHub Actions run times:

| Repository & Workflow | GHA Baseline | **`bloodrun v0.7.0` Cold** | **`bloodrun v0.7.0` 1-File Edit** | **`bloodrun v0.7.0` Warm (0 edits)** | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`reyjakai/bloodwright`** *(6 jobs: TruffleHog + 145 JS + 30 Py + parity)* | `213.0 s` | **`77.7 s`** *(2.74×)* | **`14.67 s`** (**14.5×**) | **`39.0 ms`** (**5,462×**) | `snapshot.js` edit: `python` `0.3 ms`, `blood build` `0.0 ms`, incr `tsc` `1.36 s`, 9/15 test files cached + 6 sub-sharded (`13.2 s`) |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Docker Compose Redis)* | `80.0 s` | **`81.2 s`** *(3/3 PASS)* | **`51.28 s`** (**1.56×**) | **`5.30 s`** *(15.1×)\** | Per-key singleflight `actions/cache` fixed `145 s` write storm; `lib/cn.ts` edit runs all 10,875 tests (`typecheck` `1.1 s`) |
| **`markedjs/marked`** *(4 parallel matrix jobs + gated Release skip)* | `55.0 s` | **`37.6 s`** (**1.46×**) | **`30.61 s`** (**1.80×**) | **`17.3 ms`** (**3,179×**) | All-flags `npm ci --allow-remote=all` restored 3 sibling jobs in `331–386 ms` cold & `0.8 ms` warm (`src/defaults.ts` edit) |
| **`encode/httpx`** *(Python 3.12 + 1,417 tests + 100% coverage)* | `70.0 s` | **`67.8 s`** *(1.03×)* | **`22.63 s`** (**3.09×**) | **`4.7 ms`** (**14,894×**) | `.coverage` & `site/` ignored in Git scope → 5/5 jobs hit steady-state cache cleanly |

<sub>*In `syntaqx/syntaqx.com` warm runs, `lint` (`0.2 ms`), `typecheck` (`0.2 ms`), and `npm test` (`0.1 ms`) all hit cache; the `docker compose up` Redis connectivity check is intentionally never step-cached (`~1.1 s` live container check).</sub>

### Pure-Blood `v0.7.0` Core Engine & 5-Way OSS Runner Comparison (Orthanc Linux `x86_64`)

Median of 5 runs on the same machine (`32/32` Linux integration tests + `12/12` Pure-Blood unit tests verified):

| Benchmark | **`bloodrun v0.7.0`** *(Pure Blood 0.0.28)* | `wrkflw v0.9.0` *(Rust)* | `gitea v6.2.1` *(Go)* | `forgejo v12.13` *(Go)* | `nektos/act v0.2.99` *(Go)* | `bloodrun` Advantage |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Binary Size (Linux `x86_64`)** | **`1.54 MiB`** (`1,574 KiB`) | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` | **11.2×–13.6× smaller** |
| **Cold CLI (`--version`)** | **`1.68 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` | **1.49×–3.01× faster** |
| **DAG Dry-Run / Plan** | **`7.73 ms`** *(7 jobs)* | `29.60 ms` *(4 jobs)* | `21.06 ms` *(4 jobs)* | `937.34 ms` *(4 jobs)* | `349.19 ms` *(4 jobs)* | **2.7×–121× faster** |
| **Parallel Host DAG (Cold)** | **`10.99 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **19.2×–35.8× faster** |
| **Parallel Host DAG (Warm)** | **`8.29 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **25.5×–47.5× faster** |
| **Self-Hosted Agent (6 Jobs E2E)** | **`18.92 ms`** | n/a | n/a | n/a | n/a | `PoolTasks` multi-slot |
| **Pure-Blood YAML Parse (`2000×`)** | **`6.70 µs/op`** *(Win `4.08 µs`)* | — | — | — | — | Arena AST in `yaml.blood` |
| **Pure-Blood `${{ }}` Eval (`10000×`)** | **`1.74 µs/op`** *(Win `1.08 µs`)* | — | — | — | — | Native evaluator in `expr.blood` |

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` (or `bloodrun.exe`) from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.7.0), or build from source with [Blood `0.0.28`](https://github.com/blood-lang/blood):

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
# incremental tsc, per-file runtime-traced caching & sub-file test sharding
bloodrun run .github/workflows/ci.yml -W 6 --cache --shard-tests auto

# Disable sub-file sharding (file-level shards only) or disable subtree scope inference
bloodrun run .github/workflows/ci.yml -W 6 --cache --shard-tests 4 --no-subshard
bloodrun run .github/workflows/ci.yml -W 6 --cache --no-smart-cache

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

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `1.54 MiB` multi-slot binary:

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
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.7.0 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 10-module Pure-Blood `0.0.28` core (`yaml`, `expr`, `dag`, `cache`, `scope`, `actions`, `runner`, `agent`), 5 slim C FFI shims, `PoolTasks` scheduling & fail-closed hardening
- **[SECURITY.md](SECURITY.md)** — Fail-closed security model (`O_NOFOLLOW`, `0600`/`0700`, `O_CLOEXEC`, `0444` hardlinks, secret-in-delta cache guard, symlink confinement, namespaces)
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Build with Blood `0.0.28`, test (`32/32` integration + `12/12` Blood unit tests), and PR expectations
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
