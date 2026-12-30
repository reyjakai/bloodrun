<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Pure-Blood 0.0.28 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.7.1"><img src="https://img.shields.io/badge/release-v0.7.1-e11d48?style=flat-square" alt="v0.7.1"></a>
  <img src="https://img.shields.io/badge/Pure%20Blood-64.1%25%20(Blood%200.0.28)-dc2626?style=flat-square" alt="64.1% Pure Blood 0.0.28">
  <img src="https://img.shields.io/badge/binary-1.62%20MiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/docs-Architecture-8b5cf6?style=flat-square" alt="Architecture"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-Fail--Closed-059669?style=flat-square" alt="Security"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a **Pure-[Blood `0.0.28`](https://github.com/blood-lang/blood)** GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **1.62 MiB (Linux `x86_64`)** executable — **10.6×–12.9× smaller** than **`wrkflw` (Rust)**, **`gitea-runner` (Go)**, **`forgejo-runner` (Go)**, and **`nektos/act` (Go)**, with **zero external runtime dependencies** (`libc` + `libm` only).

The core CI engine — YAML 1.2 arena parser, `${{ }}` expression evaluator, matrix & 3-color DFS DAG engine, `std.crypto.Sha256` content-addressed cache, Git subtree index, Vitest/ESLint/Prettier tool accelerators, `action.yml` runtime, `PoolTasks` parallel DAG scheduler, and multi-slot GitHub runner agent — is written in **9,441 lines of Pure Blood `0.0.28` across 11 modules (`64.1%` Pure Blood)**, leaving only 5 slim C OS/kernel/accelerator shims (`unshare` namespaces, `flock`/`copy_file_range`, Node test tracer, TLS).

- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc.so.6` and `libm.so.6`.)
- **Crushes real-world GitHub Actions pipelines verbatim** — `syntaqx/syntaqx.com` (Next.js 16 + **10,875 Vitest tests** + live Docker Compose Redis: **`5.65 s`** 1-file edit / **`18.1 ms`** warm vs **`60 s`** GHA), `reyjakai/bloodwright` (6 jobs, live TruffleHog + 145 JS + 30 Python tests: **`49.6 s`** cold / **`15.49 s`** edit / **`19.6 ms`** warm vs **`213 s`** GHA), `markedjs/marked` (4 parallel matrix jobs: **`36.7 s`** cold / **`29.9 s`** edit / **`22.8 ms`** warm vs **`55 s`** GHA), and `encode/httpx` (Python 3.12, 1,417 tests: **`6.0 ms`** warm).
- **Fail-closed downstream cache peek-ahead (`compose-ok`)** — simulates downstream steps read-only before running `docker compose up` and skips spinning up containers or replaying deferred local composite setups when every downstream step is already cached (`syntaqx.com` warm **`5.30 s` → `18.1 ms`**), with full fail-closed replay on any unexpected miss.
- **Pure-Blood Vitest `related` + Incremental ESLint & Prettier (`src/accel.blood`)** — runs `vitest related <changed_files> --run` (with automatic full-suite fallback on 0 matches, config edits, or deletions) and content-hashed `--cache-strategy content` for ESLint (`>= 8.15`) & Prettier (`>= 3`). Cuts `syntaqx.com` 1-file edit from **`51.3 s` → `5.65 s`** (**10.6×** vs `60 s` GHA: ESLint `1.72 s`, Prettier `1.21 s`, `tsc` `1.20 s`, Vitest `1.42 s`)!
- **Composite singleflight `npm ci` + isolated RO-hardlink `actions/cache` + `-W 1` workspace isolation** — coalesces parallel cold `npm ci` calls inside `action.yml` composites, restores `node_modules` via read-only POSIX hardlinks strictly inside isolated workspaces, and isolates `-W 1` / cached runs so stray test files never poison Run 2 (`httpx` **`92.1 s` → `6.0 ms`**).
- **Sub-file test-case sharding + per-file runtime-traced `node --test` caching (`--shard-tests auto|<N>`)** — deterministically slices large `node:test` files via FNV-1a test-name hashing across a unified work-stealing pool with automatic serial fallback & hook learning.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` `.NET actions/runner` installs with `N` concurrent `PoolTasks` slots in **one** `1.62 MiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol.

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.7.1 Real-World OSS Pipelines & Pure-Blood Engine Benchmarks" width="100%">
</p>

### 4 Real-World External & Production GitHub Actions Pipelines (`v0.7.1`, Orthanc Linux `x86_64`)

Measured on an Intel Core i7-4790K (4C/8T, `ext4`, Docker `29.9.2`) running upstream `.github/workflows/*.yml` verbatim against real GitHub Actions run times:

| Repository & Workflow | GHA Baseline | **`bloodrun v0.7.1` Cold** | **`bloodrun v0.7.1` 1-File Edit** | **`bloodrun v0.7.1` Warm (0 edits)** | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **`syntaqx/syntaqx.com`** *(Next.js 16 + 10,875 Vitest + Redis)* | `60 s`* *(43 s Lint / 23 s TC / 60 s Test)* | **`62.2 s`** *(3/3 PASS)* | **`5.65 s`** (**10.6×**) | **`18.1 ms`** (**3,315×**) | `lib/cn.ts` edit: Lint **`5.63 s`** (ESLint `1.72 s`, Prettier `1.21 s`), Typecheck **`2.74 s`** (`tsc` `1.20 s`), Test **`4.40 s`** (`vitest related` **`1.42 s`** vs `42.2 s` cold) |
| **`reyjakai/bloodwright`** *(6 jobs: TruffleHog + 145 JS + 30 Py + parity)* | `213.0 s` | **`49.6 s`** (**4.30×**) | **`15.49 s`** (**13.8×**) | **`19.6 ms`** (**10,867×**) | All-time cold record (`javascript` `49.6 s` with overlapped `blood build` + `tsc`); `snapshot.js` edit: `python` `0.2 ms`, `blood build` `0.0 ms`, `tsc` `1.44 s`, 9/15 test files cached + 6 sub-sharded (`13.97 s`) |
| **`markedjs/marked`** *(4 parallel matrix jobs + gated Release skip)* | `55.0 s` | **`36.7 s`** (**1.50×**) | **`29.91 s`** (**1.84×**) | **`22.8 ms`** (**2,412×**) | Singleflight `npm ci --allow-remote=all` restored 3 sibling jobs in `265–282 ms` cold & `0.8 ms` warm; `Lint ✨` accelerated `5.42 s` → **`1.24 s`** (**4.4×**) |
| **`encode/httpx`** *(Python 3.12 + 5×1,417 tests + 100% cov, `-W 1`)* | `70.0 s` | `165.6 s`† *(5× serial `-W 1`)* | **`22.63 s`** (**3.09×**) | **`6.0 ms`** (**11,667×**) | `-W 1` workspace isolation prevents stray `./test` files from polluting `repo_root` → Run 2 hits **`6.0 ms`** immediately |

<sub>*`syntaqx/syntaqx.com` GHA push baseline: CI/Lint `43 s`, CI/Typecheck `23 s`, CI/Test `60 s` (and `80 s` on slower GHA runs — `bloodrun`'s `5.65 s` edit is `10.6×–14.2×` faster). †`httpx` Cold ran all 5 Python matrix versions (`3.10..3.14`) serially under `-W 1` (`28.7–44.2 s` per version); 1-file edit measured on single-version edit.</sub>

### Pure-Blood `v0.7.1` Core Engine & 5-Way OSS Runner Comparison (Orthanc Linux `x86_64`)

Median of 5 runs on the same machine (`37/37` Linux integration tests + `13/13` Pure-Blood unit tests verified):

| Benchmark | **`bloodrun v0.7.1`** *(Pure Blood 0.0.28)* | `wrkflw v0.9.0` *(Rust)* | `gitea v6.2.1` *(Go)* | `forgejo v12.13` *(Go)* | `nektos/act v0.2.99` *(Go)* | `bloodrun` Advantage |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Binary Size (Linux `x86_64`)** | **`1.62 MiB`** (`1,654 KiB`) | `19.42 MiB` | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` | **10.6×–12.9× smaller** |
| **Cold CLI (`--version`)** | **`2.25 ms`** | `2.50 ms` | `5.00 ms` | `4.89 ms` | `5.05 ms` | **1.11×–2.24× faster** |
| **DAG Dry-Run / Plan** | **`7.67 ms`** *(7 jobs)* | `29.60 ms` *(4 jobs)* | `21.06 ms` *(4 jobs)* | `937.34 ms` *(4 jobs)* | `349.19 ms` *(4 jobs)* | **2.7×–122× faster** |
| **Parallel Host DAG (Cold)** | **`12.36 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **17.1×–31.9× faster** |
| **Parallel Host DAG (Warm)** | **`8.17 ms`** *(7 jobs)* | `211.30 ms` *(4 jobs)* | `224.68 ms` *(4 jobs)* | `393.67 ms` *(4 jobs)* | `331.40 ms` *(4 jobs)* | **25.9×–48.2× faster** |
| **Self-Hosted Agent (6 Jobs E2E)** | **`18.85 ms`** | n/a | n/a | n/a | n/a | `PoolTasks` multi-slot |
| **Pure-Blood YAML Parse (`2000×`)** | **`6.21 µs/op`** | — | — | — | — | Arena AST in `yaml.blood` |
| **Pure-Blood `${{ }}` Eval (`10000×`)** | **`1.67 µs/op`** | — | — | — | — | Native evaluator in `expr.blood` |

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` (or `bloodrun.exe`) from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.7.1), or build from source with [Blood `0.0.28`](https://github.com/blood-lang/blood):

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
# compose peek-ahead, incremental tsc/ESLint/Prettier, Vitest related & sub-file node --test sharding
bloodrun run .github/workflows/ci.yml -W 6 --cache --shard-tests auto

# Disable sub-file sharding (file-level shards only) or disable smart/subtree acceleration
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

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `1.62 MiB` multi-slot binary:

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
  <img src="docs/assets/architecture.png" alt="Bloodrun v0.7.1 Pure-Blood Architecture" width="100%">
</p>

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 11-module Pure-Blood `0.0.28` core (`yaml`, `expr`, `dag`, `cache`, `scope`, `accel`, `actions`, `runner`, `agent`), 5 slim C FFI shims, `PoolTasks` scheduling & fail-closed hardening
- **[SECURITY.md](SECURITY.md)** — Fail-closed security model (`O_NOFOLLOW`, `0600`/`0700`, `O_CLOEXEC`, isolated-only `0444` hardlinks, secret-in-delta cache guard, symlink confinement, namespaces)
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Build with Blood `0.0.28`, test (`37/37` integration + `13/13` Blood unit tests), and PR expectations
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — `Don't suck.`
