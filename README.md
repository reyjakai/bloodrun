<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Native Blood + C23 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.6.0"><img src="https://img.shields.io/badge/release-v0.6.0-e11d48?style=flat-square" alt="v0.6.0"></a>
  <img src="https://img.shields.io/badge/binary-494%20KiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a native [Blood](https://github.com/blood-lang/blood) + C23 GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **494 KiB (Linux `x86_64`)** executable — **35.7×–43.4× smaller** and faster than `nektos/act`, `forgejo-runner`, `gitea-runner`, and GitHub's `.NET` `actions/runner` on every single benchmark.

- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc` and `libm`.)
- **Sub-file test-case sharding + per-file runtime-traced `node --test` caching (`--shard-tests auto|<N>`)** — slices large `node:test` files (`runner.test.js`, `native-parity.test.js`, `daemon-cli.test.js`) deterministically by FNV-1a test-name hashing across a unified work-stealing pool with automatic serial fallback & hook learning (`before`/`after`). Cuts 100% cold 6-job CI to **`57.69 s`** (**3.69×** vs GHA; **`71 s` live GitHub Actions E2E**) and a 48-test `runner.js` edit to **`26.65 s`** (**8.0×** vs GHA)!
- **Singleflight read-only hardlinked `npm ci` cache (`npm-ci-v2`)** — coalesces simultaneous cold `npm ci --ignore-scripts` calls across parallel jobs and restores `0444`/`0555` hardlinked `node_modules` in **`11–27 ms`** even on `ext4` (zero extra disk blocks, mutation-proof).
- **Intra-job speculative parallelism + deterministic `flock`-guarded workspaces** — automatically overlaps disjoint standalone builds (e.g. `driver/` build) with read-only `tsc --noEmit` in `packages/`, preserves file `mtime`s via `futimens` for incremental compilers, and persists `.tsbuildinfo` across runs (**3–4.7×** faster `tsc`: `4.2–6.4 s` → **`1.3–1.5 s`**).
- **Subtree-scoped content-addressed caching (`--cache`) + build-artifact blobs** — builds an in-memory Git tree index (`git ls-tree -r -z` + `git status -z`) so docs edits run full 6-job CI in **`87.7 ms`** (**2,428×**), Python edits in **`11.32 s`** (**18.8×**), and unchanged warm runs in **`10.6 ms`** (**20,094×** engine / **`11 s`** live GitHub Actions E2E)!
- **Real `action.yml` runtime (`composite`, `node16`/`node20`/`node24`, `docker` / `docker://`)** — executes local and remote marketplace actions (`owner/repo@ref`, fetched with `-c core.symlinks=false`), including live **`trufflesecurity/trufflehog`** with zero skipped checks!
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` `.NET actions/runner` installs with `N` concurrent slots in **one** `494 KiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol.

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.6.0 4-Way OSS Runner Showdown & Live GitHub Actions Benchmarks" width="100%">
</p>

### 4-Way Open-Source GitHub Actions Runner Showdown (Orthanc Linux `x86_64`)

Measured head-to-head on the exact same machine (Intel Core i7-4790K 4C/8T, `ext4`, Docker `29.9.2`), median of 5 runs (3 for Docker), with verified exit `0` and verified step outputs on every run:

| Benchmark | **`bloodrun v0.6.0`** | `gitea-runner v6.2.1` | `forgejo-runner v12.13.3` | `nektos/act v0.2.99` | `bloodrun` Speedup |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **Binary Size** | **`0.48 MiB`** (`494.4 KiB`) | `17.22 MiB` | `17.82 MiB` | `20.94 MiB` | **35.7×–43.4× smaller** |
| **Cold CLI (`--version`)** | **`0.69 ms`** | `5.00 ms` | `4.89 ms` | `5.05 ms` | **7.1×–7.3× faster** |
| **Workflow List (`list` / `-l`)** | **`0.69 ms`** | `5.68 ms` | `6.74 ms` | `240.54 ms` | **8.2×–348.6× faster** |
| **4-Job DAG Dry-Run (`--dry-run` / `-n`)** | **`4.53 ms`** | `21.06 ms` | `937.34 ms` | `349.19 ms` | **4.6×–206.9× faster** |
| **4-Job Parallel Host CI (Cold)** | **`157.40 ms`** | `224.68 ms` | `393.67 ms` | `331.40 ms` | **1.43×–2.50× faster** |
| **4-Job Parallel Host CI (Warm `--cache`)** | **`4.59 ms`** | `224.68 ms` | `393.67 ms` | `331.40 ms` | **48.9×–85.8× faster** |
| **Docker `alpine:latest` (Cold, pre-pulled)** | **`1,382.28 ms`** | `2,954.41 ms` | `2,588.50 ms` | `2,379.30 ms` | **1.72×–2.14× faster** |
| **Docker `alpine:latest` (Warm `--cache`)** | **`4.57 ms`** | `2,954.41 ms` | `2,588.50 ms` | `2,379.30 ms` | **520.6×–646.5× faster** |
| **Real `bloodwright` `repo-hygiene` (Cold)** | **`30.23 ms`** | `75.10 ms` | `139.87 ms` | `322.11 ms` | **2.48×–10.66× faster** |
| **Real `bloodwright` `repo-hygiene` (Warm)** | **`4.85 ms`** | `75.10 ms` | `139.87 ms` | `322.11 ms` | **15.5×–66.4× faster** |

### Live Production GitHub Actions Pipeline (`reyjakai/bloodwright`, 6 Linux Jobs)

Running **all 6 Linux jobs verbatim** (live `trufflesecurity/trufflehog` Docker scan, `repo-hygiene`, `javascript` 15 test files / 145 tests + Blood build + `tsc`, `python` 30 tests, `parity-eval` 19/19, `benchmark-smoke` 9/9) live on `orthanc-bloodwright`:

| Real-World Scenario | Vanilla GitHub Actions (`#52750524477`) | **`bloodrun v0.6.0`** | Speedup vs GHA | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Live GitHub Actions UI — Hot Run** (`#52824030313`) | `213 s` (`3m 33s`) | **`11 s` E2E** *(7 s job / **`9.1 ms`** engine)* | **19.4× E2E** / **23,407×** | ~10.99 s is GHA dispatch + `actions/checkout` |
| **Live GitHub Actions UI — 100% Cold** (`#52823685103`) | `213 s` (`3m 33s`) | **`71 s` E2E** *(67 s job / **`58.99 s`** engine)* | **3.00× E2E** / **3.61×** | Empty cache (`clear_cache=true`), sub-sharded `npm test` `38.6 s` |
| **Engine Warm (0 edits, 16/16 cached)** | `213.0 s` | **`10.6 ms`** | **20,094×** | 16/16 non-native steps `[cached]` |
| **Docs edit (`docs/ARCHITECTURE.md`)** | `213.0 s` | **`87.7 ms`** | **2,428×** | 14/16 cached; only `repo-hygiene` + TruffleHog ran |
| **Python edit (`python/bloodwright/__init__.py`)** | `213.0 s` | **`11.32 s`** | **18.8×** | 13/16 cached |
| **JS edit (`packages/bloodwright/runner.js`)** | `213.0 s` | **`26.65 s`** | **7.99×** | 12/15 test files cached; 3 affected files sub-sharded (`25.2 s`) |
| **JS edit (`packages/bloodwright/snapshot.js`)** | `213.0 s` | **`29.97 s`** | **7.11×** | 8/15 test files cached; 7 affected files sub-sharded (`28.6 s`) |
| **100% Cold Engine (`-W 6 --cache --shard-tests auto`)** | `213.0 s` | **`57.69 s`** | **3.69×** | `npm test` `37.1 s`, sibling `npm ci` `11–27 ms [cached]` |

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.6.0), or build from source with [Blood `0.0.26`](https://github.com/blood-lang/blood):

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

# Inspect or clear cache
bloodrun cache stats
bloodrun cache clear
```

### Explicit Step Cache Scopes (`BLOODRUN_CACHE_PATHS`)

```yaml
env:
  BLOODRUN_CACHE_PATHS: crates/core,Cargo.toml,Cargo.lock
```

### Multi-Slot GitHub Self-Hosted Runner Agent

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `494 KiB` multi-slot binary:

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

## Architecture

| Component | File | Purpose |
| :--- | :--- | :--- |
| Blood CLI Driver | [`src/main.blood`](src/main.blood) | Arg parsing (`--shard-tests auto\|N`, `--no-subshard`, `--no-smart-cache`), JSON dispatch & Blood unit tests |
| YAML 1.2 Parser | [`c/br_yaml.c`](c/br_yaml.c) | Depth-bounded block/flow YAML parser (`6.3 µs/workflow`) |
| Expression Engine | [`c/br_expr.c`](c/br_expr.c) | Full `${{ ... }}` parser/evaluator + `hashFiles()` (`0.85 µs/eval`) |
| Native Core Actions | [`c/br_actions.c`](c/br_actions.c) | Sub-ms `checkout`, `cache`, memoized `setup-node`/`setup-python`, artifacts |
| Action Runtime & `npm ci` Cache | [`c/br_action_rt.c`](c/br_action_rt.c) | Local/remote `action.yml` (`composite`, `node16/20/24`, `docker`/`docker://`) + singleflight read-only hardlinked `npm-ci-v2` cache |
| Incremental `tsc` & Test Accelerator | [`c/br_test_accel.c`](c/br_test_accel.c) | Portable `tsc --incremental`, per-file runtime-traced `node --test` caching, FNV-1a sub-file test sharding + hook auto-fallback & cold file-size LPT |
| Process Executor | [`c/br_exec.c`](c/br_exec.c) | Direct `node` `execvp`, `NODE_TEST_CONTEXT` isolation, `pipe2(O_CLOEXEC)` / `unshare` sandbox, runner commands & multiline secret masking |
| Step & Artifact Blob Cache | [`c/br_cache.c`](c/br_cache.c) | TOCTOU-free `O_NOFOLLOW` content-addressed artifact blobs (`0600`), `GITHUB_PATH` & env/output replay |
| Parallel DAG & Smart Scope Engine | [`c/br_engine.c`](c/br_engine.c) | Git tree index, subtree scope inference, intra-job speculative build+`tsc` overlap, deterministic `flock`-guarded workspaces & LPT scheduler |
| Fast OS Utilities | [`c/br_util.c`](c/br_util.c) | Linux `FICLONE` / `copy_file_range()` + `futimens` mtime preservation, symlink-confined paths & `O_NOFOLLOW` SHA-256 |
| Self-Hosted Agent | [`c/br_agent.c`](c/br_agent.c) | Multi-slot broker poller, `acquirejob`/timeline/logs/`completejob`, verified TLS (`libssl` / `WinHTTP`) |
