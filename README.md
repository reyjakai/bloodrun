<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Native Blood + C23 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.5.0"><img src="https://img.shields.io/badge/release-v0.5.0-e11d48?style=flat-square" alt="v0.5.0"></a>
  <img src="https://img.shields.io/badge/binary-474%20KiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a native [Blood](https://github.com/blood-lang/blood) + C23 GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **474 KiB (Linux `x86_64`)** executable.

- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc` and `libm`.)
- **Per-file runtime-traced `node --test` caching + `--shard-tests N` parallel LPT sharding** — traces exact ESM (`module.registerHooks`), CJS, `fs` (including negative `ENOENT` lookups & directory listings), and `child_process` dependencies per test file with automatic serial retry on parallel flakes. Cuts a JS module edit (`session.js`) across a 6-job CI pipeline from **`213 s` (GitHub Actions) / `105 s` (v0.4.0) → `16.22 s`** (**13.1× faster than GHA**), a 48-test `runner.js` edit to **`42.0 s`** (**5.07×**), and **100% cold 6-job CI** to **`~67–74 s`** (**~3× faster cold**)!
- **Portable incremental TypeScript (`tsc --noEmit --incremental`)** — persists `.tsbuildinfo` inside the cache and copies it into each isolated workspace under a unique relative filename, cutting repeated `tsc` runs **3–4.7×** (`4.2–6.4 s` → **`1.3–1.5 s`**) across every job!
- **Subtree-scoped content-addressed caching (`--cache`, opt-out `--no-smart-cache`)** — builds an in-memory Git tree index (`git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall`) so editing `docs/` runs full 6-job CI in **`87.7 ms`** (**2,428× faster** than GHA), editing `python/` runs in **`11.32 s`** (**18.8× faster**), and unchanged warm runs finish in **`14.4 ms`** (**14,792× faster**)!
- **Automatic build-artifact blob caching (`<cache>/blobs/<sha256>`)** — captures compiled binaries/outputs in a single TOCTOU-free `O_RDONLY | O_NOFOLLOW` pass (`0600`) and restores them via Linux **`FICLONE` / `copy_file_range()`** in **`0.08 ms`** (turns a `10.2 s` native compiler build into an instant cache hit on JS edits!).
- **Real `action.yml` runtime (`composite`, `node16`/`node20`/`node24`, `docker` / `docker://`)** — executes local and remote GitHub marketplace actions (`owner/repo@ref`, fetched with `-c core.symlinks=false`), including live **`trufflesecurity/trufflehog`** (`54 ms` incremental) with zero skipped actions!
- **Lockfile-keyed `npm ci --ignore-scripts` cache + `GITHUB_PATH` cache replay** — defers `node_modules` restoration on unchanged runs while materializing full `node_modules` (preserving POSIX `.bin/*` symlinks) in `<1 ms` deferred / zero-copy transfer on edits.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` .NET `actions/runner` installs with `N` concurrent runner slots inside **one** `474 KiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol (with verified TLS peer + hostname checking).

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.5.0 Live 7-Scenario Production CI & Head-to-Head Benchmarks" width="100%">
</p>

### Live 7-Scenario Production Pipeline (`reyjakai/bloodwright` `.github/workflows/ci.yml` on Orthanc)

Measured live on Orthanc (`Linux 6.8 x86_64`, Intel Core i7-4790K, Docker Engine `29.9.2`) running **ALL 6 Linux CI jobs end-to-end with zero skipped actions** (`secret-scan` running **live `trufflesecurity/trufflehog`**, `repo-hygiene`, `javascript` 15 test files / 145 tests + native Blood build + `tsc`, `python` 30 tests, `parity-eval` 19/19, `benchmark-smoke` 9/9; `windows-daemon` skipped on Linux):

| Real-World Developer Scenario | GitHub Actions (`.NET`) | `bloodrun v0.5.0` (`-W 6 --cache --shard-tests 4`) | Speedup vs GHA | What Hit Cache & What Ran |
| :--- | ---: | ---: | ---: | :--- |
| **Warm re-run (0 edits)** | `213.0 s` (`3m 33s`) | **`14.4 ms`** (`0.014 s`) | **14,792×** | **16/16** steps cached incl. TruffleHog |
| **Docs edit (`docs/ARCHITECTURE.md`)** | `213.0 s` (`3m 33s`) | **`87.7 ms`** (`0.088 s`) | **2,428×** | **14/16** cached; ONLY `repo-hygiene` (`24.6 ms`) + live TruffleHog (`51.2 ms`) ran |
| **Python edit (`python/bloodwright/__init__.py`)** | `213.0 s` (`3m 33s`) | **`11.32 s`** | **18.8×** | **13/16** cached (`javascript`, `parity-eval`, `benchmark-smoke`, `repo-hygiene` all `<10 ms`) |
| **JS edit (`packages/bloodwright/session.js`)** | `213.0 s` (`3m 33s`) | **`16.22 s`** | **13.1×** | **9/15** test files cached (`npm test`: `100.6 s` → **`14.66 s`**!), 3/3 `tsc` **`1.35–1.50 s`**, `blood build` **`0.0 ms`** |
| **JS edit (`packages/bloodwright/runner.js`)** | `213.0 s` (`3m 33s`) | **`42.00 s`** | **5.07×** | **12/15** test files cached (ran only 3 affected files incl. 48-test `runner.test.js`), 3/3 `tsc` **`1.35–1.53 s`** |
| **JS edit (`packages/bloodwright/snapshot.js`)** | `213.0 s` (`3m 33s`) | **`44.98 s`** | **4.74×** | **8/15** test files cached, 3/3 `tsc` **`1.35–1.47 s`**, `python` + `repo-hygiene` + `blood build` + 3/3 `npm ci` cached |
| **100% Cold full 6-job CI (`--shard-tests 4`)** | `213.0 s` (`3m 33s`) | **`73.84 s`** (`67–74 s`) | **2.88×–3.18×** | All 15 test files sharded across 4 workers (`npm test`: `100.1 s` → **`49.5 s`**) + live TruffleHog |

### Head-to-Head on Linux `x86_64` (`bloodrun v0.5.0` vs Official `nektos/act v0.2.99` & `.NET actions/runner`)

Measured on Orthanc over **5 runs** on an identical 7-job CI workflow (`secret-scan`, `hygiene`, `lint-ts`, `test-py`, 2-way `build-matrix`, and fan-in `release-check`).

| Workload (5 runs, median) | `bloodrun v0.5.0` | Baseline (`act v0.2.99` / GHA) | Speedup | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Cold CLI (`--version`)** | **`1.41 ms`** | `6.13 ms` (`act`) / `~1,200 ms` (GHA) | **4.3× / 851×** | `~2.1 MiB` vs `16.1 MiB` RSS |
| **7-Job Dry-Run (`--dry-run` vs `-n`)** | **`1.70 ms`** | `2,243.55 ms` (`act v0.2.99`) | **1,320×** | `6.57 µs` YAML parse, `0.86 µs` expr eval (**1.16M evals/s**) |
| **Live 7-Job Execution (Cold, isolated workspaces)** | **`12.30 ms`** | `5,784.75 ms` (warm `act`) / `~52 s` (GHA*) | **470× / 4,228×** | Auto isolated per-job workspaces |
| **Live 7-Job Execution (`--cache` warm)** | **`9.04 ms`** | `5,784.75 ms` (warm `act`) / `~52 s` (GHA*) | **640× / 5,752×** | vs `40,000 ms` cold-toolcache `act` (**4,425×**) |
| **Self-Hosted Agent: 6 Concurrent Jobs E2E** | **`14.40 ms`** | `~52,000 ms` (6-job GHA overhead*) | **3,611×** | 6 concurrent slots in ONE `474 KiB` process |

### Binary & Disk Footprint (Measured on Orthanc)

| Tool | Exact Disk Size | Ratio vs `bloodrun` |
| :--- | ---: | ---: |
| **`bloodrun v0.5.0` (Linux `x86_64`)** | **`474.4 KiB`** (`485,768` B) | **`1.0×`** |
| `nektos/act v0.2.99` (binary only) | `20.94 MiB` (`21,954,722` B) | `45.2×` |
| Official GitHub `.NET actions/runner` (`bin` + `externals`) | `402.1 MiB` (`421,596,808` B) | `867.9×` |
| `nektos/act` + `catthehacker/ubuntu:act-latest` image | `~2.23 GiB` (`2.37 GB` Docker disk) | `~4,925×` |

> **Honest methodology notes:**
> - `bloodrun` executes host jobs natively in isolated workspaces (Docker used only for `using: docker` / `docker://` actions like TruffleHog), whereas `act` boots Ubuntu Docker containers for every job.
> - \*`~52,000 ms` is the real measured setup + checkout + setup-node + teardown overhead (excluding user tests) of 6 jobs queued serially on Orthanc's single official `.NET actions/runner` instance (run `#52750524477`).

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.5.0), or build from source with [Blood `0.0.26`](https://github.com/blood-lang/blood):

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

# Run all jobs in parallel with subtree caching, artifact blobs, lockfile npm ci cache,
# incremental tsc, per-file runtime-traced node --test caching & 4-way test sharding
bloodrun run .github/workflows/ci.yml -W 6 --cache --shard-tests 4

# Override smart subtree scoping (hash full repo on every step)
bloodrun run .github/workflows/ci.yml -W 6 --cache --no-smart-cache

# Run a single job (automatically runs its `needs:` dependencies first)
bloodrun run .github/workflows/ci.yml -j build -s API_TOKEN=supersecret

# Enable fail-closed Linux namespace isolation
bloodrun run .github/workflows/ci.yml --sandbox

# Inspect or clear step/artifact/test/tsbuild/action/npm-ci cache
bloodrun cache stats
bloodrun cache clear
```

### Explicit Step Cache Scopes (`BLOODRUN_CACHE_PATHS`)

For custom build scripts, you can explicitly declare a step or job's watched paths via `env`:

```yaml
env:
  BLOODRUN_CACHE_PATHS: crates/core,Cargo.toml,Cargo.lock
```

### Multi-Slot GitHub Self-Hosted Runner Agent

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `474 KiB` multi-slot binary:

```bash
# 1. Register against a GitHub repo or org (writes 0600 .bloodrun-agent.json)
bloodrun agent config \
  --url https://github.com/owner/repo \
  --token <REGISTRATION_TOKEN> \
  --name my-fast-runner \
  --labels self-hosted,linux,bloodrun

# 2. Run 6 concurrent job slots inside ONE process (~2.5 MiB RSS)
bloodrun agent run --slots 6 --cache

# 3. Check status or remove local config
bloodrun agent status
bloodrun agent remove
```

---

## Architecture

| Component | File | Purpose |
| :--- | :--- | :--- |
| Blood CLI Driver | [`src/main.blood`](src/main.blood) | Arg parsing (`--shard-tests`, `--no-smart-cache`), JSON dispatch & Blood unit tests |
| YAML 1.2 Parser | [`c/br_yaml.c`](c/br_yaml.c) | Depth-bounded block/flow YAML parser (`6.6 µs/workflow`) |
| Expression Engine | [`c/br_expr.c`](c/br_expr.c) | Full `${{ ... }}` parser/evaluator + `hashFiles()` (`0.86 µs/eval`) |
| Native Core Actions | [`c/br_actions.c`](c/br_actions.c) | Sub-ms `checkout`, `cache`, memoized `setup-node`/`setup-python`, artifacts |
| Action Runtime & `npm ci` Cache | [`c/br_action_rt.c`](c/br_action_rt.c) | Local/remote `action.yml` (`composite`, `node16/20/24`, `docker`/`docker://`) + lockfile-keyed `npm ci --ignore-scripts` cache |
| Incremental `tsc` & Test Accelerator | [`c/br_test_accel.c`](c/br_test_accel.c) | Portable `tsc --incremental`, per-file runtime-traced `node --test` caching (`module.registerHooks` + `syncBuiltinESMExports`), & `--shard-tests` LPT worker pool |
| Process Executor | [`c/br_exec.c`](c/br_exec.c) | Direct `node` `execvp`, `NODE_TEST_CONTEXT` isolation, `pipe2(O_CLOEXEC)` / `unshare` sandbox, runner commands & multiline secret masking |
| Step & Artifact Blob Cache | [`c/br_cache.c`](c/br_cache.c) | TOCTOU-free `O_NOFOLLOW` content-addressed artifact blobs (`0600`), `GITHUB_PATH` & env/output replay |
| Parallel DAG & Smart Scope Engine | [`c/br_engine.c`](c/br_engine.c) | Git tree index (`ls-tree` + `status -z`), subtree scope inference, pre/post artifact diffing, isolated workspaces & LPT critical-path scheduler |
| Fast OS Utilities | [`c/br_util.c`](c/br_util.c) | Linux `FICLONE` reflink + `copy_file_range()` zero-copy transfers, symlink-confined path resolution & `O_NOFOLLOW` SHA-256 |
| Self-Hosted Agent | [`c/br_agent.c`](c/br_agent.c) | Multi-slot broker poller, `acquirejob`/timeline/logs/`completejob`, verified TLS (`libssl` / `WinHTTP`) |

---

## Security Model

- **Path confinement & symlink safety:** All workspace-relative paths (`working-directory`, `actions/*`, local actions, restored artifacts, test globs) reject absolute paths, `..` traversal, control chars, and both live and dangling symlink escapes (`lstat` + `realpath` + `O_NOFOLLOW` + `unlink` before `O_CREAT|O_EXCL`); remote action clones enforce `-c core.symlinks=false`.
- **Safe test & `tsc` acceleration:** Strict allowlists on `node --test` flags, `tsc --noEmit` tokens, and expanded test filenames prevent shell injection; runtime dep logs are read with `O_NOFOLLOW` and bounded at 4 MiB / 16k entries; negative (`ENOENT`) lookups are tracked as `'M'` deps so newly created files always invalidate cache; untraced shell spawns abort per-file caching cleanly.
- **TOCTOU-free private cache:** Artifact blobs are hashed and written in a single `O_RDONLY | O_NOFOLLOW` pass to `0600` temp files before atomic publish; step and test cache JSON files use `0600` permissions; steps emitting dynamic `::add-mask::` secrets or ephemeral workspace paths are never cached.
- **Verified TLS & fail-closed `--sandbox`:** Linux dynamically loads `libssl.so.3`/`libssl.so.1.1` with mandatory `SSL_VERIFY_PEER` + `SSL_set1_host` + `X509_V_OK`; `--sandbox` fails closed if `unshare(CLONE_NEWUSER | CLONE_NEWUTS)` is denied.

---

## Testing & Reproducing Benchmarks

```bash
# Blood unit tests + 24 end-to-end integration, Tier 3/4 cache, sharding, incremental tsc & security tests
blood test
node --test tests/run_tests.mjs

# Reproducible benchmark suite
node benchmarks/bench.mjs
```

## License

[MIT](LICENSE) — Code of Conduct: [Don't suck.](CODE_OF_CONDUCT.md)
