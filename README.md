<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Native Blood + C23 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.4.0"><img src="https://img.shields.io/badge/release-v0.4.0-e11d48?style=flat-square" alt="v0.4.0"></a>
  <img src="https://img.shields.io/badge/binary-446%20KiB%20Linux%20x86__64-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a native [Blood](https://github.com/blood-lang/blood) + C23 GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **446 KiB (Linux `x86_64`)** executable.

- **Zero .NET runtime. Zero Docker daemon required for native jobs.** (`ldd` on Linux links only `libc` and `libm`.)
- **Subtree-scoped content-addressed caching (`--cache`, opt-out `--no-smart-cache`)** — builds an in-memory Git tree index (`git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall`) so editing `docs/` skips JS/Python/build jobs (**`87.7 ms`** full 6-job CI — **2,428× faster** than GitHub Actions), editing `python/` skips JS/eval/bench jobs (**`11.3 s`** — **18.8× faster**), and unchanged warm runs finish in **`13.8 ms`** (**15,412× faster**)!
- **Automatic content-addressed build-artifact blob caching (`<cache>/blobs/<sha256>`)** — snapshots `working-directory` before/after build steps, stores produced binaries/artifacts once by SHA-256 (with POSIX executable mode preserved), and restores them via Linux **`FICLONE` / `copy_file_range()`** in **`0.08 ms`** (turns a `10.2 s` native compiler build into an instant cache hit on JS edits!).
- **Real `action.yml` runtime (`composite`, `node16`/`node20`/`node24`, `docker` / `docker://`)** — executes local (`./.github/actions/...`) and remote GitHub marketplace actions (`owner/repo@ref`, fetched with `-c core.symlinks=false`), including live **`trufflesecurity/trufflehog`** with zero skipped actions!
- **Lockfile-keyed `npm ci --ignore-scripts` cache + `GITHUB_PATH` cache replay** — defers `node_modules` restoration on unchanged runs while materializing full `node_modules` (preserving POSIX `.bin/*` symlinks) in `<1 ms` deferred / zero-copy transfer on edits, and replays `GITHUB_PATH` mutations across cached steps.
- **Parallel DAG scheduler (`--workers N`) with Critical-Path-First (LPT) scheduling & isolated per-job workspaces** — schedules the longest critical-path jobs first using historical timings (`job-timings.json`) while hardlinking immutable `.git/objects` and isolating writable files.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` .NET `actions/runner` installs with `N` concurrent runner slots inside **one** `446 KiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol (with verified TLS peer + hostname checking).

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.4.0 Real 5-Scenario Production CI & Head-to-Head Benchmarks" width="100%">
</p>

### Live 5-Scenario Production Pipeline (`reyjakai/bloodwright` `.github/workflows/ci.yml` on Orthanc)

Measured live on Orthanc (`Linux 6.8 x86_64`, Intel Core i7-4790K, Docker Engine `29.9.2`) running **ALL 6 Linux CI jobs end-to-end with zero skipped actions** (`secret-scan` running **live `trufflesecurity/trufflehog`**, `repo-hygiene`, `javascript` 145 tests + native Blood build + `tsc`, `python` 30 tests, `parity-eval` 19/19, `benchmark-smoke` 9/9; `windows-daemon` skipped on Linux):

| Real-World Developer Scenario | Official GitHub Actions (`.NET actions/runner`) | `bloodrun v0.4.0` (`-W 6 --cache`) | Speedup vs GHA | Cached Steps & What Actually Ran |
| :--- | ---: | ---: | ---: | :--- |
| **Warm re-run (0 edits, 3-run median)** | `213.0 s` (`3m 33s`) | **`13.82 ms`** (`0.014 s`) | **15,412×** | **16/16** cached incl. live TruffleHog (`12.53`–`16.29 ms`) |
| **Docs edit (`docs/ARCHITECTURE.md`)** | `213.0 s` (`3m 33s`) | **`87.74 ms`** (`0.088 s`) | **2,428×** | **14/16** cached; ONLY `repo-hygiene` (`24.6 ms`) + live TruffleHog (`51.2 ms`) ran! |
| **Python edit (`python/bloodwright/__init__.py`)** | `213.0 s` (`3m 33s`) | **`11.32 s`** (`11,324 ms`) | **18.8×** | **13/16** cached (`javascript`, `parity-eval`, `benchmark-smoke`, `repo-hygiene` all `<10 ms`; `python` `GITHUB_PATH` replayed!) |
| **JS edit (`packages/bloodwright/runner.js`)** | `213.0 s` (`3m 33s`) | **`105.12 s`** (`105,124 ms`) | **2.03×** | **9/16** cached: `python` (`0.38 ms`), `repo-hygiene` (`0.13 ms`), **3/3 `npm ci`** (`0.06–0.09 ms`), **`blood build` `10.2 s` → `0.08 ms` artifact restored!**, `playwright install` (`0.06 ms`), live TruffleHog (`58.3 ms`) |
| **Cold full 6-job CI (incl. live TruffleHog)** | `213.0 s` (`3m 33s`) | **`123.75 s`** (`123,753 ms`) | **1.72×** | `0/16` cached — all 6 jobs pass **without** `--allow-unsupported-actions` |

### Head-to-Head on Linux `x86_64` (`bloodrun v0.4.0` vs Official `nektos/act v0.2.99` & `.NET actions/runner`)

Measured on Orthanc over **5 runs** on an identical 7-job CI workflow (`secret-scan`, `hygiene`, `lint-ts`, `test-py`, 2-way `build-matrix`, and fan-in `release-check` using `actions/checkout@v4`, `actions/setup-node@v4`, `actions/setup-python@v5`).

| Workload (5 runs, median) | `bloodrun v0.4.0` | Baseline (`act v0.2.99` / GHA) | Speedup | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Cold CLI (`--version`)** | **`1.36 ms`** | `6.13 ms` (`act`) / `~1,200 ms` (GHA) | **4.5× / 882×** | `~2.1 MiB` vs `16.1 MiB` RSS |
| **7-Job Dry-Run (`--dry-run` vs `-n`)** | **`1.70 ms`** | `2,243.55 ms` (`act v0.2.99`) | **1,320×** | `6.31 µs` YAML parse, `0.88 µs` expr eval (**1.14M evals/s**) |
| **Live 7-Job Execution (Cold, isolated workspaces)** | **`12.47 ms`** | `5,784.75 ms` (warm `act`) / `~52 s` (GHA*) | **464× / 4,170×** | Auto isolated per-job workspaces |
| **Live 7-Job Execution (`--cache` warm)** | **`8.67 ms`** | `5,784.75 ms` (warm `act`) / `~52 s` (GHA*) | **667× / 5,998×** | vs `40,000 ms` cold-toolcache `act` (**4,614×**) |
| **Self-Hosted Agent: 6 Concurrent Jobs E2E** | **`13.77 ms`** | `~52,000 ms` (6-job GHA overhead*) | **3,776×** | 6 concurrent slots in ONE `446 KiB` process |

### Binary & Disk Footprint (Measured on Orthanc)

| Tool | Exact Disk Size | Ratio vs `bloodrun` |
| :--- | ---: | ---: |
| **`bloodrun v0.4.0` (Linux `x86_64`)** | **`446.4 KiB`** (`457,096` B) | **`1.0×`** |
| `nektos/act v0.2.99` (binary only) | `20.94 MiB` (`21,954,722` B) | `48.0×` |
| Official GitHub `.NET actions/runner` (`bin` + `externals`) | `402.1 MiB` (`421,596,808` B) | `922.3×` |
| `nektos/act` + `catthehacker/ubuntu:act-latest` image | `~2.23 GiB` (`2.37 GB` Docker disk) | `~5,235×` |

> **Honest methodology notes:**
> - `bloodrun` executes host jobs natively in isolated workspaces (Docker used only for `using: docker` / `docker://` actions like TruffleHog), whereas `act` boots Ubuntu Docker containers for every job.
> - \*`~52,000 ms` is the real measured setup + checkout + setup-node + teardown overhead (excluding user tests) of 6 jobs queued serially on Orthanc's single official `.NET actions/runner` instance (run `#52750524477`).

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.4.0), or build from source with [Blood `0.0.26`](https://github.com/blood-lang/blood):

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

# Run all jobs in parallel with subtree-scoped caching, artifact blobs,
# lockfile npm ci cache, action.yml runtime & isolated per-job workspaces
bloodrun run .github/workflows/ci.yml -W 6 --cache

# Override smart subtree scoping (hash full repo on every step)
bloodrun run .github/workflows/ci.yml -W 6 --cache --no-smart-cache

# Run a single job (automatically runs its `needs:` dependencies first)
bloodrun run .github/workflows/ci.yml -j build -s API_TOKEN=supersecret

# Enable fail-closed Linux namespace isolation
bloodrun run .github/workflows/ci.yml --sandbox

# Inspect or clear step/artifact/action/npm-ci cache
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

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `446 KiB` multi-slot binary:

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
| Blood CLI Driver | [`src/main.blood`](src/main.blood) | Arg parsing, JSON dispatch & Blood unit tests |
| YAML 1.2 Parser | [`c/br_yaml.c`](c/br_yaml.c) | Depth-bounded block/flow YAML parser (`6.3 µs/workflow`) |
| Expression Engine | [`c/br_expr.c`](c/br_expr.c) | Full `${{ ... }}` parser/evaluator + `hashFiles()` (`0.88 µs/eval`) |
| Native Core Actions | [`c/br_actions.c`](c/br_actions.c) | Sub-ms `checkout`, `cache`, memoized `setup-node`/`setup-python`, artifacts |
| Action Runtime & `npm ci` Cache | [`c/br_action_rt.c`](c/br_action_rt.c) | Local/remote `action.yml` (`composite`, `node16/20/24`, `docker`/`docker://`) + lockfile-keyed `npm ci --ignore-scripts` cache |
| Process Executor | [`c/br_exec.c`](c/br_exec.c) | Direct `node` `execvp`, `pipe2(O_CLOEXEC)` / `unshare` sandbox, runner commands & multiline secret masking |
| Step & Artifact Blob Cache | [`c/br_cache.c`](c/br_cache.c) | TOCTOU-free `O_NOFOLLOW` content-addressed artifact blobs (`0600`), `GITHUB_PATH` & env/output replay |
| Parallel DAG & Smart Scope Engine | [`c/br_engine.c`](c/br_engine.c) | Git tree index (`ls-tree` + `status -z`), subtree scope inference, pre/post artifact diffing, isolated workspaces & LPT critical-path scheduler |
| Fast OS Utilities | [`c/br_util.c`](c/br_util.c) | Linux `FICLONE` reflink + `copy_file_range()` zero-copy transfers, symlink-confined path resolution & SHA-256 |
| Self-Hosted Agent | [`c/br_agent.c`](c/br_agent.c) | Multi-slot broker poller, `acquirejob`/timeline/logs/`completejob`, verified TLS (`libssl` / `WinHTTP`) |

---

## Security Model

- **Path confinement & symlink safety:** All workspace-relative paths (`working-directory`, `actions/*`, local actions, restored artifacts) reject absolute paths, `..` traversal, control chars, and both live and dangling symlink escapes (`lstat` + `realpath` + `O_NOFOLLOW` + `unlink` before `O_CREAT|O_EXCL`); remote action clones enforce `-c core.symlinks=false`.
- **TOCTOU-free private cache:** Artifact blobs are hashed and written in a single `O_RDONLY | O_NOFOLLOW` pass to `0600` temp files before atomic publish; step cache JSON files use `0600` permissions; steps emitting dynamic `::add-mask::` secrets or ephemeral workspace paths are never cached.
- **Safe action execution:** `using: node*` actions execute `node` directly via `execvp` (no `/bin/sh` wrapper, preserving hyphenated `INPUT_*` env vars on Linux `dash`); `using: docker` / `docker://` validates input names, image names, and shell-quotes all args; `using: composite` enforces a recursion depth limit (`max 10`) and fails closed on unknown third-party actions unless `--allow-unsupported-actions` is passed.
- **Verified TLS:** Linux dynamically loads `libssl.so.3`/`libssl.so.1.1` under `pthread_once` with mandatory `SSL_VERIFY_PEER` + `SSL_set1_host` + `X509_V_OK` verification and CRLF header-injection rejection.
- **Fail-closed `--sandbox`:** On Linux, if `unshare(CLONE_NEWUSER | CLONE_NEWUTS)` is denied by the kernel/AppArmor, `--sandbox` fails closed instead of silently running unsandboxed.

---

## Testing & Reproducing Benchmarks

```bash
# Blood unit tests + 22 end-to-end integration, Tier 3 smart cache, artifact & security tests
blood test
node --test tests/run_tests.mjs

# Reproducible benchmark suite
node benchmarks/bench.mjs
```

## License

[MIT](LICENSE) — Code of Conduct: [Don't suck.](CODE_OF_CONDUCT.md)
