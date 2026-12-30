<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Native Blood + C23 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-e11d48?style=flat-square" alt="v0.3.0"></a>
  <img src="https://img.shields.io/badge/binary-308%20KiB%20Win%20%7C%20426%20KiB%20Linux-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a native [Blood](https://github.com/blood-lang/blood) + C23 GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **~308 KiB (Windows) / ~426 KiB (Linux)** executable.

- **Zero .NET runtime. Zero Docker daemon required for local/native jobs.** (`ldd` on Linux links only `libc` and `libm`.)
- **Real `action.yml` runtime (`composite`, `node16`/`node20`/`node24`, `docker` / `docker://`)** — runs both local (`./.github/actions/...`) and remote GitHub marketplace actions (`owner/repo@ref`, cached under `<cache>/actions/` with `-c core.symlinks=false`), including real production security scanners like `trufflesecurity/trufflehog` with zero flags!
- **Parallel DAG scheduler (`--workers N`) with automatic isolated per-job workspaces** — runs independent jobs & matrix combinations concurrently without clobbering each other's files, hardlinking immutable `.git/objects` while isolating writable files and mutable Git state.
- **Built-in native core actions** — `actions/checkout`, `actions/cache`, `actions/setup-node`, `actions/setup-python`, `actions/upload-artifact`, and `actions/download-artifact` execute natively in `<1 ms` (with process-wide memoized tool lookup).
- **10.85 ms warm `--cache` + lockfile-keyed `npm ci --ignore-scripts` cache** — hashes `.git/HEAD` directly in C + single `git status --porcelain=v1 -z -uall` to replay an entire 6-job production CI pipeline in **`10.85 ms`** (**19,631× faster** than GitHub Actions), and restores cached `node_modules` (preserving POSIX `.bin/*` symlinks) in `<1 ms` deferred / instant materialization even after source edits!
- **Full GitHub Actions semantics** — YAML 1.2 block/flow scalars, `${{ ... }}` expression engine (`contains`, `startsWith`, `endsWith`, `format`, `join`, `toJSON`, `fromJSON`, `hashFiles`, `success`, `failure`, `always`, `cancelled`), `strategy.matrix` (`include` / `exclude`), `GITHUB_ENV` (including multiline `KEY<<EOF`), `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, workflow commands (`::add-mask::`, `::set-output::`), and multiline secret redaction.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` .NET `actions/runner` installs with `N` concurrent runner slots inside **one** `426 KiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol (with verified TLS peer + hostname checking on Linux & WinHTTP on Windows).
- **Optional OS isolation (`--sandbox`)** — fail-closed Linux `CLONE_NEWUSER | CLONE_NEWUTS` namespaces and Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for guaranteed process-tree cleanup.

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.3.0 Real Production CI & Head-to-Head Benchmarks" width="100%">
</p>

### Real Production Pipeline Dogfood (`reyjakai/bloodwright` `.github/workflows/ci.yml` on Orthanc)

Measured live on Orthanc (`Linux 6.8 x86_64`, Intel Core i7-4790K, Docker Engine `29.9.2`) running **ALL 6 Linux CI jobs end-to-end with zero skipped actions** (`secret-scan` running **live `trufflesecurity/trufflehog`**, `repo-hygiene`, `javascript` 145 tests + native Blood build + `tsc`, `python` 30 tests, `parity-eval` 19/19, `benchmark-smoke` 9/9; `windows-daemon` skipped on Linux):

| Runner / Mode | Wall Time | Speedup vs GitHub Actions | Notes |
| :--- | ---: | ---: | :--- |
| Official GitHub `.NET actions/runner` (run `#52750524477`) | `213.0 s` (`3m 33s`) | `1.0×` | 6 jobs queued serially on 1 runner slot |
| **`bloodrun v0.3.0` (`-W 6 --cache`, cold + live TruffleHog)** | **`123.7 s`** (`2m 04s`) | **1.72×** | All 6 Linux jobs pass **without** `--allow-unsupported-actions` (live TruffleHog `9.1 s` cold, `96 ms` warm) |
| **`bloodrun v0.3.0` (`-W 6 --cache`, incremental code edit)** | **`115.0 s`** (`1m 55s`) | **1.85×** | **3/3 `npm ci --ignore-scripts` steps hit lockfile cache** (`0.06–0.09 ms` deferred, `node_modules/.bin/*` symlinks intact; `tsc` + all suites pass) |
| `bloodrun v0.2.0` (`-W 6 --cache`, warm re-run) | `105.0 ms` (`0.105 s`) | `2,028×` | Previous release (3 git subprocesses + no memoized `setup-*`) |
| **`bloodrun v0.3.0` (`-W 6 --cache`, warm re-run, 3-run median)** | **`10.85 ms`** (`0.011 s`) | **19,631×** | **16/16** cached steps incl. TruffleHog (`12.02`, `10.85`, `10.75 ms`); **9.7× faster** than v0.2.0! |

### Head-to-Head on Linux `x86_64` (`bloodrun` vs Official `nektos/act v0.2.99`)

Measured on Orthanc over **5 alternating runs** on an identical 7-job CI workflow (`secret-scan`, `hygiene`, `lint-ts`, `test-py`, 2-way `build-matrix`, and fan-in `release-check` using `actions/checkout@v4`, `actions/setup-node@v4`, `actions/setup-python@v5`).

`act` was given its best-case warm local setup: `--pull=false`, pre-pulled `catthehacker/ubuntu:act-latest`, pre-cached action repos, and warm `act-toolcache` volume.

| Workload (5 runs, median) | `bloodrun v0.3.0` | `nektos/act v0.2.99` | Speedup | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **Cold CLI (`--version`)** | **`1.45 ms`** | `6.13 ms` | **4.2×** | `~2.1 MiB` vs `16.1 MiB` RSS |
| **7-Job Dry-Run (`--dry-run` vs `-n`)** | **`1.80 ms`** | `2,243.55 ms` | **1,246×** | `6.23 µs` YAML parse, `0.87 µs` expr eval |
| **Live 7-Job Execution (Cold, isolated workspaces)** | **`12.31 ms`** | `5,784.75 ms` | **470×** | Auto isolated per-job workspaces (`5.24 ms` non-isolated) |
| **Live 7-Job Execution (`--cache` warm vs Warm `act`)** | **`9.45 ms`** | `5,784.75 ms` | **612×** | vs `40,000 ms` cold-toolcache `act` (**4,233×**) |
| **Self-Hosted Agent: 6 Concurrent Jobs E2E** | **`14.09 ms`** | `~52,000 ms`* | **3,691×** | 6 concurrent slots in ONE `426 KiB` process |

### Head-to-Head on Windows 11 (`x86_64`)

| Workload (median) | `bloodrun v0.3.0` | `nektos/act v0.2.99` / GHA | Speedup |
| :--- | ---: | ---: | ---: |
| **Cold CLI (`--version`)** | **`6.97 ms`** | `42.91 ms` (`act`) / `~1,200 ms` (GHA) | **6.2× / 172×** |
| **7-Job Dry-Run (`--dry-run` vs `-n`)** | **`9.30 ms`** | Timed out (`>30 s` fetching actions) | **>3,200×** |
| **Live 7-Job Parallel DAG (Cold, isolated workspaces)** | **`133.14 ms`** | `~52,000 ms`* | **391×** |
| **Live 7-Job Parallel DAG (`--cache` warm)** | **`43.95 ms`** | `~52,000 ms`* | **1,183×** |
| **Self-Hosted Agent: 6 Concurrent Jobs E2E** | **`103.10 ms`** | `~52,000 ms`* | **504×** |

### Binary & Disk Footprint (Measured on Orthanc & Windows 11)

| Tool | Exact Disk Size | Ratio vs `bloodrun` |
| :--- | ---: | ---: |
| **`bloodrun v0.3.0` (Windows x64)** | **`308 KiB`** (`~315 KB`) | `0.72×` |
| **`bloodrun v0.3.0` (Linux x64)** | **`426.4 KiB`** (`436,616` B) | **`1.0×`** |
| `nektos/act v0.2.99` (binary only) | `20.94 MiB` (`21,954,722` B) | `50.3×` |
| Official GitHub `.NET actions/runner` (`bin` + `externals`) | `402.1 MiB` (`421,596,808` B) | `965.6×` |
| `nektos/act` + `catthehacker/ubuntu:act-latest` image | `~2.23 GiB` (`2.37 GB` Docker disk) | `~5,480×` |

> **Honest methodology notes:**
> - `bloodrun` executes host jobs natively (with automatic per-job workspace isolation and optional `--sandbox` namespaces / Job Objects) and invokes Docker only for `using: docker` / `docker://` actions (such as TruffleHog), whereas `act` boots Ubuntu Docker containers for every job.
> - \*`~52,000 ms` is the real measured setup + checkout + setup-node + teardown overhead (excluding user tests) of 6 jobs queued serially on Orthanc's single official `.NET actions/runner` instance.
> - Micro-benchmarks (`bloodrun bench` on Linux): **6.23 µs/parse** (160,530 YAML parses/sec) and **0.87 µs/eval** (1,147,796 `${{ expr }}` evals/sec).

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` or `bloodrun.exe` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.3.0), or build from source with [Blood `0.0.26`](https://github.com/blood-lang/blood):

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

# Run all jobs in parallel with native actions, action.yml runtime,
# isolated workspaces, SHA-256 step caching & lockfile npm ci cache
bloodrun run .github/workflows/ci.yml -W 6 --cache

# Run a single job (automatically runs its `needs:` dependencies first)
bloodrun run .github/workflows/ci.yml -j build -s API_TOKEN=supersecret

# Enable fail-closed OS isolation (Linux namespaces / Windows Job Objects)
bloodrun run .github/workflows/ci.yml --sandbox

# Inspect or clear step/action/npm-ci cache
bloodrun cache stats
bloodrun cache clear
```

### Multi-Slot GitHub Self-Hosted Runner Agent

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `426 KiB` multi-slot binary:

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
| YAML 1.2 Parser | [`c/br_yaml.c`](c/br_yaml.c) | Depth-bounded block/flow YAML parser (`6.2 µs/workflow`) |
| Expression Engine | [`c/br_expr.c`](c/br_expr.c) | Full `${{ ... }}` parser/evaluator + `hashFiles()` (`0.87 µs/eval`) |
| Native Core Actions | [`c/br_actions.c`](c/br_actions.c) | Sub-ms `checkout`, `cache`, memoized `setup-node`/`setup-python`, artifacts |
| Action Runtime & `npm ci` Cache | [`c/br_action_rt.c`](c/br_action_rt.c) | Local/remote `action.yml` (`composite`, `node16/20/24`, `docker`/`docker://`) + lockfile-keyed `npm ci --ignore-scripts` cache |
| Process Executor | [`c/br_exec.c`](c/br_exec.c) | Direct `node` exec, Job Objects / `pipe2(O_CLOEXEC)` / `unshare` sandbox, runner commands & multiline secret masking |
| Step Cache | [`c/br_cache.c`](c/br_cache.c) | Atomic SHA-256 content-addressed step cache |
| Parallel DAG Engine | [`c/br_engine.c`](c/br_engine.c) | Matrix expansion (capped at 256), cycle detection, isolated workspaces & Win32/pthread worker pool |
| Self-Hosted Agent | [`c/br_agent.c`](c/br_agent.c) | Multi-slot broker poller, `acquirejob`/timeline/logs/`completejob`, verified TLS (`WinHTTP` / dynamic `libssl`) |

---

## Security Model

- **Path confinement:** All workspace-relative paths (`working-directory`, `actions/checkout`, `actions/cache`, `upload-artifact`, `download-artifact`, local actions) reject absolute paths, `..` traversal, control chars, and symlink/reparse-point escapes; remote action clones enforce `-c core.symlinks=false`; artifact names disallow path separators.
- **Safe action execution:** `using: node*` actions execute `node` directly via `execvp`/`CreateProcessA` (no shell wrapper, preserving hyphenated `INPUT_*` vars); `using: docker` / `docker://` validates input names, image names, and shell-quotes all args; `using: composite` enforces a recursion depth limit (`max 10`) and fails closed on unknown third-party actions unless `--allow-unsupported-actions` is passed.
- **Verified TLS:** Windows uses native `WinHTTP`; Linux dynamically loads `libssl.so.3`/`libssl.so.1.1` under `pthread_once` with mandatory `SSL_VERIFY_PEER` + `SSL_set1_host` + `X509_V_OK` verification and CRLF header-injection rejection.
- **Secret redaction:** Single-line and multiline secrets (`-s`, `::add-mask::`, agent secrets) are redacted across live output, captured logs, and uploaded agent logs; private temp/config files use `0700`/`0600` permissions on POSIX.
- **Fail-closed `--sandbox`:** On Linux, if `unshare(CLONE_NEWUSER | CLONE_NEWUTS)` is denied by the kernel/AppArmor, `--sandbox` fails closed instead of silently running unsandboxed.

---

## Testing & Reproducing Benchmarks

```bash
# Blood unit tests + 19 end-to-end integration, action runtime & security tests
blood test
node --test tests/run_tests.mjs

# Reproducible benchmark suite
node benchmarks/bench.mjs
```

## License

[MIT](LICENSE) — Code of Conduct: [Don't suck.](CODE_OF_CONDUCT.md)
