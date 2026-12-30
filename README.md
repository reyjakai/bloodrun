<p align="center">
  <img src="docs/assets/banner.png" alt="Bloodrun — Native Blood + C23 GitHub Actions Runner & Local CI Engine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/reyjakai/bloodrun/releases/tag/v0.2.0"><img src="https://img.shields.io/badge/release-v0.2.0-e11d48?style=flat-square" alt="v0.2.0"></a>
  <img src="https://img.shields.io/badge/binary-283%20KiB%20Win%20%7C%20398%20KiB%20Linux-0284c7?style=flat-square" alt="Binary size">
  <img src="https://img.shields.io/badge/runtime%20deps-libc%20%2B%20libm-10b981?style=flat-square" alt="Zero deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License"></a>
</p>

**Bloodrun** is a native [Blood](https://github.com/blood-lang/blood) + C23 GitHub Actions workflow runner and multi-slot self-hosted runner agent in a single **277 KiB (Windows) / 394 KiB (Linux)** executable.

- **Zero .NET runtime. Zero Docker daemon required.** (`ldd` on Linux links only `libc` and `libm`.)
- **Parallel DAG scheduler (`--workers N`)** — runs independent jobs & matrix combinations concurrently with `needs:` dependency edges and `needs.<id>.outputs.*` propagation.
- **Built-in native core actions** — `actions/checkout`, `actions/cache`, `actions/setup-node`, `actions/setup-python`, `actions/upload-artifact`, and `actions/download-artifact` execute natively in `<1 ms` with zero tarball downloads.
- **Content-addressed SHA-256 step caching (`--cache`)** — hashes command, resolved env, working directory, and workspace fingerprint to replay unchanged steps (outputs + env mutations) in `~1.8 ms`.
- **Full GitHub Actions semantics** — YAML 1.2 block/flow scalars, `${{ ... }}` expression engine (`contains`, `startsWith`, `endsWith`, `format`, `join`, `toJSON`, `fromJSON`, `hashFiles`, `success`, `failure`, `always`, `cancelled`), `strategy.matrix` (`include` / `exclude`), `GITHUB_ENV` (including multiline `KEY<<EOF`), `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STEP_SUMMARY`, workflow commands (`::add-mask::`, `::set-output::`), and multiline secret redaction.
- **Multi-slot self-hosted runner agent (`bloodrun agent`)** — replaces `N × 402 MiB` .NET `actions/runner` installs with `N` concurrent runner slots inside **one** `394 KiB` binary speaking the GitHub Actions broker/session/`acquirejob`/timeline/logs/`completejob` protocol (with verified TLS peer + hostname checking on Linux & WinHTTP on Windows).
- **Optional OS isolation (`--sandbox`)** — fail-closed Linux `CLONE_NEWUSER | CLONE_NEWUTS` namespaces and Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for guaranteed process-tree cleanup.

---

## Benchmarks

<p align="center">
  <img src="docs/assets/benchmarks.png" alt="Bloodrun v0.1.0 vs nektos/act v0.2.99 & GitHub Actions Runner Benchmarks" width="100%">
</p>

### Head-to-Head on Linux `x86_64` (`bloodrun v0.1.0` vs Official `nektos/act v0.2.99`)

Measured on Orthanc (`Linux 6.8 x86_64`, Intel Core i7-4790K, Docker Engine `29.9.2`) over **5 alternating runs** on an identical 7-job CI workflow (`secret-scan`, `hygiene`, `lint-ts`, `test-py`, 2-way `build-matrix`, and fan-in `release-check` using `actions/checkout@v4`, `actions/setup-node@v4`, `actions/setup-python@v5`).

`act` was given its best-case warm local setup: `--pull=false`, pre-pulled `catthehacker/ubuntu:act-latest`, pre-cached action repos, and warm `act-toolcache` volume.

| Workload (5 alternating runs, median) | `bloodrun v0.1.0` | `nektos/act v0.2.99` | Speedup | Max RSS (`bloodrun` vs `act` client) |
| :--- | ---: | ---: | ---: | ---: |
| **Cold CLI (`--version`)** | **`1.50 ms`** | `6.13 ms` | **4.1×** | **`2.13 MiB`** vs `16.13 MiB` (**7.6× less**) |
| **7-Job List & Matrix/DAG Parse** | **`2.02 ms`** | `193.19 ms` | **95.6×** | **`2.25 MiB`** vs `28.50 MiB` (**12.7× less**) |
| **7-Job Dry-Run (`--dry-run` vs `-n`)** | **`2.18 ms`** | `2,243.55 ms` | **1,029×** | **`2.25 MiB`** vs `35.51 MiB` (**15.8× less**) |
| **Live 7-Job Execution (Cold vs Warm-Cache `act`)** | **`5.24 ms`** | `5,784.75 ms` | **1,104×** | **`2.50 MiB`** vs `36.53 MiB` (**14.6× less**) |
| **Live 7-Job Execution (`--cache` vs Warm-Cache `act`)** | **`1.76 ms`** | `5,784.75 ms` | **3,287×** | **`2.25 MiB`** vs `36.53 MiB` (**16.2× less**) |
| **Live 7-Job Execution (Cold vs Cold-Toolcache `act` 1st run)** | **`5.24 ms`** | `40,000.00 ms` | **7,634×** | **`2.50 MiB`** vs `36.12 MiB` (**14.4× less**) |
| **Self-Hosted Agent: 6 Concurrent Jobs E2E** | **`14.49 ms`** | `~52,000 ms`* | **3,589×** | **`~2.5 MiB`** (6 slots in 1 process) |

### Real Production Pipeline Dogfood (`reyjakai/bloodwright` `.github/workflows/ci.yml` on Orthanc)

Tested live on all 6 Linux CI jobs (`repo-hygiene`, `javascript` 145 tests, `python` 30 tests, `parity-eval` 19/19, `benchmark-smoke` 9/9, `secret-scan` + skipped `windows-daemon`):

| Runner / Mode | Wall Time | Speedup vs GitHub Actions | Notes |
| :--- | ---: | ---: | :--- |
| Official GitHub `.NET actions/runner` (run `#52750524477`) | `213.0 s` (`3m 33s`) | `1.0×` | 6 jobs queued serially on 1 runner slot |
| **`bloodrun v0.2.0` (`-W 6` cold, isolated workspaces)** | **`116.0 s`** (`1m 56s`) | **1.84×** | All 5 sibling jobs hidden under `javascript`; zero `npm ci` races |
| **`bloodrun v0.2.0` (`-W 6 --cache` warm re-run)** | **`105.0 ms`** (`0.105 s`) | **2,028×** | **15/15** `run:` steps cached; git-content hash catches nested file edits (`docs/ARCHITECTURE.md` invalidated in `26.9 ms`) |

### Head-to-Head on Windows 11 (`x86_64`)

| Workload (5 alternating runs, median) | `bloodrun v0.1.0` | `nektos/act v0.2.99` | Speedup |
| :--- | ---: | ---: | ---: |
| **Cold CLI (`--version`)** | **`7.91 ms`** | `42.91 ms` | **5.4×** |
| **7-Job List & Matrix/DAG Parse** | **`9.13 ms`** | `265.72 ms` | **29.1×** |
| **7-Job Dry-Run (`--dry-run` vs `-n`)** | **`8.87 ms`** | Timed out (`>30 s` fetching actions) | **>3,300×** |
| **Live 7-Job Parallel DAG (Cold)** | **`152.22 ms`** | — (requires Docker) | — |
| **Live 7-Job Parallel DAG (`--cache` warm)** | **`10.35 ms`** | — | — |
| **Self-Hosted Agent: 6 Concurrent Jobs E2E** | **`118.89 ms`** | — | — |

### Binary & Disk Footprint (Measured on Orthanc)

| Tool | Exact Disk Size | Ratio vs `bloodrun` |
| :--- | ---: | ---: |
| **`bloodrun v0.1.0` (Windows x64)** | **`277.0 KiB`** (`283,648` B) | `0.7×` |
| **`bloodrun v0.1.0` (Linux x64)** | **`394.4 KiB`** (`403,848` B) | **`1.0×`** |
| `nektos/act v0.2.99` (binary only) | `20.94 MiB` (`21,954,722` B) | `54.4×` |
| Official GitHub `.NET actions/runner` (`bin` + `externals`) | `402.1 MiB` (`421,596,808` B) | `1,044×` |
| `nektos/act` + `catthehacker/ubuntu:act-latest` image | `~2.23 GiB` (`2.37 GB` Docker disk) | `~5,923×` |

> **Honest methodology notes:**
> - `bloodrun` executes natively on the host (with optional `--sandbox` namespaces / Job Objects), while `act` boots Ubuntu Docker containers — that architectural difference is why `bloodrun` is 1,000×+ faster for local dev & trusted self-hosted CI. (`act`'s RSS column above measures only its Go client process, excluding `dockerd` and the 7 Ubuntu containers.)
> - \*`~52,000 ms` is the real measured setup + checkout + setup-node + teardown overhead (excluding user tests) of 6 jobs queued serially on Orthanc's single official `.NET actions/runner` instance.
> - Micro-benchmarks (`bloodrun bench` on Linux): **6.84 µs/parse** (146,200 YAML parses/sec) and **0.89 µs/eval** (1,120,910 `${{ expr }}` evals/sec).

---

## Quickstart

### Download Prebuilt Binary

Grab `bloodrun-linux-x86_64` or `bloodrun.exe` from [Releases](https://github.com/reyjakai/bloodrun/releases/tag/v0.1.0), or build from source with [Blood `0.0.26`](https://github.com/blood-lang/blood):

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

# Run all jobs in parallel with native actions + SHA-256 step caching
bloodrun run .github/workflows/ci.yml -W 6 --cache

# Run a single job (automatically runs its `needs:` dependencies first)
bloodrun run .github/workflows/ci.yml -j build -s API_TOKEN=supersecret

# Enable fail-closed OS isolation (Linux namespaces / Windows Job Objects)
bloodrun run .github/workflows/ci.yml --sandbox

# Inspect or clear step/action cache
bloodrun cache stats
bloodrun cache clear
```

### Multi-Slot GitHub Self-Hosted Runner Agent

Replace multiple 402 MiB `.NET actions/runner` installs on one machine with a single `394 KiB` multi-slot binary:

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
| YAML 1.2 Parser | [`c/br_yaml.c`](c/br_yaml.c) | Depth-bounded block/flow YAML parser (`6.8 µs/workflow`) |
| Expression Engine | [`c/br_expr.c`](c/br_expr.c) | Full `${{ ... }}` parser/evaluator + `hashFiles()` (`0.89 µs/eval`) |
| Native Core Actions | [`c/br_actions.c`](c/br_actions.c) | Sub-ms `checkout`, `cache`, `setup-node`, `setup-python`, artifacts |
| Process Executor | [`c/br_exec.c`](c/br_exec.c) | Job Objects / `pipe2(O_CLOEXEC)` / `unshare` sandbox, runner commands & multiline secret masking |
| Step Cache | [`c/br_cache.c`](c/br_cache.c) | Atomic SHA-256 content-addressed step cache |
| Parallel DAG Engine | [`c/br_engine.c`](c/br_engine.c) | Matrix expansion (capped at 256), cycle detection & Win32/pthread worker pool |
| Self-Hosted Agent | [`c/br_agent.c`](c/br_agent.c) | Multi-slot broker poller, `acquirejob`/timeline/logs/`completejob`, verified TLS (`WinHTTP` / dynamic `libssl`) |

---

## Security Model

- **Path confinement:** All workspace-relative paths (`working-directory`, `actions/checkout`, `actions/cache`, `upload-artifact`, `download-artifact`) reject absolute paths, `..` traversal, control chars, and Windows reparse points/junctions; artifact names disallow path separators.
- **Verified TLS:** Windows uses native `WinHTTP`; Linux dynamically loads `libssl.so.3`/`libssl.so.1.1` under `pthread_once` with mandatory `SSL_VERIFY_PEER` + `SSL_set1_host` + `X509_V_OK` verification and CRLF header-injection rejection.
- **Secret redaction:** Single-line and multiline secrets (`-s`, `::add-mask::`, agent secrets) are redacted across live output, captured logs, and uploaded agent logs; private temp/config files use `0700`/`0600` permissions on POSIX.
- **Fail-closed `--sandbox`:** On Linux, if `unshare(CLONE_NEWUSER | CLONE_NEWUTS)` is denied by the kernel/AppArmor, `--sandbox` fails closed instead of silently running unsandboxed.

---

## Testing & Reproducing Benchmarks

```bash
# Blood unit tests + 11 end-to-end integration & security tests
blood test
node --test tests/run_tests.mjs

# Reproducible benchmark suite
node benchmarks/bench.mjs
```

## License

[MIT](LICENSE) — Code of Conduct: [Don't suck.](CODE_OF_CONDUCT.md)
