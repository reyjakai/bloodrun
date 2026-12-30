# Bloodrun Architecture

<p align="center">
  <img src="assets/architecture.png" alt="Bloodrun v0.6.0 Architecture" width="100%">
</p>

Bloodrun compiles into a single **494 KiB** Linux `x86_64` executable (`blood 0.0.26` + C23, linking only `libc` and `libm`) that replaces both local Docker-heavy workflow runners (`act`, `wrkflw`, `forgejo-runner`, `gitea-runner`) and `.NET actions/runner` self-hosted fleets.

---

## Execution Pipeline

```mermaid
flowchart LR
    A["Workflow YAML<br/>(6.3 us parse)"] --> B["Matrix + Expr Engine<br/>(0.85 us / eval)"]
    B --> C["LPT DAG Scheduler<br/>(-W N parallel jobs)"]
    C --> D["Deterministic flock WS<br/>(/tmp/br-uUID/ws-tag-slot)"]
    D --> E["Subtree Git Tree Index<br/>(ls-tree + status -z)"]
    E --> F{"Step / Artifact / npm-ci<br/>Cache Hit?"}
    F -- "Hit" --> G["Replay env/path/outputs<br/>& 0.08 ms Blobs / 15 ms RO npm"]
    F -- "Miss" --> H["Speculative Build+tsc Overlap<br/>& Sub-File Test Sharding"]
    H --> I["Store Private 0600 Cache<br/>& Dep Graph"]
```

---

## Core Subsystems

### 1. Blood Frontend + Zero-Overhead C23 Engine
- [`src/main.blood`](../src/main.blood): CLI parsing (`run`, `validate`, `list`, `graph`, `cache`, `agent`, `bench`), JSON argument marshaling, and native Blood unit tests.
- [`c/br_yaml.c`](../c/br_yaml.c) & [`c/br_expr.c`](../c/br_expr.c): Depth-bounded YAML 1.2 parser (`6.3 µs/workflow`) and full `${{ ... }}` expression evaluator with `hashFiles()` (`0.85 µs/eval`, 1.18M evals/s).

### 2. Git Subtree Index & Smart Step Scoping ([`c/br_engine.c`](../c/br_engine.c))
Instead of hashing the entire repository for every step, Bloodrun builds a single in-memory index from `git ls-tree -r -z HEAD` + `git status --porcelain=v1 -z -uall` and infers the exact watched directory/file scope for each step:
- Editing `docs/` only invalidates `repo-hygiene` + `secret-scan` (**87.7 ms** total across 6 jobs).
- Editing `python/` skips JS, parity, and benchmark jobs (**11.32 s** total).
- Editing a single JS file skips `blood build`, `python`, and `repo-hygiene` — restoring compiled artifacts in **0.08 ms** via `<cache>/blobs/<sha256>`.
- Custom steps can override inferred scopes explicitly with `BLOODRUN_CACHE_PATHS`.

### 3. Singleflight Read-Only Hardlinked `npm ci` ([`c/br_action_rt.c`](../c/br_action_rt.c))
When multiple parallel jobs invoke `npm ci --ignore-scripts` against the same `package-lock.json` SHA-256 on a cold run:
1. `br_npm_ci_begin()` elects **one leader** via an in-process singleflight table (`pthread_cond_t` / Win32 `CONDITION_VARIABLE`).
2. The leader runs `npm ci --ignore-scripts`, hardlinks `node_modules` into `<cache>/npm-ci-v2/<sha256>`, strips write bits (`0444`/`0555`, dirs `0755`, depth cap 128), and publishes atomically.
3. Waiting sibling jobs wake up and restore `node_modules` via same-filesystem hardlinks in **`11–27 ms`** with zero extra disk blocks — even on `ext4` without `FICLONE`.

### 4. Deterministic Workspaces & Intra-Job Speculative Parallelism ([`c/br_engine.c`](../c/br_engine.c))
- Each `(repo_root, job_id)` acquires a deterministic `flock`-guarded directory `/tmp/br-u<uid>/ws-<tag12>-<slot>` (`O_CLOEXEC | O_NOFOLLOW`, `0700`) and preserves source file `mtime`s via `futimens` ([`c/br_util.c`](../c/br_util.c)) so path- and mtime-keyed incremental compilers (`blood`, `cargo`, `ccache`, `go`, `cmake`) stay warm across runs.
- When a standalone build step in a subdirectory (e.g., `driver/`) is immediately followed by a disjoint read-only `tsc --noEmit` step (e.g., `packages/bloodwright/`), Bloodrun executes them concurrently on a dedicated thread while preserving exact GitHub Actions step ordering, cache key parity, and failure-skip semantics.

### 5. Per-File Runtime Tracing, Incremental `tsc` & Sub-File Sharding ([`c/br_test_accel.c`](../c/br_test_accel.c))
- **Portable incremental `tsc`:** Copies `<cache>/tsbuild/<key>.tsbuildinfo` into `<workdir>/.bloodrun.<8hex>.tsbuildinfo`, injects `--incremental --tsBuildInfoFile`, and persists the updated graph atomically (**3–4.7×** faster repeated typechecks).
- **Per-file runtime dependency tracing:** Injects a tiny `--import` preload using `module.registerHooks`, `Module._resolveFilename`, `fs`/`fs.promises`/`child_process` wrappers + `module.syncBuiltinESMExports()` to record exact `'F'` (file), `'D'` (directory listing), and `'M'` (negative `ENOENT`) dependencies per test file.
- **FNV-1a sub-file test-case sharding (`--shard-tests auto|<N>`):** Slices large `node:test` files (`>= 16 KiB` or `>= 8 s`) deterministically by `fnv1a(testName + "#" + occ) % total` inside a unified LPT work-stealing pool (seeded by file byte size on cold runs). If a file invokes `before`/`after`/`beforeEach`/`afterEach` hooks or fails under sharding, Bloodrun automatically retries the full file serially and persists `"no_subshard": true` until the test file itself is edited.
