# Contributing to Bloodrun

Thanks for wanting to make CI ridiculously fast.

## Ground Rules

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (`Don't suck.`).

## Building & Testing Locally (Linux `x86_64`)

Bloodrun's core engine is written in Pure [Blood](https://github.com/blood-lang/blood) (`0.0.28`, `67.9%` of the codebase across 12 modules) with slim C23 OS/kernel/accelerator FFI shims (`libc` + `libm` only at runtime).

```bash
# Typecheck Pure-Blood codebase
blood check

# Run Pure-Blood unit tests (13/13)
blood test

# Build release binary (--opt=3 --lto=thin -> ~1.84 MiB)
blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun

# Run full integration test suite (42/42, Node 22+)
BLOODRUN_BIN=./bloodrun node --test tests/run_tests.mjs
```

## Pull Request Expectations

1. **Zero new runtime dependencies.** Keep `ldd ./bloodrun` strictly `libc.so.6` + `libm.so.6` on Linux.
2. **Keep core logic in Pure Blood `0.0.28`.** Only add C FFI shims for direct OS/kernel syscalls (`unshare`, `flock`, `copy_file_range`, TLS) or runtime preload instrumentation.
3. **Fail closed on security & correctness.** Every caching, peek-ahead, service container, remote CAS, or sharding optimization must prove identical pass/fail semantics to vanilla GitHub Actions (negative `ENOENT` tracking, pre- and post-materialization symlink confinement, `0600` secret-guarded cache files, allowlisted `services.*.options`, SHA-256 blob/toolchain verification, constant-time Bearer auth, isolated-only RO hardlinks, 0-test full fallback, automatic serial fallback on hooks/flakes).
4. **Include tests and benchmarks.** Add regression coverage in `tests/run_tests.mjs` (and `blood test` unit tests in `src/`) plus before/after measurements on real workflows when changing performance-critical paths.
