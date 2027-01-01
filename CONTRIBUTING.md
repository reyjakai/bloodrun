# Contributing to Bloodrun

Thanks for wanting to make CI faster and more resilient.

## Ground Rules

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (`Don't suck.`).

## Building & Testing Locally (Linux `x86_64`)

Bloodrun's core engine, standalone CI server, OpenSSH Git mirror, and 4-case reconciler are written in Pure [Blood](https://github.com/blood-lang/blood) (`0.0.28`, `76.9%` of the codebase across 15 modules) with slim C23 OS/kernel/accelerator FFI shims (linking only `libc` + `libm`).

```bash
# Typecheck Pure-Blood codebase
blood check

# Run Pure-Blood unit tests (21/21)
blood test

# Build release binary (--opt=3 --lto=thin -> ~3.06 MiB)
blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun

# Run full integration test suite (107 tests on Linux; cross-platform subset on Windows with POSIX-only tests explicitly skipped, Node 22+)
BLOODRUN_BIN=./bloodrun node --test tests/run_tests.mjs

# Run self-CI workflow (typecheck + unit tests + release build + full E2E suite)
./bloodrun run .bloodrun/workflows/ci.yml

# Run reproducible side-by-side OSS runner comparison (uses installed tools on PATH)
node benchmarks/compare_oss.mjs
```

## Pull Request Expectations

1. **Zero new linked dependencies.** Keep `ldd ./bloodrun` strictly `libc.so.6` + `libm.so.6` on Linux.
2. **Keep core logic in Pure Blood `0.0.28`.** Only add C FFI shims for direct OS/kernel syscalls (`unshare`, `mount`, `flock`, `prctl`, `copy_file_range`, TLS) or runtime preload instrumentation.
3. **Zero false greens & fail-closed security.** Never silently ignore unsupported workflow features (`uses:`, `container:`, `environment:`, mismatched `runs-on:`, mismatched tool versions, cross-repo checkout). Uphold strict host-env allowlisting, Linux `--sandbox` namespace/tmpfs isolation, forced-command OpenSSH, lock-free non-force reconciliation, HMAC-SHA256 webhooks, durable `queue/`/`pushback/` persistence, and opt-in `--cache` with deploy/publish guards.
4. **Include tests and honest benchmarks.** Add regression coverage in `tests/run_tests.mjs` (and `blood test` unit tests in `src/`) plus reproducible before/after numbers (clearly separating cold vs. cached runs).
