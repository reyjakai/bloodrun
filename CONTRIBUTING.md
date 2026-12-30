# Contributing to Bloodrun

Thanks for wanting to make CI ridiculously fast.

## Ground Rules

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (`Don't suck.`).

## Building & Testing Locally (Linux `x86_64`)

Bloodrun is written in [Blood](https://github.com/blood-lang/blood) (`0.0.26`) + C23 (`libc` + `libm` only at runtime).

```bash
# Typecheck Blood driver
blood check

# Run Blood unit tests (3/3)
blood test

# Build release binary (--opt=3 --lto=thin -> ~494 KiB)
blood build bloodrun.main --release --opt=3 --lto=thin -o bloodrun

# Run full integration test suite (26/26, Node 22+)
BLOODRUN_BIN=./bloodrun node --test tests/run_tests.mjs
```

## Pull Request Expectations

1. **Zero new runtime dependencies.** Keep `ldd ./bloodrun` strictly `libc` + `libm` on Linux.
2. **Fail closed on security & correctness.** Every caching or sharding optimization must prove identical pass/fail semantics to vanilla GitHub Actions (negative `ENOENT` tracking, symlink confinement, automatic serial fallback on hooks/flakes).
3. **Include tests and benchmarks.** Add regression coverage in `tests/run_tests.mjs` and before/after measurements on real workflows when changing performance-critical paths.
