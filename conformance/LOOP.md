# Compatibility & speed loop

Branch: `loop/conformance-gate`.

Two numbers drive every decision:
1. **Compatibility %:** how many non-env-limited real-world workflows in `conformance/real/corpus.json` run unchanged on bloodrun with the same conclusion as their pinned upstream GitHub Actions run.
2. **Speed:** median cold and warm/cached wall time versus GitHub Actions (`conformance/real/run.mjs`).

GitHub Actions' actual behavior is the spec.

## Gates and runners
- **Regression gate (both OSes, required on every fix):**
  - Windows: run locally on Reyjakai in `C:\Users\reyja\source\repos\bloodrun-loop`: `node conformance/run.mjs`.
  - Linux: runs automatically in CI on every push to `loop/conformance-gate` via `.github/workflows/conformance-gate.yml` (`conformance-gate (linux)` on the Orthanc self-hosted runner). Wait for it with:
    `gh run list --branch loop/conformance-gate --workflow conformance-gate.yml --limit 5`
    `gh run watch <run-id> --exit-status`
- **Real-workflow yardstick (`conformance/real/run.mjs`):**
  - Subset run locally after each fix: `node conformance/real/run.mjs --subset <id1,id2,...>`
  - Full Linux corpus runs on Orthanc via `.github/workflows/compat.yml` (`workflow_dispatch` and nightly schedule, 90-minute timeout). Trigger a subset or full check from Reyjakai with:
    `gh workflow run compat.yml --ref loop/conformance-gate -f subset=<id1,id2>`

## Roles
- **Helium** (lighter model in T3) is the main fixer.
- **Neon** only takes an issue that Helium failed to fix after 2 attempts (`escalate: neon` in `conformance/KNOWN_ISSUES.md`).
- **Security critic** runs only once every 5 fixes (see below). Adversarial general critic rounds are retired.

## Work queue
1. Order work by **failure cluster size** from the latest `conformance/real/results/` run: fix the root cause that unlocks the most corpus workflows first.
2. **Speed slot:** whenever median cold speedup vs GitHub Actions is below **1.5x**, schedule a dedicated speed fix in the queue (profiling cold overhead: action startup, clone/workspace setup, toolchain lookup, caching, parallelism).
3. **One-time housecleaning items** (do these early alongside top clusters):
   - Align tests 59 and 90 (KI-15, KI-65) to GitHub Actions' actual behavior and close them.
   - Recheck old unverified highs KI-01, KI-03, and KI-05 once; mark each `fixed`, `open` with a concrete repro, or `not reproducible`.
4. **Backlog:** medium and low findings live in the `Backlog (med & low)` section of `conformance/KNOWN_ISSUES.md`. Do not work on them unless they are part of an active corpus failure cluster.

## Fix cycle
1. Pick the top cluster (or speed slot if median cold speedup < 1.5x).
2. Fix the root cause cleanly. Add a regression test or conformance workflow that fails before the fix and passes after.
3. Run the Windows gate locally (`node conformance/run.mjs`) and run the affected corpus entries (`node conformance/real/run.mjs --subset ...`). Verify compatibility or speed improves without regressing either.
4. Commit and push once per fix attempt using the commit convention:
   - Compatibility fix: `compat: <cluster> (+N workflows)`
   - Speed fix: `speed: <short description>`
   - Security fix: `security: <short description>`
5. Wait for the Linux push gate (`conformance-gate.yml`) with `gh run watch`. For Linux-only clusters, trigger `compat.yml` with `-f subset=<affected-ids>` and watch it to confirm the cluster actually flips to `match` on Linux.
6. Both OSes must pass the regression gate. A pass on one OS only does not count.
7. If the first Helium attempt fails the gate on either OS, Helium gets one more try on the same issue. If it still fails after 2 Helium tries, mark it `escalate: neon` in `conformance/KNOWN_ISSUES.md` with both failed attempts and gate output, and move on (or hand it to Neon).
8. Never weaken, skip, or rewrite an expected result to make a gate pass.

## Security critic (every 5 fixes)
- Every 5 merged fixes, run one security critic focused strictly on: **secret leakage, sandbox and path escapes, and untrusted input**.
- Give it no quota and the instruction: *"Report only real, exploitable issues; zero is a fine answer."*
- Fix any real exploitable finding before resuming the cluster queue.

## Stop rule
- Stop when **compatibility reaches 90%+** of the non-env-limited corpus AND **median cold speedup is at least 1.5x** vs GitHub Actions, **or after 25 fixes**, whichever comes first.
- Then write a final report with:
  - final COMPAT % and cold/warm median speedups (Linux full corpus + Windows subset)
  - remaining failure clusters with workflow counts
  - speed breakdown (where cold/warm time goes)
  - any `escalate: neon` issues and security critic outcomes

## Rules for everyone
- Work only on `loop/conformance-gate`. No push to `main`, no PR, tag, or release.
- Do not touch `C:\Users\reyja\source\repos\bloodrun`.
