# Compatibility & speed loop

Branch: `loop/conformance-gate`.

Two numbers drive every decision:
1. **Compatibility %:** how many non-env-limited real-world workflows in `conformance/real/corpus.json` run unchanged on bloodrun with the same conclusion as their pinned upstream GitHub Actions run.
2. **Speed (real-push):** the headline speed number. For each corpus entry, bloodrun runs cold at sha A, then runs sha B (the real next upstream change) with the cache from the A run. The B run is compared with GitHub's real push run for sha B. GitHub time is run `created_at` to job `completed_at` (queue + spin-up + job); bloodrun time is wall time from invocation to done. bloodrun is capped at 4 CPUs and 16 GB to match GitHub's standard runner. A B run counts only if its job and step conclusions match GitHub's; a step skipped by bloodrun's cache counts only if GitHub ran it and it passed. The cold and warm numbers are kept and labelled as such, but they do not decide the stop rule.

GitHub Actions' actual behavior is the spec.

## Gates and runners
- **Regression gate (both OSes, required on every fix):**
  - Windows: run locally on Reyjakai in `C:\Users\reyja\source\repos\bloodrun-loop`: `node conformance/run.mjs`.
  - Linux: runs automatically in CI on every push to `loop/conformance-gate` via `.github/workflows/conformance-gate.yml` (`conformance-gate (linux)` on the Orthanc self-hosted runner). Wait for it with:
    `gh run list --branch loop/conformance-gate --workflow conformance-gate.yml --limit 5`
    `gh run watch <run-id> --exit-status`
- **Real-workflow yardstick (`conformance/real/run.mjs`):**
  - Subset run locally after each fix: `node conformance/real/run.mjs --subset <id1,id2,...>`
  - Full Linux corpus runs on Orthanc via `.github/workflows/compat.yml` on the dedicated `orthanc-bloodrun-compat` runner, pinned to CPUs 4-7 (`workflow_dispatch`, nightly schedule, and automatically after every 5th `compat:`/`speed:`/`security:` commit since `bcf192d`; 150-minute timeout). Without a subset it runs the full corpus. Trigger a subset or full check from Reyjakai with:
    `gh workflow run compat.yml --ref loop/conformance-gate -f subset=<id1,id2>`

## Roles
- **Helium** (lighter model in T3) is the main fixer.
- **Neon** only takes an issue that Helium failed to fix after 2 attempts (`escalate: neon` in `conformance/KNOWN_ISSUES.md`).
- **Security critic** runs only once every 5 fixes (see below). Adversarial general critic rounds are retired.

## Work queue
1. Order work by **failure cluster size** from the latest `conformance/real/results/` run: fix the root cause that unlocks the most corpus workflows first.
2. **Speed slot:** whenever the real-push median speedup is below **5x**, schedule a speed fix. Order speed work by the measured B-run time breakdown (setup, dependency install, build, test, overhead) in the latest results, biggest sink first.
   Forbidden: anything that improves the metric without helping real users. That includes corpus-specific hacks, hardcoding repo names, weakening correctness checks, and caching across different inputs.
3. **One-time housecleaning items** (do these early alongside top clusters):
   - Align tests 59 and 90 (KI-15, KI-65) to GitHub Actions' actual behavior and close them.
   - Recheck old unverified highs KI-01, KI-03, and KI-05 once; mark each `fixed`, `open` with a concrete repro, or `not reproducible`.
4. **Backlog:** medium and low findings live in the `Backlog (med & low)` section of `conformance/KNOWN_ISSUES.md`. Do not work on them unless they are part of an active corpus failure cluster.

## Fix cycle
1. Pick the top cluster (or a speed slot if real-push median speedup < 5x).
2. Fix the root cause cleanly. Add a regression test or conformance workflow that fails before the fix and passes after.
3. Run the Windows gate locally (`node conformance/run.mjs`) and run the affected corpus entries (`node conformance/real/run.mjs --subset ...`). Verify compatibility or speed improves without regressing either.
4. Commit and push once per fix attempt using the commit convention:
   - Compatibility fix: `compat: <cluster> (+N workflows)`
   - Speed fix: `speed: <short description>`
   - Security fix: `security: <short description>`
   - The "+N workflows" in a commit message must match the affected corpus entries actually flipping to match in a compat run. If they didn't flip, say so in the commit message or ledger, and don't claim them.
5. Wait for the Linux push gate (`conformance-gate.yml`) with `gh run watch`. For Linux-only clusters, trigger `compat.yml` with `-f subset=<affected-ids>` and watch it to confirm the cluster actually flips to `match` on Linux.
6. Both OSes must pass the regression gate. A pass on one OS only does not count.
7. If the first Helium attempt fails the gate on either OS, Helium gets one more try on the same issue. If it still fails after 2 Helium tries, mark it `escalate: neon` in `conformance/KNOWN_ISSUES.md` with both failed attempts and gate output, and move on (or hand it to Neon).
8. Never weaken, skip, or rewrite an expected result to make a gate pass.

## Security critic (every 5 fixes)
- Every 5 merged fixes, run one security critic focused strictly on: **secret leakage, sandbox and path escapes, and untrusted input**.
- Give it no quota and the instruction: *"Report only real, exploitable issues; zero is a fine answer."*
- Fix any real exploitable finding before resuming the cluster queue.

## Stop rule
- Stop when **compatibility is at least 90%** of the non-env-limited corpus AND the **real-push median speedup is at least 5x**.
- **25 fixes is a checkpoint, not a stop.** At 25 fixes, write a checkpoint report with both numbers (COMPAT % and real-push median speedup, plus cold and warm) and the biggest remaining time sinks, then keep going.
- When the stop rule is met, write a final report with:
  - final COMPAT % and real-push median speedup with p25/p75 and counted count (Linux full corpus + Windows subset), plus cold/warm
  - remaining failure clusters with workflow counts
  - real-push B-run time breakdown (setup, dependency install, build, test, overhead)
  - any `escalate: neon` issues and security critic outcomes

## Rules for everyone
- Work only on `loop/conformance-gate`. No push to `main`, no PR, tag, or release.
- Do not touch `C:\Users\reyja\source\repos\bloodrun`.
