# Bounded review loop

Branch: `loop/conformance-gate`. Gate: `node conformance/run.mjs` from the repo root (or `conformance/run` on Linux). It builds bloodrun if needed, runs the full test suite, runs every workflow in `conformance/workflows/`, compares against `conformance/expected/`, writes `conformance/results/<os>-<timestamp>.json`, prints one GATE line, and exits nonzero on failure.

## Where the gate runs
- Windows: run locally on Reyjakai in `C:\Users\reyja\source\repos\bloodrun-loop`: `node conformance/run.mjs`.
- Linux: runs automatically in CI on every push to `loop/conformance-gate`, on the self-hosted Orthanc runner (`.github/workflows/conformance-gate.yml`, job `conformance-gate (linux)`). It can also be run by hand on Orthanc in `~/source/repos/bloodrun-loop`.
- After each push, wait for the Linux run from Reyjakai:
  `gh run list --branch loop/conformance-gate --workflow conformance-gate.yml --limit 5`
  `gh run watch <run-id> --exit-status`
  Then read the GATE line with `gh run view <run-id> --log` or the uploaded `conformance-results-linux-<sha>` artifact. A Linux failure counts as a failed attempt, the same as a Windows failure.

## Roles
- Critics review. They do not fix.
- Helium (lighter model in T3) is the main fixer.
- Neon only takes an issue that Helium could not fix.

## Round
1. Critics get `conformance/DROP_IN.md` and `conformance/KNOWN_ISSUES.md`. They report only new findings, each with a severity (high, med, low) and a reproduction. Anything already in the ledger, or a documented non-goal in DROP_IN.md, is not a new finding.
2. Add every new finding to KNOWN_ISSUES.md with the round number.
3. Only high findings are fixed that round. Med and low stay in the ledger as `open`.
4. Each high finding gets one Helium attempt. Helium fixes that one issue, adds or extends a conformance workflow or test that fails before the fix and passes after, and runs the Windows gate locally.
5. Helium commits and pushes once per fix attempt, with a message like `loop rN: KI-xx <short description>`, so each round is visible in the history. Then it waits for the automatic Linux CI run as described above.
6. The fix must pass the gate on both operating systems: Windows on Reyjakai and Linux on Orthanc (CI). A pass on one OS only does not count.
7. If the first Helium attempt fails the gate on either OS, Helium gets one more try on the same issue. If it still fails after 2 Helium tries, set its status to `escalate: neon` in KNOWN_ISSUES.md and hand that issue to Neon with both failed attempts and their gate output. Neon fixes only that issue, under the same both-OS gate.
8. Do not weaken, skip, or rewrite an expected result to make the gate pass. If an expected result is wrong about GitHub Actions behavior, say so in the ledger and leave the gate red until it is agreed.

## Stop
- Stop when 2 consecutive rounds find no new high finding, or after 8 rounds, whichever comes first.
- Then write a final report: rounds run, gate result per OS, ledger by severity and status, every `escalate: neon` issue and its outcome.

## Rules for everyone
- Work only on `loop/conformance-gate` or a branch off it. No push to main, no PR, tag, or release.
- Do not touch `C:\Users\reyja\source\repos\bloodrun`.
