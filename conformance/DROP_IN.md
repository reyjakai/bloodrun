# What "drop-in" means for bloodrun

This is the fixed list critics test against. A workflow that only uses **supported** features must give the same job conclusions, step outcomes, outputs and log lines as GitHub Actions. Status is based on README v0.12.0 (`3172ea2`) and the code; the conformance workflows check the supported rows.

Status: **supported** = must match GitHub Actions. **partial** = works with known gaps, listed. **unsupported** = documented non-goal for now; must fail closed (loud error), never pass silently.

| Feature | Status | Notes |
|---|---|---|
| `run:` steps, default shell | supported | bash on Linux, PowerShell on Windows, as on GitHub |
| `shell: bash` on Windows | supported | must use Git Bash, not WSL `System32\bash.exe` |
| Step and job `env:`, workflow `env:` | supported | |
| Expressions `${{ }}`: `github`, `env`, `matrix`, `needs`, `steps`, `secrets`, `vars`, `inputs` | supported | |
| Expression functions: `contains`, `startsWith`, `endsWith`, `format`, `join`, `toJSON`, `fromJSON`, `hashFiles` | supported | edge cases tracked in KNOWN_ISSUES |
| Status functions `success()`, `failure()`, `always()`, `cancelled()` | supported | |
| Step and job `if:` | supported | a step with no `if:` runs only when prior steps succeeded |
| `strategy.matrix` with `include` / `exclude` | supported | |
| `strategy.fail-fast`, `strategy.max-parallel` | partial | critics found expression handling gaps in earlier rounds |
| `needs:` and `needs.<job>.outputs` / `.result` | supported | |
| Job `outputs:` from step outputs (`GITHUB_OUTPUT`) | supported | |
| `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_STEP_SUMMARY` | supported | |
| Local composite actions (`uses: ./...`, `$/...`) | supported | |
| Local JavaScript actions (`node20`/`node24`) | supported | |
| `actions/checkout@v4` (same repo) | supported | native fast path |
| `actions/setup-node`, `actions/setup-python` | partial | missing or mismatched versions fail closed |
| JavaScript marketplace actions (`node20`/`node24`) | partial | fetched from GitHub; needs network |
| `docker://` actions | partial | needs Docker |
| `actions/cache` | supported | |
| Step cache `--cache` (bloodrun's own) | partial | opt-in; smart-cache false greens tracked in KNOWN_ISSUES |
| `actions/upload-artifact` / `download-artifact` | supported | |
| `secrets.*` and log masking, `-s KEY=VAL` | supported | |
| `continue-on-error:` (step and job) | supported | |
| Step and job `timeout-minutes:` | supported | |
| `defaults.run.shell`, `defaults.run.working-directory`, step `working-directory:` | supported | |
| `jobs.<id>.services:` | supported | Linux with Docker only |
| Workflow `concurrency:` | supported | server mode |
| `on:` push, pull_request, workflow_dispatch, schedule, deployment_status | supported | server mode |
| `permissions:` | partial | `id-token: write` fails closed |
| Reusable workflows (`jobs.<id>.uses:`, `workflow_call`) | unsupported | fails closed |
| Job-level `container:` | unsupported | fails closed |
| `environment:` protection rules and environment secrets | unsupported | fails closed unless `--allow-unsupported-actions` |
| OIDC `id-token: write` | unsupported | fails closed |
| Job-level `concurrency:` | unsupported | |
| `workflow_run`, `issue_comment`, `merge_group` triggers | unsupported | |
| Cross-repo or custom-ref `actions/checkout` | unsupported | fails closed |
| Cross-OS `runs-on:` (e.g. `windows-*` on Linux) | unsupported | fails closed |
| `--sandbox` on Windows/macOS | unsupported | exits 126 |
| GitHub's runner protocol for `bloodrun agent` | unsupported | bloodrun uses its own `/api/agent/*` protocol |
