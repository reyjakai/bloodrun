#!/usr/bin/env node
// Reproducible side-by-side OSS GitHub Actions runner benchmark harness.
// Runs ONLY tools actually installed on this machine (zero hardcoded/fabricated baselines).
// Supported tools (auto-detected on PATH or via BLOODRUN_BIN / WRKFLW_BIN / ACT_BIN):
//   - bloodrun (Blood 0.0.28 + C23)
//   - wrkflw   (Rust, emulation mode)
//   - act      (Go, Docker container mode)
import { execFile } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { cpus, platform, arch, tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const isWin = platform() === 'win32';
const RUNS = Number(process.env.BENCH_RUNS || 5);
const RUNS_ON = isWin ? 'windows-latest' : 'ubuntu-latest';
const SHELL = isWin ? 'cmd' : 'sh';

const median = (arr) => {
  const s = [...arr].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

async function findBin(envKey, names) {
  if (process.env[envKey] && existsSync(process.env[envKey])) return process.env[envKey];
  const finder = isWin ? 'where' : 'which';
  for (const name of names) {
    try {
      const { stdout } = await execFileAsync(finder, [name], { timeout: 5_000 });
      const first = stdout.trim().split(/\r?\n/)[0]?.trim();
      if (first && existsSync(first)) return first;
    } catch {}
  }
  return null;
}

async function timeCmd(cmd, args, opts = {}) {
  const t0 = performance.now();
  const { stdout, stderr } = await execFileAsync(cmd, args, {
    timeout: 120_000,
    maxBuffer: 10 * 1024 * 1024,
    ...opts,
  });
  return { ms: performance.now() - t0, stdout, stderr };
}

async function benchRuns(fn, n = RUNS) {
  const times = [];
  for (let i = 0; i < n; i++) times.push(await fn());
  return {
    median: Number(median(times).toFixed(2)),
    min: Number(Math.min(...times).toFixed(2)),
    max: Number(Math.max(...times).toFixed(2)),
  };
}

const work = await mkdtemp(join(tmpdir(), 'bloodrun-compare-'));
const cdir = await mkdtemp(join(tmpdir(), 'bloodrun-compare-cache-'));

try {
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const wf = join(work, '.github', 'workflows', 'compare.yml');
  await writeFile(wf, `name: Compare 4-Job DAG
on: push
jobs:
  a:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo a
  b:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo b
  c:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo c
  fanin:
    needs: [a, b, c]
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo done
`);

  const bloodrunBin = await findBin('BLOODRUN_BIN', [
    join(process.cwd(), isWin ? 'bloodrun.exe' : 'bloodrun'),
    isWin ? 'bloodrun.exe' : 'bloodrun',
  ]);
  const wrkflwBin = await findBin('WRKFLW_BIN', ['wrkflw']);
  const actBin = await findBin('ACT_BIN', ['act']);

  const results = [];

  if (bloodrunBin) {
    const ver = (await timeCmd(bloodrunBin, ['--version'])).stdout.trim();
    const cli = await benchRuns(async () => (await timeCmd(bloodrunBin, ['--version'])).ms);
    const val = await benchRuns(async () => (await timeCmd(bloodrunBin, ['validate', wf])).ms);
    const cold = await benchRuns(async () => (await timeCmd(bloodrunBin, ['run', wf, '-C', work, '-W', '4', '--quiet'])).ms);
    await timeCmd(bloodrunBin, ['run', wf, '-C', work, '-W', '4', '--cache', '--cache-dir', cdir, '--quiet']);
    const warm = await benchRuns(async () => (await timeCmd(bloodrunBin, ['run', wf, '-C', work, '-W', '4', '--cache', '--cache-dir', cdir, '--quiet'])).ms);
    results.push({
      tool: `bloodrun ${ver}`,
      mode: 'native host',
      binaryMiB: Number((statSync(bloodrunBin).size / (1024 * 1024)).toFixed(2)),
      cliMs: cli.median,
      validateMs: val.median,
      dagColdMs: cold.median,
      dagWarmMs: warm.median,
    });
  }

  if (wrkflwBin && !isWin) {
    const ver = (await timeCmd(wrkflwBin, ['--version'])).stdout.trim();
    const xdg = { ...process.env, XDG_DATA_HOME: join(work, 'xdg-d'), XDG_CACHE_HOME: join(work, 'xdg-c'), XDG_CONFIG_HOME: join(work, 'xdg-g') };
    const cli = await benchRuns(async () => (await timeCmd(wrkflwBin, ['--version'], { env: xdg })).ms);
    const val = await benchRuns(async () => (await timeCmd(wrkflwBin, ['validate', wf], { env: xdg })).ms);
    const cold = await benchRuns(async () => (await timeCmd(wrkflwBin, ['run', wf, '--runtime', 'emulation', '--no-record'], { cwd: work, env: xdg })).ms);
    results.push({
      tool: ver,
      mode: 'emulation',
      binaryMiB: Number((statSync(wrkflwBin).size / (1024 * 1024)).toFixed(2)),
      cliMs: cli.median,
      validateMs: val.median,
      dagColdMs: cold.median,
      dagWarmMs: null,
    });
  }

  if (actBin && !isWin) {
    const ver = (await timeCmd(actBin, ['--version'])).stdout.trim();
    const cli = await benchRuns(async () => (await timeCmd(actBin, ['--version'])).ms);
    let dryMs = null;
    try {
      const dry = await benchRuns(async () => (await timeCmd(actBin, ['-n', '-W', wf], { cwd: work })).ms);
      dryMs = dry.median;
    } catch {}
    results.push({
      tool: ver,
      mode: 'docker',
      binaryMiB: Number((statSync(actBin).size / (1024 * 1024)).toFixed(2)),
      cliMs: cli.median,
      validateMs: dryMs,
      dagColdMs: null,
      dagWarmMs: null,
    });
  }

  console.log(`\n=== REPRODUCIBLE OSS RUNNER COMPARISON (median of ${RUNS} runs) ===`);
  console.log(`Host: ${platform()}/${arch()} | CPUs: ${cpus().length} (${cpus()[0]?.model || 'unknown'})`);
  console.log('Note: Compares synthetic 4-job no-op DAG orchestration overhead only. Tools not installed on PATH are omitted.\n');
  console.log('| Runner | Mode | Binary (MiB) | CLI `--version` | Validate/Dry-Run | 4-Job DAG Cold | 4-Job DAG Warm (`--cache`) |');
  console.log('| :--- | :--- | ---: | ---: | ---: | ---: | ---: |');
  for (const r of results) {
    console.log(`| ${r.tool} | ${r.mode} | ${r.binaryMiB} | ${r.cliMs} ms | ${r.validateMs ?? 'n/a'} ms | ${r.dagColdMs ?? 'n/a'} ms | ${r.dagWarmMs !== null ? `${r.dagWarmMs} ms` : 'no step cache'} |`);
  }
  console.log('\nJSON:' + JSON.stringify({ host: { platform: platform(), arch: arch(), cpus: cpus().length }, runs: RUNS, results }));
} finally {
  await rm(work, { recursive: true, force: true }).catch(() => {});
  await rm(cdir, { recursive: true, force: true }).catch(() => {});
}
