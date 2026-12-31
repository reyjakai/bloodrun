import { execFile } from 'node:child_process';
import { statSync } from 'node:fs';
import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const isWin = process.platform === 'win32';
const BIN = process.env.BLOODRUN_BIN || join(process.cwd(), isWin ? 'bloodrun.exe' : 'bloodrun');
const SHELL = isWin ? 'cmd' : 'sh';
const RUNS_ON = isWin ? 'windows-latest' : 'ubuntu-latest';
const RUNS = Number(process.env.BENCH_RUNS || 5);

async function detectMajorMinor(cmd, args) {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, { timeout: 5_000 });
    const m = `${stdout}\n${stderr}`.match(/(\d+)\.(\d+)/);
    return m ? { major: m[1], minor: `${m[1]}.${m[2]}` } : null;
  } catch {
    return null;
  }
}

const median = arr => {
  const s = [...arr].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

async function timeCmd(cmd, args, opts = {}) {
  const t0 = performance.now();
  const { stdout, stderr } = await execFileAsync(cmd, args, {
    timeout: 60_000,
    maxBuffer: 10 * 1024 * 1024,
    ...opts,
  });
  return { ms: performance.now() - t0, stdout, stderr };
}

const work = await mkdtemp(join(tmpdir(), 'bloodrun-bench-'));
const cdir = await mkdtemp(join(tmpdir(), 'bloodrun-bcache-'));

try {
  // 1. Cold CLI startup (`--version`)
  const coldRuns = [];
  for (let i = 0; i < RUNS; i++) {
    coldRuns.push((await timeCmd(BIN, ['--version'])).ms);
  }

  // 2. 6-Job Multi-Stage Workflow (checkout + setup-node/python + matrix + fan-in)
  const nodeInfo = await detectMajorMinor('node', ['-v']);
  const pyInfo = await detectMajorMinor(isWin ? 'python' : 'python3', ['--version']);
  const nodeVerLine = nodeInfo ? `\n        with:\n          node-version: '${nodeInfo.major}'` : '';
  const pyVerLine = pyInfo ? `\n        with:\n          python-version: '${pyInfo.minor}'` : '';
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'app.txt'), 'hello-bloodrun');
  const wf6 = join(work, 'ci6.yml');
  const fastCmd = 'echo ok';
  await writeFile(wf6, `name: 6-Job CI Pipeline
on: [push, pull_request]
jobs:
  secret-scan:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - shell: ${SHELL}
        run: ${fastCmd}
  hygiene:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - shell: ${SHELL}
        run: ${fastCmd}
  lint-ts:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4${nodeVerLine}
      - shell: ${SHELL}
        run: ${fastCmd}
  test-py:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5${pyVerLine}
      - shell: ${SHELL}
        run: ${fastCmd}
  build-matrix:
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        target: [x64, arm64]
    steps:
      - uses: actions/checkout@v4
      - shell: ${SHELL}
        run: echo \${{ matrix.target }}
  release-check:
    needs: [secret-scan, hygiene, lint-ts, test-py, build-matrix]
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${fastCmd}
`);

  // Cold 7-job DAG (6 parallel + 1 fan-in) with native actions
  const dagColdRuns = [];
  for (let i = 0; i < RUNS; i++) {
    const r = await timeCmd(BIN, ['run', wf6, '-C', work, '-W', '6', '--json']);
    const j = JSON.parse(r.stdout);
    if (!j.ok) throw new Error('dagCold failed');
    dagColdRuns.push(r.ms);
  }

  // Warm cached re-run (`--cache`) on same 7-job DAG
  await timeCmd(BIN, ['run', wf6, '-C', work, '-W', '6', '--cache', '--cache-dir', cdir, '--json']);
  const dagCachedRuns = [];
  for (let i = 0; i < RUNS; i++) {
    const r = await timeCmd(BIN, ['run', wf6, '-C', work, '-W', '6', '--cache', '--cache-dir', cdir, '--json']);
    const j = JSON.parse(r.stdout);
    if (!j.ok) throw new Error('dagCached failed');
    dagCachedRuns.push(r.ms);
  }

  // Dry-run parse + matrix expand + DAG validate on 7-job workflow
  const dryRuns = [];
  for (let i = 0; i < RUNS; i++) {
    dryRuns.push((await timeCmd(BIN, ['run', wf6, '-C', work, '--dry-run', '--json'])).ms);
  }

  // 3. Multi-slot Self-Hosted Agent benchmark (6 concurrent jobs through real broker/acquire/timeline/logs/complete protocol)
  const agentRuns = [];
  for (let r = 0; r < RUNS; r++) {
    let baseUrl = '';
    const queue = ['j1', 'j2', 'j3', 'j4', 'j5', 'j6'];
    const srv = createServer((req, res) => {
      const chunks = [];
      req.on('data', d => chunks.push(d));
      req.on('end', () => {
        const b = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
        const u = new URL(req.url, baseUrl);
        res.setHeader('content-type', 'application/json');
        if (u.pathname === '/actions/runner-registration') {
          return res.end(JSON.stringify({ url: baseUrl, broker_url: baseUrl, run_service_url: baseUrl, token: 'T', agent_id: 'a1' }));
        }
        if (req.method === 'POST' && u.pathname === '/sessions') return res.end(JSON.stringify({ sessionId: b.sessionId }));
        if (req.method === 'DELETE' && u.pathname.startsWith('/sessions/')) return res.end('{}');
        if (u.pathname === '/message') {
          const next = queue.shift();
          if (!next) { res.statusCode = 204; return res.end(); }
          return res.end(JSON.stringify({ jobMessageId: next }));
        }
        if (u.pathname === '/acquirejob') {
          const id = b.jobMessageId;
          return res.end(JSON.stringify({
            plan: { planId: 'p1', jobId: id },
            job_name: id,
            repo_root: work,
            timeline_url: `${baseUrl}/timeline/${id}`,
            logs_url: `${baseUrl}/logs/${id}`,
            steps: [
              { id: 'co', name: 'Checkout', uses: 'actions/checkout@v4' },
              { id: 'run', name: 'Echo', shell: SHELL, run: fastCmd },
            ],
          }));
        }
        res.end('{}');
      });
    });
    await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${srv.address().port}`;
    const cfgPath = join(work, `agent-${r}.json`);
    await timeCmd(BIN, ['agent', 'config', '--url', 'https://github.com/o/r', '--token', 'T', '--api-url', baseUrl, '--config', cfgPath]);
    const ar = await timeCmd(BIN, ['agent', 'run', '--slots', '6', '--once', '--config', cfgPath, '--json']);
    const aj = JSON.parse(ar.stdout);
    srv.close();
    if (!aj.ok || aj.completed !== 6) throw new Error('agent bench failed: ' + ar.stdout);
    agentRuns.push(ar.ms);
  }

  // Built-in microbench
  const ver = (await timeCmd(BIN, ['--version'])).stdout.trim();
  const micro = (await timeCmd(BIN, ['bench'])).stdout.trim();
  const sizeBytes = statSync(BIN).size;

  const summary = {
    version: ver,
    platform: process.platform,
    arch: process.arch,
    runs: RUNS,
    binaryBytes: sizeBytes,
    binaryKiB: Number((sizeBytes / 1024).toFixed(1)),
    coldCliMs: Number(median(coldRuns).toFixed(2)),
    dryRun7JobsMs: Number(median(dryRuns).toFixed(2)),
    dag7JobsColdMs: Number(median(dagColdRuns).toFixed(2)),
    dag7JobsCachedMs: Number(median(dagCachedRuns).toFixed(2)),
    agent6ConcurrentJobsMs: Number(median(agentRuns).toFixed(2)),
    micro,
  };

  console.log(`\n=== BLOODRUN v${ver} SELF-BENCHMARK (median of ${RUNS} runs) ===`);
  console.log(`Platform: ${summary.platform}/${summary.arch} | Binary: ${summary.binaryKiB} KiB (${summary.binaryBytes} bytes)`);
  console.log(`Note: Synthetic no-op steps measuring orchestration overhead only (no competitor baselines hardcoded).`);
  console.log(`      Run 'node benchmarks/compare_oss.mjs' to benchmark installed OSS runners side-by-side.\n`);
  console.log(`| Benchmark | bloodrun v${ver} (median) |`);
  console.log('| :--- | ---: |');
  console.log(`| Cold CLI startup (--version) | ${summary.coldCliMs} ms |`);
  console.log(`| 7-job parse + matrix + DAG dry-run | ${summary.dryRun7JobsMs} ms |`);
  console.log(`| 7-job parallel DAG + native actions (cold) | ${summary.dag7JobsColdMs} ms |`);
  console.log(`| 7-job parallel DAG (--cache warm re-run) | ${summary.dag7JobsCachedMs} ms |`);
  console.log(`| Self-hosted agent: 6 concurrent jobs E2E | ${summary.agent6ConcurrentJobsMs} ms |`);
  console.log('\n' + micro);
  console.log('\nJSON:' + JSON.stringify(summary));
} finally {
  await rm(work, { recursive: true, force: true }).catch(() => {});
  await rm(cdir, { recursive: true, force: true }).catch(() => {});
}
