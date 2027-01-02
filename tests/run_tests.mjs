import assert from 'node:assert/strict';
import { execFile, spawn, spawnSync } from 'node:child_process';
import { createHash, createHmac, createVerify, generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { chmod, mkdtemp, rm, writeFile, mkdir, readFile, readdir, rename, stat, symlink, utimes } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createConnection, createServer as createTcpServer } from 'node:net';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const isWin = process.platform === 'win32';
const BIN = process.env.BLOODRUN_BIN || join(process.cwd(), isWin ? 'bloodrun.exe' : 'bloodrun');
const SHELL = isWin ? 'powershell' : 'bash';
const RUNS_ON = isWin ? 'windows-latest' : 'ubuntu-latest';

async function runBr(args, opts = {}) {
  try {
    const { stdout, stderr } = await execFileAsync(BIN, args, {
      timeout: 30_000,
      maxBuffer: 10 * 1024 * 1024,
      ...opts,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: typeof err.code === 'number' ? err.code : 1, stdout: err.stdout || '', stderr: err.stderr || '' };
  }
}

async function mkWork(t) {
  const dir = await mkdtemp(join(tmpdir(), 'bloodrun-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }).catch(() => {}));
  return dir;
}

async function initGitRepo(dir) {
  await execFileAsync('git', ['init'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'Bloodrun Test'], { cwd: dir });
  await execFileAsync('git', ['add', '-A'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });
}

test('1. CLI --version, --help, and bench work cleanly', async () => {
  const v = await runBr(['--version']);
  assert.equal(v.code, 0);
  assert.equal(v.stdout.trim(), '0.12.0');
  const h = await runBr(['--help']);
  assert.equal(h.code, 0);
  assert.match(h.stdout, /bloodrun 0\.12\.0/);
  const b = await runBr(['bench']);
  assert.equal(b.code, 0);
  assert.match(b.stdout, /YAML workflow parse/);
  assert.match(b.stdout, /Expression eval/);
});

test('2. YAML validation rejects cycles and unknown needs targets', async (t) => {
  const dir = await mkWork(t);
  const cyc = join(dir, 'cycle.yml');
  await writeFile(cyc, `name: Cycle
on: push
jobs:
  a:
    needs: b
    runs-on: ubuntu-latest
    steps:
      - run: echo a
  b:
    needs: a
    runs-on: ubuntu-latest
    steps:
      - run: echo b
`);
  const r1 = await runBr(['validate', cyc]);
  assert.equal(r1.code, 1);
  assert.match(r1.stderr, /cycle detected/i);

  const bad = join(dir, 'missing-need.yml');
  await writeFile(bad, `name: Missing
on: push
jobs:
  a:
    needs: ghost
    runs-on: ubuntu-latest
    steps:
      - run: echo a
`);
  const r2 = await runBr(['validate', bad]);
  assert.equal(r2.code, 1);
  assert.match(r2.stderr, /unknown job 'ghost'/i);
});

test('3. Matrix expansion (Cartesian + exclude + include) & expression engine', async (t) => {
  const dir = await mkWork(t);
  await writeFile(join(dir, 'lock.txt'), 'bloodrun-lock-v1');
  const wf = join(dir, 'matrix.yml');
  await writeFile(wf, `name: Matrix & Expr
on: push
env:
  GLOBAL_TAG: alpha
jobs:
  build:
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        os: [linux, windows]
        ver: [20, 22]
        exclude:
          - os: windows
            ver: 20
        include:
          - os: linux
            ver: 22
            extra: fast
          - os: macos
            ver: 24
            extra: arm64
    steps:
      - id: calc
        shell: ${SHELL}
        run: |
          ${isWin
            ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "tag=\${{ format('{0}-{1}-{2}', matrix.os, matrix.ver, matrix.extra) }}"`
            : `echo "tag=\${{ format('{0}-{1}-{2}', matrix.os, matrix.ver, matrix.extra) }}" >> "$GITHUB_OUTPUT"`}
          ${isWin
            ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "hash=\${{ hashFiles('lock.txt') }}"`
            : `echo "hash=\${{ hashFiles('lock.txt') }}" >> "$GITHUB_OUTPUT"`}
      - name: Check expr functions
        if: \${{ contains(steps.calc.outputs.tag, matrix.os) && startsWith(env.GLOBAL_TAG, 'alp') && endsWith(env.GLOBAL_TAG, 'ha') && fromJSON('{"ok":true}').ok == true }}
        shell: ${SHELL}
        run: echo "ok-\${{ steps.calc.outputs.tag }}"
    outputs:
      tag: \${{ steps.calc.outputs.tag }}
      hash: \${{ steps.calc.outputs.hash }}
`);
  const l = await runBr(['list', wf, '--json']);
  assert.equal(l.code, 0, l.stderr);
  const listed = JSON.parse(l.stdout);
  assert.equal(listed.workflows[0].jobs.length, 4); // 2*2 - 1 excluded + 1 new included = 4

  const r = await runBr(['run', wf, '-C', dir, '--json', '-W', '4']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.ok, true);
  assert.equal(rep.workflows[0].passed, 4);
  const tags = rep.workflows[0].jobs.map(j => j.outputs.tag).sort();
  assert.deepEqual(tags, ['linux-20-', 'linux-22-fast', 'macos-24-arm64', 'windows-22-']);
  // All 4 jobs computed the exact same SHA-256 hashFiles('lock.txt')!
  const hashes = new Set(rep.workflows[0].jobs.map(j => j.outputs.hash));
  assert.equal(hashes.size, 1);
  assert.equal([...hashes][0].length, 64);
});

test('4. Parallel DAG execution runs 4 independent jobs concurrently and passes needs outputs', async (t) => {
  const dir = await mkWork(t);
  const sleepCmd = isWin ? 'Start-Sleep -Milliseconds 300' : 'sleep 0.3';
  const outCmd = (val) => isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "val=${val}"`
    : `echo "val=${val}" >> "$GITHUB_OUTPUT"`;
  const wf = join(dir, 'dag.yml');
  await writeFile(wf, `name: Parallel DAG
on: push
jobs:
  j1:
    runs-on: ${RUNS_ON}
    outputs:
      v: \${{ steps.s.outputs.val }}
    steps:
      - id: s
        shell: ${SHELL}
        run: |
          ${sleepCmd}
          ${outCmd('one')}
  j2:
    runs-on: ${RUNS_ON}
    outputs:
      v: \${{ steps.s.outputs.val }}
    steps:
      - id: s
        shell: ${SHELL}
        run: |
          ${sleepCmd}
          ${outCmd('two')}
  j3:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${sleepCmd}
  j4:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${sleepCmd}
  join:
    needs: [j1, j2, j3, j4]
    runs-on: ${RUNS_ON}
    outputs:
      combined: \${{ steps.c.outputs.val }}
    steps:
      - id: c
        shell: ${SHELL}
        run: ${outCmd('${{ needs.j1.outputs.v }}+${{ needs.j2.outputs.v }}')}
`);
  const t0 = performance.now();
  const r = await runBr(['run', wf, '-C', dir, '--json', '-W', '4']);
  const elapsed = performance.now() - t0;
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.workflows[0].passed, 5);
  const joinJob = rep.workflows[0].jobs.find(j => j.id === 'join');
  assert.equal(joinJob.outputs.combined, 'one+two');
  // 4 x 300ms serially would be >= 1200ms + shell startup; parallel should finish well under 1150ms (even on Windows PowerShell!)
  // Wait: PowerShell startup on Win can take ~150-250ms, so 4 parallel + 1 join = 2 waves (~750ms) vs 5 waves (~2200ms)
  assert.ok(elapsed < 2000, `Expected parallel DAG (<2000ms), took ${elapsed.toFixed(0)}ms`);
});

test('5. GITHUB_ENV (single + multiline), GITHUB_PATH, secret masking, ::add-mask::, and if: failure()/always()', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'commands.yml');
  const setEnvAndMask = isWin
    ? `Add-Content -Path $env:GITHUB_ENV -Value "MY_VAR=hello_world"
Add-Content -Path $env:GITHUB_ENV -Value "MULTI<<EOF\`nline1\`nline2\`nEOF"
Write-Output "::add-mask::DYNAMIC_SECRET_999"
Write-Output "leaking \${{ secrets.API_KEY }} and DYNAMIC_SECRET_999"`
    : `echo "MY_VAR=hello_world" >> "$GITHUB_ENV"
{ echo "MULTI<<EOF"; echo "line1"; echo "line2"; echo "EOF"; } >> "$GITHUB_ENV"
echo "::add-mask::DYNAMIC_SECRET_999"
echo "leaking \${{ secrets.API_KEY }} and DYNAMIC_SECRET_999"`;

  const verifyEnv = isWin
    ? `if ($env:MY_VAR -ne 'hello_world') { exit 1 }
if (-not ($env:MULTI -match 'line1' -and $env:MULTI -match 'line2')) { exit 2 }
Write-Output "env-ok"`
    : `test "$MY_VAR" = "hello_world"
printf '%s' "$MULTI" | grep -q line1
printf '%s' "$MULTI" | grep -q line2
echo "env-ok"`;

  await writeFile(wf, `name: Runner Commands & Masking
on: push
jobs:
  sec:
    runs-on: ${RUNS_ON}
    steps:
      - name: Set env & emit masked secrets
        shell: ${SHELL}
        run: |
          ${setEnvAndMask.split('\n').join('\n          ')}
      - name: Verify propagated env
        shell: ${SHELL}
        run: |
          ${verifyEnv.split('\n').join('\n          ')}
      - name: Intentional failure
        continue-on-error: false
        shell: ${SHELL}
        run: exit 1
      - name: Should be skipped
        shell: ${SHELL}
        run: echo never
      - name: Runs on failure
        if: failure()
        shell: ${SHELL}
        run: echo caught-failure
      - name: Always runs
        if: always()
        shell: ${SHELL}
        run: echo always-ran
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', 'API_KEY=SUPER_TOP_SECRET_123']);
  assert.equal(r.code, 1); // job failed intentionally
  assert.ok(!r.stdout.includes('SUPER_TOP_SECRET_123'), 'Secret API_KEY leaked into stdout!');
  assert.ok(!r.stdout.includes('DYNAMIC_SECRET_999'), 'Dynamic ::add-mask:: secret leaked into stdout!');
  assert.match(r.stdout, /leaking \*\*\* and \*\*\*/);
  assert.match(r.stdout, /env-ok/);
  assert.match(r.stdout, /caught-failure/);
  assert.match(r.stdout, /always-ran/);
  assert.ok(!r.stdout.includes('never\n'));
});

test('6. Native built-in actions: checkout, setup-node, cache (miss -> hit), upload/download artifact', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'dist'), { recursive: true });
  await writeFile(join(dir, 'dist', 'hello.txt'), 'artifact-payload-42');

  const wf = join(dir, 'native-actions.yml');
  await writeFile(wf, `name: Native Actions
on: push
jobs:
  produce:
    runs-on: ${RUNS_ON}
    outputs:
      hit: \${{ steps.c.outputs.cache-hit }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - id: c
        uses: actions/cache@v4
        with:
          path: dist
          key: dist-key-v1
      - uses: actions/upload-artifact@v4
        with:
          name: build-out
          path: dist
  consume:
    needs: produce
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: build-out
          path: restored-dist
      - shell: ${SHELL}
        run: ${isWin ? `if ((Get-Content restored-dist\\hello.txt) -ne 'artifact-payload-42') { exit 1 }` : `test "$(cat restored-dist/hello.txt)" = "artifact-payload-42"`}
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const rep1 = JSON.parse(r1.stdout);
  assert.equal(rep1.workflows[0].passed, 2);
  const prod1 = rep1.workflows[0].jobs.find(j => j.id === 'produce');
  assert.equal(prod1.outputs.hit, 'false');
  assert.equal(prod1.steps[0].native, true);

  // Second run: actions/cache hits natively!
  const r2 = await runBr(['run', wf, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
  const prod2 = rep2.workflows[0].jobs.find(j => j.id === 'produce');
  assert.equal(prod2.outputs.hit, 'true');
});

test('7. Content-addressed SHA-256 step cache (--cache) skips unchanged steps & replays outputs', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(dir, 'src.txt'), 'v1');
  const sleepCmd = isWin ? 'Start-Sleep -Milliseconds 350' : 'sleep 0.35';
  const outCmd = isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "res=computed-ok"`
    : `echo "res=computed-ok" >> "$GITHUB_OUTPUT"`;
  const wf = join(dir, 'cached.yml');
  await writeFile(wf, `name: Step Cache
on: push
jobs:
  build:
    runs-on: ${RUNS_ON}
    outputs:
      res: \${{ steps.work.outputs.res }}
    steps:
      - id: work
        shell: ${SHELL}
        run: |
          ${sleepCmd}
          ${outCmd}
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const rep1 = JSON.parse(r1.stdout);
  assert.equal(rep1.workflows[0].jobs[0].steps[0].cached, false);
  assert.equal(rep1.workflows[0].jobs[0].outputs.res, 'computed-ok');

  // Re-run with --cache: instant cache HIT + outputs replayed!
  const t0 = performance.now();
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  const cachedMs = performance.now() - t0;
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
  assert.equal(rep2.workflows[0].jobs[0].steps[0].cached, true);
  assert.equal(rep2.workflows[0].jobs[0].outputs.res, 'computed-ok');
  assert.ok(cachedMs < 250, `Expected cached re-run <250ms, took ${cachedMs.toFixed(1)}ms`);

  // Mutate workspace file -> cache invalidates cleanly!
  await writeFile(join(dir, 'src.txt'), 'v2-changed-content');
  const r3 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0);
  const rep3 = JSON.parse(r3.stdout);
  assert.equal(rep3.workflows[0].jobs[0].steps[0].cached, false);

  // Cache stats & clear
  const st = await runBr(['cache', 'stats', '--cache-dir', cdir]);
  assert.equal(st.code, 0);
  assert.match(st.stdout, /Entries:\s+[1-9]/);
  const cl = await runBr(['cache', 'clear', '--cache-dir', cdir]);
  assert.equal(cl.code, 0);
});

test('8. Self-hosted GitHub Actions agent protocol (config + 4 concurrent slots + acquire/timeline/logs/complete)', async (t) => {
  const dir = await mkWork(t);
  const cfgPath = join(dir, 'agent.json');

  let baseUrl = '';
  let regCalls = 0;
  const sessions = new Set();
  const closedSessions = new Set();
  const pendingJobs = ['job-1', 'job-2', 'job-3', 'job-4'];
  const acquired = new Set();
  const completed = [];
  const timelineUpdates = [];
  const uploadedLogs = [];

  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', d => chunks.push(d));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      const u = new URL(req.url, baseUrl);
      res.setHeader('content-type', 'application/json');

      if (req.method === 'POST' && u.pathname === '/actions/runner-registration') {
        regCalls++;
        assert.equal(req.headers.authorization, 'RemoteAuth REG_TOKEN_TEST');
        res.end(JSON.stringify({
          url: baseUrl,
          broker_url: baseUrl,
          run_service_url: baseUrl,
          token: 'OAUTH_SESSION_TOKEN_XYZ',
          agent_id: 'agent-42',
        }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/sessions') {
        sessions.add(body.sessionId);
        res.end(JSON.stringify({ sessionId: body.sessionId }));
        return;
      }
      if (req.method === 'DELETE' && u.pathname.startsWith('/sessions/')) {
        closedSessions.add(u.pathname.slice('/sessions/'.length));
        res.end(JSON.stringify({ closed: true }));
        return;
      }
      if (req.method === 'GET' && u.pathname === '/message') {
        const next = pendingJobs.shift();
        if (!next) { res.statusCode = 204; res.end(); return; }
        res.end(JSON.stringify({ jobMessageId: next }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/acquirejob') {
        const id = body.jobMessageId;
        if (acquired.has(id)) { res.statusCode = 409; res.end('{}'); return; }
        acquired.add(id);
        const cmd = isWin
          ? `Write-Output "secret=\${{ secrets.S }} id=${id}"; Add-Content -Path $env:GITHUB_OUTPUT -Value "done=${id}"`
          : `echo "secret=\${{ secrets.S }} id=${id}"; echo "done=${id}" >> "$GITHUB_OUTPUT"`;
        res.end(JSON.stringify({
          plan: { planId: 'plan-1', jobId: id },
          job_name: id,
          timeline_url: `${baseUrl}/timeline/${id}`,
          logs_url: `${baseUrl}/logs/${id}`,
          secrets: { S: 'AGENT_SECRET_777' },
          variables: { AGENT_JOB: id },
          steps: [
            { id: 'run', name: `Execute ${id}`, shell: SHELL, run: cmd },
          ],
        }));
        return;
      }
      if (req.method === 'PATCH' && u.pathname.startsWith('/timeline/')) {
        timelineUpdates.push({ path: u.pathname, body });
        res.end('{}');
        return;
      }
      if (req.method === 'POST' && u.pathname.startsWith('/logs/')) {
        uploadedLogs.push(body.log || '');
        res.end('{}');
        return;
      }
      if (req.method === 'POST' && u.pathname === '/completejob') {
        completed.push(body);
        res.end('{"ok":true}');
        return;
      }
      res.statusCode = 404;
      res.end('{"error":"not found"}');
    });
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  // 1. Register agent
  const cfgRes = await runBr([
    'agent', 'config',
    '--url', 'https://github.com/reyjakai/bloodrun',
    '--token', 'REG_TOKEN_TEST',
    '--name', 'bloodrun-test-node',
    '--labels', 'self-hosted,bloodrun',
    '--api-url', baseUrl,
    '--config', cfgPath,
  ]);
  assert.equal(cfgRes.code, 0, cfgRes.stderr + cfgRes.stdout);
  assert.equal(regCalls, 1);

  // 2. Check status
  const stRes = await runBr(['agent', 'status', '--config', cfgPath]);
  assert.equal(stRes.code, 0);
  assert.match(stRes.stdout, /bloodrun-test-node/);

  // 3. Run 4 concurrent slots in ONE bloodrun process!
  const runRes = await runBr(['agent', 'run', '--slots', '4', '--once', '--config', cfgPath, '--json']);
  assert.equal(runRes.code, 0, runRes.stderr + runRes.stdout);
  const summary = JSON.parse(runRes.stdout);
  assert.equal(summary.ok, true);
  assert.equal(summary.slots, 4);
  assert.equal(summary.completed, 4);
  assert.equal(summary.failed, 0);

  assert.equal(sessions.size, 4);
  assert.equal(closedSessions.size, 4);
  assert.equal(completed.length, 4);
  assert.ok(completed.every(c => c.conclusion === 'success'));
  assert.equal(timelineUpdates.length, 8); // 4 jobs * (in_progress + completed)
  assert.equal(uploadedLogs.length, 4);
  for (const log of uploadedLogs) {
    assert.ok(!log.includes('AGENT_SECRET_777'), 'Agent leaked secret into uploaded logs!');
    assert.match(log, /secret=\*\*\*/);
  }
});

test('9. Real-world complex multi-job CI workflow parses, validates, graphs & dry-runs cleanly', async (t) => {
  const dir = await mkWork(t);
  const wfPath = join(dir, 'ci.yml');
  if (true) {
    await writeFile(wfPath, `name: Complex Real-World CI
on:
  push:
    branches: [main, 'release/**']
    paths-ignore: ['docs/**', '**.md']
  pull_request:
    types: [opened, synchronize, reopened]
concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  lint:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - name: "Lint #1"
        run: npm run lint
  build:
    runs-on: ${RUNS_ON}
    strategy:
      fail-fast: false
      matrix:
        target: [web, api]
    steps:
      - uses: actions/checkout@v4
      - run: echo building \${{ matrix.target }}
  e2e:
    runs-on: ${RUNS_ON}
    needs: [lint, build]
    steps:
      - uses: actions/checkout@v4
      - run: echo running e2e
`);
  }
  const v = await runBr(['validate', wfPath]);
  assert.equal(v.code, 0, v.stderr);
  assert.match(v.stdout, /VALID .* \(\d+ jobs\)/);
  const g = await runBr(['graph', wfPath]);
  assert.equal(g.code, 0);
  assert.match(g.stdout, /flowchart LR/);
  const d = await runBr(['run', wfPath, '--dry-run', '--json']);
  assert.equal(d.code, 0, d.stderr);
  const rep = JSON.parse(d.stdout);
  assert.equal(rep.ok, true);
});

test('10. Security: path traversal rejected in actions/workdir & same-file checkout preserves files', async (t) => {
  const dir = await mkWork(t);
  await writeFile(join(dir, 'precious.txt'), 'do-not-delete');

  // 10a: actions/checkout with path: "." must NOT delete repo files!
  const wfDot = join(dir, 'co-dot.yml');
  await writeFile(wfDot, `name: Checkout Dot
on: push
jobs:
  co:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
        with:
          path: '.'
      - shell: ${SHELL}
        run: ${isWin ? `if ((Get-Content precious.txt) -ne 'do-not-delete') { exit 1 }` : `test "$(cat precious.txt)" = "do-not-delete"`}
`);
  const rDot = await runBr(['run', wfDot, '-C', dir, '--json']);
  assert.equal(rDot.code, 0, rDot.stderr + rDot.stdout);

  // 10b: artifact name traversal, artifact path traversal, and working-directory escape must all fail closed!
  const wfEsc = join(dir, 'escape.yml');
  await writeFile(wfEsc, `name: Traversal Checks
on: push
jobs:
  bad_name:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: '../evil'
          path: 'precious.txt'
  bad_path:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: 'ok'
          path: '../outside.txt'
  bad_wd:
    runs-on: ${RUNS_ON}
    steps:
      - working-directory: '../outside'
        shell: ${SHELL}
        run: echo nope
`);
  const rEsc = await runBr(['run', wfEsc, '-C', dir, '--json']);
  assert.equal(rEsc.code, 1);
  const repEsc = JSON.parse(rEsc.stdout);
  assert.equal(repEsc.workflows[0].failed, 3);
  assert.equal(repEsc.workflows[0].passed, 0);
});

test('11. Security: multiline secret masking redacts every non-trivial line', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'multiline-sec.yml');
  const cmd = isWin
    ? `Write-Output "LINE_A=SECRET_LINE_ONE_XYZ"; Write-Output "LINE_B=SECRET_LINE_TWO_ABC"`
    : `echo "LINE_A=SECRET_LINE_ONE_XYZ"; echo "LINE_B=SECRET_LINE_TWO_ABC"`;
  await writeFile(wf, `name: Multiline Secret
on: push
jobs:
  m:
    runs-on: ${RUNS_ON}
    steps:
      - name: Print multiline secret
        shell: ${SHELL}
        run: ${cmd}
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', 'PEM=SECRET_LINE_ONE_XYZ\nSECRET_LINE_TWO_ABC']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.ok(!r.stdout.includes('SECRET_LINE_ONE_XYZ'), 'Line 1 of multiline secret leaked!');
  assert.ok(!r.stdout.includes('SECRET_LINE_TWO_ABC'), 'Line 2 of multiline secret leaked!');
  assert.match(r.stdout, /LINE_A=\*\*\*/);
  assert.match(r.stdout, /LINE_B=\*\*\*/);
});

test('12. -C/--workdir resolves relative workflow paths against workdir', async (t) => {
  const dir = await mkWork(t);
  await mkdir(join(dir, '.github', 'workflows'), { recursive: true });
  await writeFile(join(dir, '.github', 'workflows', 'rel.yml'), `name: RelWorkdir
on: push
jobs:
  only_here:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo rel-ok
`);
  const v = await runBr(['validate', '.github/workflows/rel.yml', '-C', dir]);
  assert.equal(v.code, 0, v.stderr + v.stdout);
  const l = await runBr(['list', '.github/workflows/rel.yml', '-C', dir, '--json']);
  assert.equal(l.code, 0, l.stderr);
  const parsed = JSON.parse(l.stdout);
  assert.equal(parsed.workflows[0].name, 'RelWorkdir');
  assert.equal(parsed.workflows[0].jobs[0].id, 'only_here');
});

test('13. --cache detects deeply nested file edits and avoids self-poisoning on ignored build outputs', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'docs', 'sub'), { recursive: true });
  await writeFile(join(dir, '.gitignore'), 'build-out.bin\n');
  await writeFile(join(dir, 'docs', 'sub', 'nested.txt'), 'v1');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'nested-cache.yml');
  const cmd = isWin
    ? `Set-Content -Path build-out.bin -Value "artifact"; Get-Content docs\\sub\\nested.txt`
    : `echo artifact > build-out.bin; cat docs/sub/nested.txt`;
  await writeFile(wf, `name: Nested Cache
on: push
jobs:
  check:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${cmd}
`);

  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Re-run immediately after build-out.bin (gitignored) was created -> MUST HIT CACHE!
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].cached, true);

  // Mutate deeply nested tracked file -> MUST INVALIDATE CACHE!
  await writeFile(join(dir, 'docs', 'sub', 'nested.txt'), 'v2-changed');
  const r3 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.equal(JSON.parse(r3.stdout).workflows[0].jobs[0].steps[0].cached, false);
});

test('14. Unsupported third-party uses: fails closed by default and marks unsupported with --allow-unsupported-actions', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'thirdparty.yml');
  await writeFile(wf, `name: Third Party
on: push
jobs:
  sec:
    runs-on: ${RUNS_ON}
    steps:
      - uses: nonexistent-org/nonexistent-action@v999
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r1.code, 1);
  const rep1 = JSON.parse(r1.stdout);
  assert.equal(rep1.workflows[0].failed, 1);
  assert.match(rep1.workflows[0].jobs[0].error, /unsupported third-party action/i);

  const r2 = await runBr(['run', wf, '-C', dir, '--allow-unsupported-actions', '--json']);
  assert.equal(r2.code, 0);
  const rep2 = JSON.parse(r2.stdout);
  assert.equal(rep2.workflows[0].passed, 1);
  assert.equal(rep2.workflows[0].jobs[0].steps[0].outcome, 'unsupported');
});

test('15. Local composite action (action.yml using: composite) runs sub-steps, defaults & outputs', async (t) => {
  const dir = await mkWork(t);
  const actDir = join(dir, '.github', 'actions', 'greet');
  await mkdir(actDir, { recursive: true });
  await writeFile(join(actDir, 'action.yml'), `name: Greet Composite
inputs:
  who:
    default: 'world'
  prefix:
    default: 'hi'
outputs:
  msg:
    value: \${{ steps.gen.outputs.line }}
runs:
  using: composite
  steps:
    - id: gen
      shell: ${SHELL}
      run: ${isWin
        ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "line=\${{ inputs.prefix }}-\${{ inputs.who }}"`
        : `echo "line=\${{ inputs.prefix }}-\${{ inputs.who }}" >> "$GITHUB_OUTPUT"`}
`);
  const wf = join(dir, 'comp.yml');
  await writeFile(wf, `name: Composite Test
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      greeting: \${{ steps.g.outputs.msg }}
    steps:
      - id: g
        uses: ./.github/actions/greet
        with:
          who: bloodrun
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.workflows[0].jobs[0].outputs.greeting, 'hi-bloodrun');
});

test('16. Local Node.js action (action.yml using: node20) injects INPUT_* & captures GITHUB_OUTPUT', async (t) => {
  const dir = await mkWork(t);
  const actDir = join(dir, '.github', 'actions', 'js-tool');
  await mkdir(actDir, { recursive: true });
  await writeFile(join(actDir, 'action.yml'), `name: JS Tool
inputs:
  target-name:
    default: 'default'
runs:
  using: node20
  main: index.mjs
`);
  await writeFile(join(actDir, 'index.mjs'), `import { appendFileSync } from 'node:fs';
const who = process.env['INPUT_TARGET-NAME'] || 'missing';
appendFileSync(process.env.GITHUB_OUTPUT, 'echoed=' + who.toUpperCase() + '\\n');
`);
  const wf = join(dir, 'js-act.yml');
  await writeFile(wf, `name: Node Action Test
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      res: \${{ steps.t.outputs.echoed }}
    steps:
      - id: t
        uses: ./.github/actions/js-tool
        with:
          target-name: bloodrun-v3
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.workflows[0].jobs[0].outputs.res, 'BLOODRUN-V3');
});

test('17. Lockfile-keyed npm ci cache restores node_modules in <50ms even after code edits', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const depSrc = await mkWork(t);
  await writeFile(join(depSrc, 'package.json'), JSON.stringify({ name: 'mini-dep', version: '1.0.0', main: 'index.js' }));
  await writeFile(join(depSrc, 'index.js'), 'module.exports = "mini-dep-ok";\n');
  const npmBin = isWin ? 'npm.cmd' : 'npm';
  await execFileAsync(npmBin, ['pack', '--pack-destination', dir], { cwd: depSrc, shell: isWin });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'mini',
    version: '1.0.0',
    dependencies: { 'mini-dep': 'file:mini-dep-1.0.0.tgz' },
  }));
  await execFileAsync(npmBin, ['install', '--package-lock-only', '--ignore-scripts'], { cwd: dir, shell: isWin });
  await writeFile(join(dir, 'index.js'), 'console.log(require("mini-dep") + ":v1");\n');
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'npm-ci.yml');
  await writeFile(wf, `name: NPM CI Cache
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm ci --ignore-scripts
      - shell: ${SHELL}
        run: node index.js
`);
  // Cold run populates lockfile npm-ci cache with real node_modules/mini-dep
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Edit index.js (busts repo_hash -> node index.js MUST re-run, while npm ci hits lockfile cache!)
  await writeFile(join(dir, 'index.js'), 'console.log(require("mini-dep") + ":v2");\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
  assert.equal(rep2.workflows[0].jobs[0].steps[0].cached, true, 'npm ci must hit lockfile cache after code edit');
  assert.equal(rep2.workflows[0].jobs[0].steps[1].cached, false);
});

test('18. Composite action enforces recursion depth limit & runs if: always() after failure', async (t) => {
  const dir = await mkWork(t);
  // 18a: Self-recursive composite action must fail cleanly (not stack-overflow)
  const loopDir = join(dir, '.github', 'actions', 'selfloop');
  await mkdir(loopDir, { recursive: true });
  await writeFile(join(loopDir, 'action.yml'), `name: Self Loop
runs:
  using: composite
  steps:
    - uses: ./.github/actions/selfloop
`);
  const wfLoop = join(dir, 'loop.yml');
  await writeFile(wfLoop, `name: Loop Test
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/selfloop
`);
  const rLoop = await runBr(['run', wfLoop, '-C', dir, '--json']);
  assert.equal(rLoop.code, 1);
  const repLoop = JSON.parse(rLoop.stdout);
  assert.match(repLoop.workflows[0].jobs[0].error, /recursion depth exceeded/i);

  // 18b: Composite action runs if: always() step even after an earlier sub-step fails
  const alwDir = join(dir, '.github', 'actions', 'always-check');
  await mkdir(alwDir, { recursive: true });
  await writeFile(join(alwDir, 'action.yml'), `name: Always Check
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: exit 1
    - if: always()
      shell: ${SHELL}
      run: echo COMPOSITE_ALWAYS_RAN
`);
  const wfAlw = join(dir, 'always.yml');
  await writeFile(wfAlw, `name: Always Composite
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/always-check
`);
  const rAlw = await runBr(['run', wfAlw, '-C', dir]);
  assert.equal(rAlw.code, 1);
  assert.match(rAlw.stdout, /COMPOSITE_ALWAYS_RAN/);
});

test('19. Parallel isolated npm ci --ignore-scripts defers on warm hit & materializes node_modules on retry/edit', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  // Pack a tiny local tarball so npm ci extracts real regular files into node_modules/local-dep/ (no network!)
  const depSrc = await mkWork(t);
  await writeFile(join(depSrc, 'package.json'), JSON.stringify({ name: 'local-dep', version: '1.0.0', main: 'index.js' }));
  await writeFile(join(depSrc, 'index.js'), 'module.exports = "from-local-dep";\n');
  const npmBin = isWin ? 'npm.cmd' : 'npm';
  await execFileAsync(npmBin, ['pack', '--pack-destination', dir], { cwd: depSrc, shell: isWin });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'app',
    version: '1.0.0',
    dependencies: { 'local-dep': 'file:local-dep-1.0.0.tgz' },
  }));
  await execFileAsync(npmBin, ['install', '--package-lock-only', '--ignore-scripts'], { cwd: dir, shell: isWin });
  await writeFile(join(dir, 'app.js'), 'console.log(require("local-dep") + ":v1");\n');
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'parallel-npm.yml');
  await writeFile(wf, `name: Parallel NPM CI
on: push
jobs:
  a:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm ci --ignore-scripts
      - shell: ${SHELL}
        run: node app.js
  b:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo sibling-ok
`);

  // Cold parallel run (-W 2 -> isolated per-job workspaces!) populates npm-ci cache
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const rep1 = JSON.parse(r1.stdout);
  const jobA1 = rep1.workflows[0].jobs.find(j => j.id === 'a');
  assert.equal(jobA1.steps[0].cached, false);

  // Warm run (no edits): BOTH steps hit cache!
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
  const jobA2 = rep2.workflows[0].jobs.find(j => j.id === 'a');
  assert.equal(jobA2.steps[0].cached, true);
  assert.equal(jobA2.steps[1].cached, true);

  // Edit app.js (lockfile unchanged!): npm ci hits lockfile cache & MUST materialize node_modules for node app.js!
  await writeFile(join(dir, 'app.js'), 'console.log(require("local-dep") + ":v2");\n');
  const r3 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const rep3 = JSON.parse(r3.stdout);
  const jobA3 = rep3.workflows[0].jobs.find(j => j.id === 'a');
  assert.equal(jobA3.steps[0].cached, true);
  assert.equal(jobA3.steps[1].cached, false);
});

test('20. Tier 3 subtree-scoped --cache isolates python/js/docs invalidation & --no-smart-cache overrides', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'python'), { recursive: true });
  await mkdir(join(dir, 'packages', 'core'), { recursive: true });
  await mkdir(join(dir, 'docs'), { recursive: true });
  await writeFile(join(dir, 'python', 'mod.py'), 'print("py-v1")\n');
  await writeFile(join(dir, 'packages', 'core', 'index.js'), 'console.log("js-v1");\n');
  await writeFile(join(dir, 'docs', 'guide.md'), '# Guide v1\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'monorepo.yml');
  await writeFile(wf, `name: Monorepo Scoped Cache
on: push
jobs:
  py:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? 'Get-Content python\\mod.py' : 'cat python/mod.py'}
  js:
    runs-on: ${RUNS_ON}
    defaults:
      run:
        working-directory: packages/core
    steps:
      - shell: ${SHELL}
        run: node index.js
  docs:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? 'Get-Content docs\\guide.md' : 'cat docs/guide.md'}
`);

  // Cold run populates all 3 jobs
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '3', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const rep1 = JSON.parse(r1.stdout);
  assert.equal(rep1.workflows[0].cached_steps, 0);

  // Edit ONLY docs/guide.md -> py & js MUST hit cache, docs MUST re-run!
  await writeFile(join(dir, 'docs', 'guide.md'), '# Guide v2\n');
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '3', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
  assert.equal(rep2.workflows[0].jobs.find(j => j.id === 'py').steps[0].cached, true);
  assert.equal(rep2.workflows[0].jobs.find(j => j.id === 'js').steps[0].cached, true);
  assert.equal(rep2.workflows[0].jobs.find(j => j.id === 'docs').steps[0].cached, false);

  // Edit ONLY python/mod.py -> js & docs MUST hit cache, py MUST re-run!
  await writeFile(join(dir, 'python', 'mod.py'), 'print("py-v2")\n');
  const r3 = await runBr(['run', wf, '-C', dir, '-W', '3', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const rep3 = JSON.parse(r3.stdout);
  assert.equal(rep3.workflows[0].jobs.find(j => j.id === 'py').steps[0].cached, false);
  assert.equal(rep3.workflows[0].jobs.find(j => j.id === 'js').steps[0].cached, true);
  assert.equal(rep3.workflows[0].jobs.find(j => j.id === 'docs').steps[0].cached, true);

  // --no-smart-cache forces full-repo hash (cold key -> all 3 miss)
  const r4 = await runBr(['run', wf, '-C', dir, '-W', '3', '--cache', '--no-smart-cache', '--cache-dir', cdir, '--json']);
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  assert.equal(JSON.parse(r4.stdout).workflows[0].cached_steps, 0);
});

test('21. Tier 3 build-artifact cache captures & restores produced executable across isolated jobs', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; } // Linux/POSIX executable mode + bash artifact test
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'driver'), { recursive: true });
  await mkdir(join(dir, 'packages', 'app'), { recursive: true });
  await writeFile(join(dir, 'driver', 'src.txt'), 'DRIVER_BUILD_42');
  await writeFile(join(dir, 'packages', 'app', 'test.mjs'), `import { execFileSync } from 'node:child_process';
const out = execFileSync('../../driver/tool', [], { encoding: 'utf8' }).trim();
if (out !== 'DRIVER_BUILD_42') process.exit(1);
console.log('tool-ok:' + out);
`);
  await writeFile(join(dir, '.gitignore'), 'driver/tool\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'build-art.yml');
  await writeFile(wf, `name: Build Artifact Cache
on: push
jobs:
  main:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: packages/app
    steps:
      - name: Build driver binary
        working-directory: driver
        env:
          BLOODRUN_CACHE_PATHS: driver
        shell: bash
        run: |
          printf '#!/bin/sh\\ncat "$(dirname "$0")/src.txt"\\n' > ./tool
          chmod 0755 ./tool
      - name: Run app test using driver binary
        shell: bash
        run: node test.mjs
  sibling:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo sibling-ok
`);

  // Cold parallel run (-W 2 -> isolated workspaces!) builds driver/tool and captures artifact blob
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const m1 = JSON.parse(r1.stdout).workflows[0].jobs.find(j => j.id === 'main');
  assert.equal(m1.steps[0].cached, false);
  assert.equal(m1.steps[1].cached, false);

  // Edit packages/app/test.mjs ONLY (driver/ untouched!) -> Build step HITS cache & restores executable ./tool!
  await writeFile(join(dir, 'packages', 'app', 'test.mjs'), `import { execFileSync } from 'node:child_process';
const out = execFileSync('../../driver/tool', [], { encoding: 'utf8' }).trim();
if (out !== 'DRIVER_BUILD_42') process.exit(1);
console.log('tool-v2-ok:' + out);
`);
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const m2 = JSON.parse(r2.stdout).workflows[0].jobs.find(j => j.id === 'main');
  assert.equal(m2.steps[0].cached, true);
  assert.equal(m2.steps[1].cached, false);

  // Edit driver/src.txt -> BOTH Build step AND downstream app test MUST invalidate and re-run!
  await writeFile(join(dir, 'driver', 'src.txt'), 'DRIVER_BUILD_99');
  await writeFile(join(dir, 'packages', 'app', 'test.mjs'), `import { execFileSync } from 'node:child_process';
const out = execFileSync('../../driver/tool', [], { encoding: 'utf8' }).trim();
if (out !== 'DRIVER_BUILD_99') process.exit(1);
`);
  const r3 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const m3 = JSON.parse(r3.stdout).workflows[0].jobs.find(j => j.id === 'main');
  assert.equal(m3.steps[0].cached, false);
  assert.equal(m3.steps[1].cached, false);
});

test('22. Tier 3 step cache replays GITHUB_PATH delta when earlier step hits and later step misses', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const binDir = join(dir, 'custom-bin');
  await mkdir(binDir, { recursive: true });
  await mkdir(join(dir, 'src'), { recursive: true });
  await writeFile(join(binDir, 'my-custom-tool'), '#!/bin/sh\necho CUSTOM_TOOL_OK\n', { mode: 0o755 });
  await writeFile(join(dir, 'src', 'a.txt'), 'v1');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'path-replay.yml');
  await writeFile(wf, `name: Path Replay
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "${binDir}" >> "$GITHUB_PATH"
      - shell: bash
        run: test "$(my-custom-tool)" = "CUSTOM_TOOL_OK" && cat src/a.txt
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);

  // Edit src/a.txt -> step 1 (GITHUB_PATH echo) HITS cache & replays PATH; step 2 misses and MUST find my-custom-tool!
  await writeFile(join(dir, 'src', 'a.txt'), 'v2');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[0].cached, true);
  assert.equal(j2.steps[1].cached, false);
});

test('23. Tier 4 per-file runtime-traced node --test cache & --shard-tests skips untouched test files', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'test'), { recursive: true });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 't4-demo',
    version: '1.0.0',
    type: 'module',
    scripts: { test: 'node --test --test-concurrency=1 test/*.test.js' },
  }));
  await writeFile(join(dir, 'a.js'), 'export const A = 1;\n');
  await writeFile(join(dir, 'b.js'), 'export const B = 2;\n');
  await writeFile(join(dir, 'c.js'), 'export const C = 3;\n');
  await writeFile(join(dir, 'test', 'a.test.js'), "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { A } from '../a.js'; test('a', () => assert.equal(A, 1));\n");
  await writeFile(join(dir, 'test', 'b.test.js'), "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { B } from '../b.js'; test('b', () => assert.equal(B, 2));\n");
  await writeFile(join(dir, 'test', 'c.test.js'), "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { C } from '../c.js'; test('c', () => assert.equal(C, 3));\n");
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 't4.yml');
  await writeFile(wf, `name: Tier 4 Test Cache
on: push
jobs:
  unit:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm test
`);
  // Cold run with --shard-tests 2 populates per-file runtime dependency caches
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--shard-tests', '2', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /0\/3 test files cached, ran 3 affected/);

  // Edit ONLY b.js (keep B === 2) -> a.test.js & c.test.js HIT per-file cache; ONLY b.test.js runs!
  await writeFile(join(dir, 'b.js'), '// edited b\nexport const B = 2;\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /2\/3 test files cached, ran 1 affected/);

  // Break b.js -> b.test.js MUST re-run and FAIL (proving zero false cache hits!)
  await writeFile(join(dir, 'b.js'), 'export const B = 999;\n');
  const r3 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r3.code, 1);
  assert.match(r3.stdout, /2\/3 test files cached, ran 1 affected/);
});

test('24. Tier 4 incremental tsc injects --incremental --tsBuildInfoFile & persists across runs', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'node_modules', '.bin'), { recursive: true });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'tsc-demo',
    version: '1.0.0',
    scripts: { typecheck: 'tsc --strict --noEmit typecheck.ts' },
  }));
  await writeFile(join(dir, 'typecheck.ts'), 'export const x: number = 1;\n');
  // Stub tsc that extracts --tsBuildInfoFile <f> and verifies persistence & cleanup
  await writeFile(join(dir, 'node_modules', '.bin', 'tsc'), `#!/bin/sh
echo "ARGS:$*"
TB=""
PREV=""
for a in "$@"; do
  if [ "$PREV" = "--tsBuildInfoFile" ]; then TB="$a"; fi
  PREV="$a"
done
if [ -n "$TB" ] && [ -f "$TB" ]; then echo "REUSED_TSBUILDINFO"; fi
if [ -n "$TB" ]; then echo "v1" > "$TB"; fi
`, { mode: 0o755 });
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'tsc.yml');
  await writeFile(wf, `name: TSC Incr
on: push
jobs:
  tc:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: npm run typecheck
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /--incremental --tsBuildInfoFile \.bloodrun\.[0-9a-f]+\.tsbuildinfo/);

  // Edit typecheck.ts -> step cache misses, tsc MUST receive persisted .bloodrun.<rnd>.tsbuildinfo!
  await writeFile(join(dir, 'typecheck.ts'), 'export const x: number = 2;\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /REUSED_TSBUILDINFO/);
});

test('25. Tier 5 sub-file test sharding slices large node:test files & learns no_subshard on hooks', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  await mkdir(join(dir, 'test'), { recursive: true });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'subshard-demo',
    version: '1.0.0',
    type: 'module',
    scripts: { test: 'node --test test/*.test.js' },
  }));
  await writeFile(join(dir, 'lib.js'), 'export const VAL = 42;\n');

  // Pad big.test.js past 18 KiB so cold file-size heuristic triggers sub-sharding!
  const pad = '// ' + 'x'.repeat(200) + '\n';
  const bigLines = [
    "import { test } from 'node:test';",
    "import assert from 'node:assert/strict';",
    "import { appendFileSync } from 'node:fs';",
    "import { VAL } from '../lib.js';",
    `const log = ${JSON.stringify(join(logDir, 'big.log'))};`,
    pad.repeat(95),
  ];
  for (let i = 0; i < 8; i++) {
    bigLines.push(`test('big case ${i}', () => { appendFileSync(log, 'case:${i}:' + process.pid + '\\n'); assert.equal(VAL, 42); });`);
  }
  await writeFile(join(dir, 'test', 'big.test.js'), bigLines.join('\n') + '\n');

  // Hooked large file (>18 KiB): uses before() hook -> bloodrun MUST auto-fallback serially & learn no_subshard=true!
  const hookLines = [
    "import { test, before } from 'node:test';",
    "import assert from 'node:assert/strict';",
    pad.repeat(95),
    "let ready = false;",
    "before(() => { ready = true; });",
    "test('hooked 1', () => { assert.equal(ready, true); });",
    "test('hooked 2', () => { assert.equal(ready, true); });",
  ];
  await writeFile(join(dir, 'test', 'hooked.test.js'), hookLines.join('\n') + '\n');

  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'sub.yml');
  await writeFile(wf, `name: Subshard
on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: npm test
`);

  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--shard-tests', '4', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /\(sub-sharded\)/);
  const runs = (await readFile(join(logDir, 'big.log'), 'utf8')).trim().split('\n');
  assert.equal(runs.length, 8, 'Every test case in big.test.js must execute exactly once across sub-shards');
  const pids = new Set(runs.map((l) => l.split(':')[2]));
  assert.ok(pids.size >= 2, `Expected multiple worker PIDs across sub-shards, got ${pids.size}`);

  // Verify cache learned no_subshard=true for hooked.test.js and no_subshard=false for big.test.js
  const tfDir = join(cdir, 'test-files');
  const tfNames = await readdir(tfDir);
  assert.equal(tfNames.length, 2);
  let sawHookNoSub = false, sawBigSub = false;
  for (const fn of tfNames) {
    const rec = JSON.parse(await readFile(join(tfDir, fn), 'utf8'));
    const paths = rec.deps.map((d) => d.p);
    if (paths.some((p) => p.endsWith('hooked.test.js'))) {
      assert.equal(rec.no_subshard, true, 'hooked.test.js should persist no_subshard=true');
      sawHookNoSub = true;
    }
    if (paths.some((p) => p.endsWith('big.test.js'))) {
      assert.equal(rec.no_subshard, false, 'big.test.js should persist no_subshard=false');
      sawBigSub = true;
    }
  }
  assert.ok(sawHookNoSub && sawBigSub);

  // Edit lib.js -> ONLY big.test.js re-runs (hooked.test.js cached!), and big.test.js stays sub-sharded!
  await writeFile(join(dir, 'lib.js'), 'export const VAL = 42; // touch\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--shard-tests', '4', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /1\/2 test files cached, ran 1 affected file\(s\) \(sub-sharded\)/);
});

test('26. Tier 5 deterministic job workspace + intra-job disjoint build & tsc speculative overlap', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  await mkdir(join(dir, 'driver'), { recursive: true });
  await mkdir(join(dir, 'pkg', 'node_modules', '.bin'), { recursive: true });
  await writeFile(join(dir, 'driver', 'src.c'), 'int main(){return 0;}\n');
  await writeFile(join(dir, 'pkg', 'package.json'), JSON.stringify({
    name: 'ov-demo',
    version: '1.0.0',
    scripts: { typecheck: 'tsc --strict --noEmit idx.ts' },
  }));
  await writeFile(join(dir, 'pkg', 'idx.ts'), 'export const a = 1;\n');
  const overlapLog = join(logDir, 'overlap.log');
  await writeFile(join(dir, 'pkg', 'node_modules', '.bin', 'tsc'), `#!/bin/sh
echo "TSC_START $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
sleep 0.25
echo "TSC_END $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
`, { mode: 0o755 });
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wsLog = join(logDir, 'ws.log');
  await writeFile(join(dir, 'driver', 'blood'), `#!/bin/sh
echo "BUILD_START $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
echo "PWD:$PWD" >> ${JSON.stringify(wsLog)}
sleep 0.35
echo "ok" > ./outbin
echo "BUILD_END $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
`, { mode: 0o755 });
  await execFileAsync('git', ['add', 'driver/blood'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'add blood build stub'], { cwd: dir });

  // 1) Single-job workflow with host pkg/node_modules/.bin/tsc verifies true build+tsc speculative overlap!
  const wfOverlap = join(dir, 'overlap.yml');
  await writeFile(wfOverlap, `name: Overlap
on: push
jobs:
  build_and_tc:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: pkg
    steps:
      - shell: bash
        working-directory: driver
        run: ./blood build -o ./outbin
      - shell: bash
        run: npm run typecheck
`);

  // Run 1: build (350ms) & tsc (250ms) overlap -> TSC_START MUST precede BUILD_END!
  const r1 = await runBr(['run', wfOverlap, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const evs = {};
  for (const line of (await readFile(overlapLog, 'utf8')).trim().split('\n')) {
    const [k, v] = line.split(' ');
    evs[k] = Number(v);
  }
  assert.ok(evs.TSC_START && evs.BUILD_END && evs.TSC_START < evs.BUILD_END,
    `Expected true build+tsc overlap (TSC_START < BUILD_END), got ${JSON.stringify(evs)}`);

  // 2) Parallel 2-job workflow verifies deterministic isolated workspace path reuse across runs!
  await writeFile(wsLog, '');
  const wfIso = join(dir, 'overlap-iso.yml');
  await writeFile(wfIso, `name: OverlapIso
on: push
jobs:
  build_only:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        working-directory: driver
        run: ./blood build -o ./outbin
  peer:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "peer"
`);
  const r2a = await runBr(['run', wfIso, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2a.code, 0, r2a.stderr + r2a.stdout);
  await writeFile(join(dir, 'driver', 'src.c'), 'int main(){return 1;}\n');
  const r2b = await runBr(['run', wfIso, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2b.code, 0, r2b.stderr + r2b.stdout);
  const wsLines = (await readFile(wsLog, 'utf8')).trim().split('\n');
  assert.equal(wsLines.length, 2);
  assert.equal(wsLines[0], wsLines[1], `Deterministic workspace path must match across runs: ${wsLines.join(' vs ')}`);
});

test('27. GitHub $/ local composite action + actions/cache post-save hits on second run', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  await mkdir(join(dir, '.github', 'actions', 'setup'), { recursive: true });
  await writeFile(join(dir, 'lock.txt'), 'v1\n');
  const installLog = join(logDir, 'installs.log');
  await writeFile(join(dir, '.github', 'actions', 'setup', 'action.yml'), `name: Setup
runs:
  using: composite
  steps:
    - id: cache
      uses: actions/cache@v6.1.0
      with:
        path: vendor_dir
        key: vendor-\${{ hashFiles('lock.txt') }}
    - if: steps.cache.outputs.cache-hit != 'true'
      shell: bash
      run: |
        echo "INSTALLED" >> ${JSON.stringify(installLog)}
        mkdir -p vendor_dir
        echo "cached-payload" > vendor_dir/data.txt
`);
  const wf = join(dir, 'dollar.yml');
  await writeFile(wf, `name: DollarLocal
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: $/.github/actions/setup
      - shell: bash
        run: test "$(cat vendor_dir/data.txt)" = "cached-payload"
`);

  // Run 1: cache MISS -> installs vendor_dir -> post-saves vendor_dir into action-cache!
  const r1 = await runBr(['run', wf, '-C', dir, '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal((await readFile(installLog, 'utf8')).trim().split('\n').length, 1);

  // Remove local vendor_dir and Run 2: actions/cache MUST HIT & skip install step!
  await rm(join(dir, 'vendor_dir'), { recursive: true, force: true });
  const r2 = await runBr(['run', wf, '-C', dir, '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal((await readFile(installLog, 'utf8')).trim().split('\n').length, 1, 'Second run must hit actions/cache and skip install');
});

test('28. Parallel actions/cache/save uses first-writer-wins without thrashing', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'payload'), { recursive: true });
  await writeFile(join(dir, 'payload', 'data.txt'), 'shared-cache-bytes');
  const wf = join(dir, 'cache-race.yml');
  await writeFile(wf, `name: Cache First Writer Wins
on: push
jobs:
  j1:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/save@v4
        with:
          path: payload
          key: shared-key-v1
  j2:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/save@v4
        with:
          path: payload
          key: shared-key-v1
  j3:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/save@v4
        with:
          path: payload
          key: shared-key-v1
`);
  const r = await runBr(['run', wf, '-C', dir, '-W', '3', '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.workflows[0].passed, 3);
  assert.equal(rep.workflows[0].failed, 0);
});

test('29. Ephemeral untracked .coverage and site/ outputs do not poison --cache Run 2', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(dir, 'app.txt'), 'v1\n');
  await writeFile(join(dir, 'mkdocs.yml'), 'site_name: Demo\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'ephemeral.yml');
  await writeFile(wf, `name: Ephemeral Outputs
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          echo "cov" > .coverage
          mkdir -p site
          echo "<html></html>" > site/index.html
          cat app.txt
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Run 2 immediately with untracked .coverage & site/ present -> MUST HIT CACHE!
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].cached, true);
});

test('30. Deferred local composite action replays when downstream step misses in isolated workspace', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, '.github', 'actions', 'prep'), { recursive: true });
  await writeFile(join(dir, '.github', 'actions', 'prep', 'action.yml'), `name: Prep
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        mkdir -p generated_deps
        echo "DEP_READY" > generated_deps/ok.txt
`);
  await writeFile(join(dir, 'app.txt'), 'v1\n');
  await writeFile(join(dir, '.gitignore'), 'generated_deps/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'deferred-local.yml');
  await writeFile(wf, `name: Deferred Local Composite
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: $/.github/actions/prep
      - shell: bash
        run: test "$(cat generated_deps/ok.txt)" = "DEP_READY" && cat app.txt
  b:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo sibling
`);
  // Cold parallel run populates cache
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  // Warm run (no edits): both steps in job a hit cache
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const ja2 = JSON.parse(r2.stdout).workflows[0].jobs.find(j => j.id === 'a');
  assert.equal(ja2.steps[0].cached, true);
  assert.equal(ja2.steps[1].cached, true);

  // Edit app.txt -> job a step 1 misses, isolated workspace materializes, AND deferred local composite MUST replay!
  await writeFile(join(dir, 'app.txt'), 'v2\n');
  const r3 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const ja3 = JSON.parse(r3.stdout).workflows[0].jobs.find(j => j.id === 'a');
  assert.equal(ja3.status, 'success');
});

test('31. Lockfile npm ci cache supports non---ignore-scripts flags (e.g. --no-audit --no-fund)', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const depSrc = await mkWork(t);
  await writeFile(join(depSrc, 'package.json'), JSON.stringify({ name: 'mini-dep', version: '1.0.0', main: 'index.js' }));
  await writeFile(join(depSrc, 'index.js'), 'module.exports = "mini-ok";\n');
  await execFileAsync('npm', ['pack', '--pack-destination', dir], { cwd: depSrc });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'app',
    version: '1.0.0',
    dependencies: { 'mini-dep': 'file:mini-dep-1.0.0.tgz' },
  }));
  await execFileAsync('npm', ['install', '--package-lock-only', '--ignore-scripts'], { cwd: dir });
  await writeFile(join(dir, 'index.js'), 'console.log(require("mini-dep") + ":1");\n');
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'npm-flags.yml');
  await writeFile(wf, `name: NPM Flags Cache
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: npm ci --no-audit --no-fund
      - shell: bash
        run: node index.js
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  await writeFile(join(dir, 'index.js'), 'console.log(require("mini-dep") + ":2");\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[0].cached, true);
  assert.equal(j2.steps[1].cached, false);
});

test('32. Native actions/setup-python resolves symlinked python3 executables on PATH', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const binDir = join(dir, 'fakebin');
  await mkdir(binDir, { recursive: true });
  const realPy = join(binDir, 'python3.12');
  const symPy = join(binDir, 'python3');
  await writeFile(realPy, '#!/bin/sh\necho Python 3.12.9\n', { mode: 0o755 });
  const { symlink } = await import('node:fs/promises');
  await symlink('python3.12', symPy);

  const wf = join(dir, 'py-sym.yml');
  await writeFile(wf, `name: Py Symlink
on: push
jobs:
  py:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - shell: bash
        run: python3 --version
`);
  const r = await runBr(['run', wf, '-C', dir, '--json'], {
    env: { ...process.env, PATH: `${binDir}:${process.env.PATH || ''}` },
  });
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.workflows[0].passed, 1);
  assert.equal(rep.workflows[0].jobs[0].steps[0].native, true);
});

test('33. Downstream cache peek-ahead skips docker compose up & deferred setup on warm hit, runs on miss', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  const binDir = join(dir, 'fakebin');
  const dcLog = join(logDir, 'dc.log');
  const setupLog = join(logDir, 'setup.log');
  await mkdir(binDir, { recursive: true });
  await mkdir(join(dir, '.github', 'actions', 'setup'), { recursive: true });
  // Fake `docker` CLI that logs `compose up` / `compose down` calls
  await writeFile(join(binDir, 'docker'), `#!/bin/sh
echo "DOCKER:$*" >> ${JSON.stringify(dcLog)}
exit 0
`, { mode: 0o755 });
  await writeFile(join(dir, '.github', 'actions', 'setup', 'action.yml'), `name: Setup
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        echo "SETUP_RAN" >> ${JSON.stringify(setupLog)}
        mkdir -p vendor_env
        echo "READY" > vendor_env/flag.txt
`);
  await writeFile(join(dir, 'app.txt'), 'v1\n');
  await writeFile(join(dir, '.gitignore'), 'fakebin/\nvendor_env/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'peek.yml');
  await writeFile(wf, `name: PeekAhead
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker compose up -d --wait
        shell: bash
      - uses: $/.github/actions/setup
      - shell: bash
        run: test "$(cat vendor_env/flag.txt)" = "READY" && cat app.txt
      - if: always()
        shell: bash
        run: docker compose down
  peer:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo ok
`);
  const env = { ...process.env, PATH: `${binDir}:${process.env.PATH || ''}` };
  // Run 1 (cold): docker compose up, setup, test, and docker compose down ALL run
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal((await readFile(dcLog, 'utf8')).trim().split('\n').length, 2);
  assert.equal((await readFile(setupLog, 'utf8')).trim().split('\n').length, 1);

  // Run 2 (warm, 0 edits): peek-ahead skips docker compose up, deferred setup, AND docker compose down!
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const tj2 = JSON.parse(r2.stdout).workflows[0].jobs.find(j => j.id === 'test');
  assert.equal(tj2.steps[1].cached, true);
  assert.equal(tj2.steps[2].cached, true);
  assert.equal(tj2.steps[3].cached, true);
  assert.equal(tj2.steps[4].cached, true);
  assert.equal((await readFile(dcLog, 'utf8')).trim().split('\n').length, 2, 'docker must NOT run on warm hit');
  assert.equal((await readFile(setupLog, 'utf8')).trim().split('\n').length, 1, 'setup must NOT replay on warm hit');

  // Run 3 (edit app.txt): downstream misses -> docker compose up, setup, test, and down MUST run!
  await writeFile(join(dir, 'app.txt'), 'v2\n');
  const r3 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.equal((await readFile(dcLog, 'utf8')).trim().split('\n').length, 4, 'docker MUST run when downstream misses');
  assert.equal((await readFile(setupLog, 'utf8')).trim().split('\n').length, 2, 'setup MUST run when downstream misses');
});

test('34. -W 1 --cache isolates multi-job workspaces so untracked test artifacts do not poison Run 2', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(dir, 'src.py'), 'print("ok")\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'w1-iso.yml');
  await writeFile(wf, `name: W1 Isolation
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "SSLKEYLOG_STRAY" > ./test && cat src.py
  b:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: test ! -e ./test && cat src.py
`);
  // Run 1 with -W 1 --cache: job a writes stray ./test, must NOT leak into job b or repo root!
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '1', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(existsSync(join(dir, 'test')), false, 'Stray ./test must not pollute repo root');

  // Run 2 (0 edits) with -W 1 --cache: BOTH jobs hit cache immediately!
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '1', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
  assert.equal(rep2.workflows[0].cached_steps, 2);
});

test('35. Composite npm ci singleflight coalesces parallel cold installs & actions/cache restores writable node_modules', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const depSrc = await mkWork(t);
  await writeFile(join(depSrc, 'package.json'), JSON.stringify({ name: 'comp-dep', version: '1.0.0', main: 'index.js' }));
  await writeFile(join(depSrc, 'index.js'), 'module.exports = "comp-ok";\n');
  await execFileAsync('npm', ['pack', '--pack-destination', dir], { cwd: depSrc });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'comp-app',
    version: '1.0.0',
    dependencies: { 'comp-dep': 'file:comp-dep-1.0.0.tgz' },
  }));
  await execFileAsync('npm', ['install', '--package-lock-only', '--ignore-scripts'], { cwd: dir });
  await mkdir(join(dir, '.github', 'actions', 'setup'), { recursive: true });
  await writeFile(join(dir, '.github', 'actions', 'setup', 'action.yml'), `name: Setup
runs:
  using: composite
  steps:
    - id: cache
      uses: actions/cache@v6.1.0
      with:
        path: node_modules
        key: nm-\${{ hashFiles('package-lock.json') }}
    - if: steps.cache.outputs.cache-hit != 'true'
      shell: bash
      run: npm ci --ignore-scripts
`);
  await writeFile(join(dir, 'app.js'), 'console.log(require("comp-dep") + ":1");\n');
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'comp-nm.yml');
  await writeFile(wf, `name: CompNM
on: push
jobs:
  j1:
    runs-on: ubuntu-latest
    steps:
      - uses: $/.github/actions/setup
      - shell: bash
        run: node app.js
  j2:
    runs-on: ubuntu-latest
    steps:
      - uses: $/.github/actions/setup
      - shell: bash
        run: node app.js
`);
  // Cold run populates both npm-ci-v2 (singleflight) and action-cache (RO hardlinks)
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  // Edit app.js -> setup restores node_modules via RO hardlinks (no .bloodrun-cache-ro leaked inside workspace)
  await writeFile(join(dir, 'app.js'), 'const fs = require("fs"); if (fs.existsSync("node_modules/.bloodrun-cache-ro")) process.exit(2); console.log(require("comp-dep") + ":2");\n');
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].passed, 2);
});

test('36. Blood incremental ESLint & Prettier accelerators persist content cache & clean up temp files', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'node_modules', '.bin'), { recursive: true });
  await mkdir(join(dir, 'node_modules', 'eslint'), { recursive: true });
  await mkdir(join(dir, 'node_modules', 'prettier'), { recursive: true });
  await writeFile(join(dir, 'node_modules', 'eslint', 'package.json'), JSON.stringify({ name: 'eslint', version: '9.0.0' }));
  await writeFile(join(dir, 'node_modules', 'prettier', 'package.json'), JSON.stringify({ name: 'prettier', version: '3.4.0' }));
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'lint-demo',
    version: '1.0.0',
    scripts: { lint: 'eslint', 'format:check': 'prettier --check .' },
  }));
  await writeFile(join(dir, 'a.ts'), 'export const a = 1;\n');
  const stubTool = (tag) => `#!/bin/sh
echo "${tag}_ARGS:$*"
CL=""
PREV=""
for a in "$@"; do
  if [ "$PREV" = "--cache-location" ]; then CL="$a"; fi
  PREV="$a"
done
if [ -n "$CL" ] && [ -f "$CL" ]; then echo "${tag}_REUSED_CACHE"; fi
if [ -n "$CL" ]; then echo "cached-v1" > "$CL"; fi
`;
  await writeFile(join(dir, 'node_modules', '.bin', 'eslint'), stubTool('ESLINT'), { mode: 0o755 });
  await writeFile(join(dir, 'node_modules', '.bin', 'prettier'), stubTool('PRETTIER'), { mode: 0o755 });
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'lint.yml');
  await writeFile(wf, `name: LintAccel
on: push
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: npm run lint
      - shell: bash
        run: npm run format:check
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /ESLINT_ARGS:--cache --cache-location .*\.bloodrun\.[0-9a-f]+\.eslintcache --cache-strategy content/);
  assert.match(r1.stdout, /PRETTIER_ARGS:--cache --cache-location .*\.bloodrun\.[0-9a-f]+\.prettiercache --cache-strategy content --check \./);

  // Edit a.ts -> both eslint & prettier MUST reuse persisted cache files!
  await writeFile(join(dir, 'a.ts'), 'export const a = 2;\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /ESLINT_REUSED_CACHE/);
  assert.match(r2.stdout, /PRETTIER_REUSED_CACHE/);
});

test('37. Blood Vitest related runs full cold, targeted related on 1-file edit, full on config edit & fail-closed on error', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'node_modules', 'vitest'), { recursive: true });
  await mkdir(join(dir, 'lib'), { recursive: true });
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'vitest-demo',
    version: '1.0.0',
    scripts: { test: 'vitest run' },
  }));
  await writeFile(join(dir, 'vitest.config.ts'), 'export default {};\n');
  await writeFile(join(dir, 'lib', 'cn.ts'), 'export const cn = () => "ok";\n');
  // Stub vitest.mjs that echoes its argv and fails if lib/cn.ts contains "BROKEN"
  await writeFile(join(dir, 'node_modules', 'vitest', 'vitest.mjs'), `import fs from 'node:fs';
console.log('VITEST_ARGV:' + process.argv.slice(2).join(' '));
const src = fs.readFileSync('lib/cn.ts', 'utf8');
if (src.includes('BROKEN')) process.exit(1);
`);
  await mkdir(join(dir, 'node_modules', '.bin'), { recursive: true });
  await writeFile(join(dir, 'node_modules', '.bin', 'vitest'), '#!/bin/sh\nexec node ./node_modules/vitest/vitest.mjs "$@"\n', { mode: 0o755 });
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'vt.yml');
  await writeFile(wf, `name: VitestAccel
on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: npm test
`);
  // 1. Cold run: runs full `vitest run`
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /VITEST_ARGV:run/);

  // 2. 1-file edit lib/cn.ts -> runs `vitest related lib/cn.ts --run`!
  await writeFile(join(dir, 'lib', 'cn.ts'), 'export const cn = () => "v2";\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /VITEST_ARGV:related lib\/cn\.ts --run/);
  assert.match(r2.stdout, /\[bloodrun vitest-related\] ran affected tests for 1 changed file/);

  // 3. Edit vitest.config.ts -> MUST fall back to full `vitest run`!
  await writeFile(join(dir, 'vitest.config.ts'), 'export default { test: {} };\n');
  const r3 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.match(r3.stdout, /VITEST_ARGV:run/);

  // 4. Break lib/cn.ts -> MUST fail closed!
  await writeFile(join(dir, 'lib', 'cn.ts'), 'export const cn = () => "BROKEN";\n');
  const r4 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r4.code, 1);
  assert.match(r4.stdout, /VITEST_ARGV:related lib\/cn\.ts --run/);
});

test('38. Blood remote CAS server (bloodrun cache serve) hydrates Machine B from Machine A + enforces auth & SHA-256', async (t) => {
  const dir = await mkWork(t);
  const srvCache = await mkWork(t);
  const cacheA = await mkWork(t);
  const cacheB = await mkWork(t);
  const runLog = join(await mkWork(t), 'exec.log');

  await mkdir(join(dir, 'sub'), { recursive: true });
  await writeFile(join(dir, 'sub', 'in.txt'), 'hello-remote-cas\n');
  await writeFile(join(dir, '.gitignore'), 'sub/out.bin\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  // Spawn Blood `bloodrun cache serve` on ephemeral port 127.0.0.1:0 with Bearer token
  const srv = spawn(BIN, ['cache', 'serve', '--bind', '127.0.0.1:0', '--cache-dir', srvCache, '--token', 'SECRET_CAS_TOK'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => { try { srv.kill('SIGTERM'); } catch {} });

  const srvUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const to = setTimeout(() => reject(new Error('cache serve startup timeout: ' + buf)), 5000);
    srv.stdout.on('data', (d) => {
      buf += d.toString('utf8');
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(to); resolve(m[1]); }
    });
    srv.on('exit', (c) => { clearTimeout(to); reject(new Error('cache serve exited early: ' + c)); });
  });

  // 1. Health endpoint works; unauthorized GET returns 401; tampered blob SHA returns 400
  const health = await fetch(`${srvUrl}/v1/health`);
  assert.equal(health.status, 200);
  const hj = await health.json();
  assert.equal(hj.ok, true);
  const fakeSha = 'a'.repeat(64);
  const unauth = await fetch(`${srvUrl}/v1/steps/${fakeSha}`);
  assert.equal(unauth.status, 401);
  const badBlob = await fetch(`${srvUrl}/v1/blobs/${fakeSha}`, {
    method: 'PUT',
    headers: { Authorization: 'Bearer SECRET_CAS_TOK' },
    body: Buffer.from('not-matching-hash').toString('base64'),
  });
  assert.equal(badBlob.status, 400);

  const wf = join(dir, 'cas.yml');
  const casCmd = isWin
    ? `Add-Content -Path ${JSON.stringify(runLog)} -Value "RAN"\n          Copy-Item in.txt out.bin`
    : `echo "RAN" >> ${JSON.stringify(runLog)}\n          cat in.txt > out.bin`;
  await writeFile(wf, `name: RemoteCAS
on: push
jobs:
  build:
    runs-on: ${RUNS_ON}
    steps:
      - working-directory: sub
        shell: ${SHELL}
        run: |
          ${casCmd}
`);

  // 2. Machine A (empty cacheA) executes & pushes step + blob to remote CAS
  const rA = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cacheA, '--remote-cache', srvUrl, '--remote-token', 'SECRET_CAS_TOK', '--json']);
  assert.equal(rA.code, 0, rA.stderr + rA.stdout);
  assert.equal(JSON.parse(rA.stdout).workflows[0].jobs[0].steps[0].cached, false);
  assert.equal((await readFile(runLog, 'utf8')).trim().split('\n').length, 1);

  // 3. Machine B (brand new empty cacheB!) hits remote CAS -> step skipped cleanly!
  const rB = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cacheB, '--remote-cache', srvUrl, '--remote-token', 'SECRET_CAS_TOK', '--json']);
  assert.equal(rB.code, 0, rB.stderr + rB.stdout);
  assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].steps[0].cached, true);
  assert.equal((await readFile(runLog, 'utf8')).trim().split('\n').length, 1, 'Machine B must hit remote CAS without executing');
});

test('39. Speculative overlap runs docker compose up & local setup composite concurrently', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  const tsLog = join(logDir, 'ts.log');
  const binDir = join(dir, 'fakebin');
  await mkdir(binDir, { recursive: true });
  await mkdir(join(dir, '.github', 'actions', 'setup'), { recursive: true });
  await writeFile(join(binDir, 'docker'), `#!/bin/sh
echo "DC_START $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
sleep 0.30
echo "DC_END $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
`, { mode: 0o755 });
  await writeFile(join(binDir, 'npm'), `#!/bin/sh
echo "SETUP_START $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
sleep 0.25
echo "SETUP_END $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
`, { mode: 0o755 });
  await writeFile(join(dir, '.github', 'actions', 'setup', 'action.yml'), `name: Setup
runs:
  using: composite
  steps:
    - shell: bash
      run: npm ci
`);
  await writeFile(join(dir, '.gitignore'), 'fakebin/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'dc-ov.yml');
  await writeFile(wf, `name: ComposeOverlap
on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: docker compose up -d --wait
        shell: bash
      - uses: $/.github/actions/setup
      - shell: bash
        run: echo done
`);
  const env = { ...process.env, PATH: `${binDir}:${process.env.PATH || ''}` };
  const r = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env });
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const evs = {};
  for (const ln of (await readFile(tsLog, 'utf8')).trim().split('\n')) {
    const [k, v] = ln.split(' ');
    evs[k] = Number(v);
  }
  assert.ok(evs.SETUP_START && evs.DC_END && evs.SETUP_START < evs.DC_END,
    `Expected compose+setup overlap (SETUP_START < DC_END), got ${JSON.stringify(evs)}`);
});

test('40. Speculative eslint (--concurrency=auto) + prettier overlap & type-aware ESLint soundness guard', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  const tsLog = join(logDir, 'lp.log');
  await mkdir(join(dir, 'node_modules', '.bin'), { recursive: true });
  await mkdir(join(dir, 'node_modules', 'eslint'), { recursive: true });
  await mkdir(join(dir, 'node_modules', 'prettier'), { recursive: true });
  await writeFile(join(dir, 'node_modules', 'eslint', 'package.json'), JSON.stringify({ name: 'eslint', version: '10.17.0' }));
  await writeFile(join(dir, 'node_modules', 'prettier', 'package.json'), JSON.stringify({ name: 'prettier', version: '3.10.3' }));
  await writeFile(join(dir, 'package.json'), JSON.stringify({
    name: 'lp-demo',
    version: '1.0.0',
    scripts: { lint: 'eslint', 'format:check': 'prettier --check .' },
  }));
  await writeFile(join(dir, 'node_modules', '.bin', 'eslint'), `#!/bin/sh
echo "ESLINT_START $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
echo "ESLINT_ARGS:$*"
sleep 0.30
echo "ESLINT_END $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
`, { mode: 0o755 });
  await writeFile(join(dir, 'node_modules', '.bin', 'prettier'), `#!/bin/sh
echo "PRETTIER_START $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
sleep 0.25
echo "PRETTIER_END $(date +%s%3N)" >> ${JSON.stringify(tsLog)}
`, { mode: 0o755 });
  await writeFile(join(dir, 'eslint.config.mjs'), 'export default [{ rules: {} }];\n');
  await writeFile(join(dir, '.gitignore'), 'node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'lp.yml');
  await writeFile(wf, `name: LintPrettierOverlap
on: push
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: npm run lint
      - shell: bash
        run: npm run format:check
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /--concurrency=auto/);
  assert.match(r1.stdout, /--cache-strategy content/);
  const evs = {};
  for (const ln of (await readFile(tsLog, 'utf8')).trim().split('\n')) {
    const [k, v] = ln.split(' ');
    evs[k] = Number(v);
  }
  assert.ok(evs.PRETTIER_START && evs.ESLINT_END && evs.PRETTIER_START < evs.ESLINT_END,
    `Expected eslint+prettier overlap (PRETTIER_START < ESLINT_END), got ${JSON.stringify(evs)}`);

  // Now switch eslint.config.mjs to type-aware `projectService: true` -> MUST disable `--cache` while keeping `--concurrency=auto`!
  await writeFile(join(dir, 'eslint.config.mjs'), 'export default [{ languageOptions: { parserOptions: { projectService: true } } }];\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /ESLINT_ARGS:--concurrency=auto/);
  assert.ok(!r2.stdout.includes('--cache-strategy content'), 'Type-aware ESLint must disable --cache for soundness');
});

test('41. Native jobs.<id>.services starts/stops Docker containers & skips via warm peek-ahead', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  const dlog = join(logDir, 'svc.log');
  const binDir = join(dir, 'fakebin');
  await mkdir(binDir, { recursive: true });
  await writeFile(join(binDir, 'docker'), `#!/bin/sh
echo "SVC_DOCKER:$*" >> ${JSON.stringify(dlog)}
exit 0
`, { mode: 0o755 });
  await writeFile(join(dir, 'app.txt'), 'v1\n');
  await writeFile(join(dir, '.gitignore'), 'fakebin/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'svc.yml');
  await writeFile(wf, `name: JobServices
on: push
jobs:
  api:
    runs-on: ubuntu-latest
    services:
      redis:
        image: redis:7-alpine
        ports:
          - 6379:6379
        env:
          ALLOW_EMPTY_PASSWORD: "yes"
    steps:
      - shell: bash
        run: cat app.txt
`);
  const env = { ...process.env, PATH: `${binDir}:${process.env.PATH || ''}` };
  // Run 1 (cold): starts & removes redis service container
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const log1 = (await readFile(dlog, 'utf8')).trim().split('\n');
  assert.ok(log1.some((l) => /network create --label bloodrun\.managed=1 --label bloodrun\.owner=\d+-\d+ --label bloodrun\.run-tag=\S+ br-net-[0-9a-f]+/.test(l)), `expected labeled docker network create in ${JSON.stringify(log1)}`);
  assert.ok(log1.some((l) => /run -d --name br-svc-[0-9a-f]+-redis --label bloodrun\.managed=1 --label bloodrun\.owner=\d+-\d+ --label bloodrun\.run-tag=\S+ --network br-net-[0-9a-f]+ --network-alias redis -p 6379:6379 --env-file .* redis:7-alpine/.test(l)),
    `expected labeled docker run with --network and --env-file in ${JSON.stringify(log1)}`);
  assert.ok(log1.some((l) => /rm -f -v br-svc-[0-9a-f]+-redis/.test(l)), `expected docker rm -f -v in ${JSON.stringify(log1)}`);
  assert.ok(log1.some((l) => /network rm br-net-[0-9a-f]+/.test(l)), `expected docker network rm in ${JSON.stringify(log1)}`);

  // Run 2 (warm, 0 edits): skips spinning up redis service container completely!
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].cached, true);
  assert.equal((await readFile(dlog, 'utf8')).trim().split('\n').length, log1.length, 'Warm hit must skip service container startup');

  // Security check: disallowed docker option (--privileged) MUST fail closed!
  const badWf = join(dir, 'svc-bad.yml');
  await writeFile(badWf, `name: BadService
on: push
jobs:
  api:
    runs-on: ubuntu-latest
    services:
      evil:
        image: redis:7-alpine
        options: --privileged -v /:/host
    steps:
      - shell: bash
        run: echo nope
`);
  const rBad = await runBr(['run', badWf, '-C', dir, '--json'], { env });
  assert.equal(rBad.code, 1);
  assert.match(rBad.stdout, /disallowed docker option/i);
});

test('42. actions/setup-node resolves node-version-file (.nvmrc) from cached toolchains', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const tcBin = join(cdir, 'toolchains', 'node-v26', 'bin');
  await mkdir(tcBin, { recursive: true });
  await writeFile(join(cdir, 'toolchains', 'node-v26', '.bloodrun-tc-ready'), '1');
  await writeFile(join(tcBin, 'node'), '#!/bin/sh\necho v26.9.0-hermetic\n', { mode: 0o755 });
  await writeFile(join(dir, '.nvmrc'), '26\n');

  const wf = join(dir, 'nvmrc.yml');
  await writeFile(wf, `name: NvmrcToolchain
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version-file: .nvmrc
      - shell: bash
        run: test "$(node -v)" = "v26.9.0-hermetic"
`);
  const r = await runBr(['run', wf, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.equal(JSON.parse(r.stdout).workflows[0].passed, 1);
});

async function startServerAndWait(t, args, env = process.env) {
  const srv = spawn(BIN, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  srv.stdout.on('data', (d) => { out += d.toString(); });
  srv.stderr.on('data', (d) => { err += d.toString(); });
  t.after(() => { try { srv.kill('SIGKILL'); } catch {} });
  let port = 0;
  for (let i = 0; i < 60; i++) {
    const m = out.match(/listening on http:\/\/127\.0\.0\.1:(\d+)/);
    if (m) { port = Number(m[1]); break; }
    if (srv.exitCode !== null) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(port > 0, `server failed to start: stdout=${out} stderr=${err}`);
  return { srv, port, getOut: () => out, getErr: () => err };
}

test('43. bloodrun migrate moves .github/workflows -> .bloodrun/workflows safely and refuses symlinks', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  await mkdir(join(dir, '.github', 'workflows'), { recursive: true });
  await writeFile(join(dir, '.github', 'workflows', 'ci.yml'), `name: Migrated
on: push
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo migrated-ok
`);

  // Dry-run does not move
  const d = await runBr(['migrate', '--dry-run', '-C', dir]);
  assert.equal(d.code, 0, d.stderr + d.stdout);
  assert.match(d.stdout, /\[dry-run\] move \.github\/workflows\/ci\.yml/);
  assert.equal(existsSync(join(dir, '.github', 'workflows', 'ci.yml')), true);

  // Real migrate moves cleanly
  const m = await runBr(['migrate', '-C', dir]);
  assert.equal(m.code, 0, m.stderr + m.stdout);
  assert.equal(existsSync(join(dir, '.github', 'workflows', 'ci.yml')), false);
  assert.equal(existsSync(join(dir, '.bloodrun', 'workflows', 'ci.yml')), true);

  // Plain `bloodrun run -C dir` discovers .bloodrun/workflows when .github/workflows is empty/absent!
  await rm(join(dir, '.github', 'workflows'), { recursive: true, force: true });
  const r = await runBr(['run', '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.equal(JSON.parse(r.stdout).workflows[0].name, 'Migrated');

  // Symlink inside .github/workflows is refused fail-closed
  const dir2 = await mkWork(t);
  const outside = join(await mkWork(t), 'secret.yml');
  await writeFile(outside, 'name: Leak\n');
  await mkdir(join(dir2, '.github', 'workflows'), { recursive: true });
  await symlink(outside, join(dir2, '.github', 'workflows', 'evil.yml'));
  const m2 = await runBr(['migrate', '-C', dir2]);
  assert.equal(m2.code, 1);
  assert.match(m2.stderr, /refusing (symlink|unsafe)|escapes/i);
});

test('44. bloodrun server full E2E: HMAC webhook, fork PR guard, secret strip, live GitHub statuses, HTML UI & embedded CAS', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'demo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, 'app.txt'), 'hello-v1\n');
  await writeFile(join(srcRepo, 'README.md'), 'docs\n');
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'ci.yml'), `name: CI
on:
  push:
    branches: [main]
    paths-ignore: ['**.md']
jobs:
  lint:
    name: Lint
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          test "$GITHUB_REPOSITORY" = "acme/demo"
          test "$GITHUB_REF" = "refs/heads/main"
          test -z "$GITHUB_TOKEN"
          test -z "$BLOODRUN_WEBHOOK_SECRET"
          echo "lint-ok-$GITHUB_SHA"
  build:
    name: Build
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: cat app.txt
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha1 = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  // Mock GitHub REST API recording every Commit Status POST
  const statuses = [];
  const ghMock = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c.toString(); });
    req.on('end', () => {
      if (req.method === 'POST' && req.url.includes('/statuses/')) {
        statuses.push({ url: req.url, auth: req.headers.authorization || '', body: JSON.parse(body || '{}') });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end('{"id":1}');
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });
  await new Promise((r) => ghMock.listen(0, '127.0.0.1', r));
  t.after(() => ghMock.close());
  const ghPort = ghMock.address().port;

  const secret = 'whsec_test_999';
  const ghTok = 'ghp_super_secret_token_xyz';
  const casTok = 'cas_secret_tok_888';
  const env = { ...process.env, GITHUB_TOKEN: ghTok, BLOODRUN_WEBHOOK_SECRET: secret };
  const { port } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/demo',
    '--api-base', `http://127.0.0.1:${ghPort}`,
    '--git-base', gitBase,
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--serve-cas', '--cas-token', casTok,
    '--public-url', 'https://ci.example.test',
    '--public-ui',
  ], env);

  const sign = (raw) => 'sha256=' + createHmac('sha256', secret).update(raw).digest('hex');

  // 1. Bad HMAC rejected pre-body -> 401
  const badRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-bad', 'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64) },
    body: '{}',
  });
  assert.equal(badRes.status, 401);

  // 2. Unlisted repo rejected -> 403
  const evilBody = JSON.stringify({ repository: { full_name: 'evil/repo' }, ref: 'refs/heads/main', after: sha1 });
  const evilRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-evil', 'X-Hub-Signature-256': sign(evilBody) },
    body: evilBody,
  });
  assert.equal(evilRes.status, 403);

  // 3. Fork PR with head.repo: null MUST be blocked fail-closed!
  const forkBody = JSON.stringify({
    action: 'opened',
    repository: { full_name: 'acme/demo' },
    pull_request: { number: 7, head: { sha: sha1, repo: null }, base: { ref: 'main', sha: sha1 }, user: { login: 'outsider' } },
  });
  const forkRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'pull_request', 'X-GitHub-Delivery': 'd-fork', 'X-Hub-Signature-256': sign(forkBody) },
    body: forkBody,
  });
  assert.equal(forkRes.status, 200);
  assert.equal((await forkRes.json()).blocked, 'fork_pr');

  // 4. Valid HMAC-signed push webhook -> 202 Accepted + live statuses + HTML UI!
  const pushBody = JSON.stringify({
    ref: 'refs/heads/main',
    after: sha1,
    before: '0'.repeat(40),
    deleted: false,
    pusher: { name: 'chase' },
    repository: { full_name: 'acme/demo', clone_url: 'https://attacker.invalid/steal.git' },
    commits: [{ added: ['app.txt'], modified: [], removed: [] }],
  });
  const pushRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-push-1', 'X-Hub-Signature-256': sign(pushBody) },
    body: pushBody,
  });
  assert.equal(pushRes.status, 202);
  const queued = await pushRes.json();
  assert.equal(queued.queued, true);
  const runId = queued.run_id;

  // Duplicate delivery returns 200 duplicate:true
  const dupRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-push-1', 'X-Hub-Signature-256': sign(pushBody) },
    body: pushBody,
  });
  assert.equal(dupRes.status, 200);
  assert.equal((await dupRes.json()).duplicate, true);

  // Wait for run completion
  let detail = null;
  for (let i = 0; i < 100; i++) {
    const dr = await fetch(`http://127.0.0.1:${port}/api/runs/${runId}`);
    if (dr.status === 200) {
      const j = await dr.json();
      if (j.status === 'success' || j.status === 'failure') { detail = j; break; }
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(detail, 'run did not complete in time');
  assert.equal(detail.status, 'success', JSON.stringify(detail));
  assert.equal(detail.workflows.length, 1);
  assert.equal(detail.workflows[0].passed, 2);

  // Verify GitHub received pending + success for BOTH CI / Lint and CI / Build with Bearer auth & target_url!
  const lintSt = statuses.filter((s) => s.body.context === 'CI / Lint');
  const buildSt = statuses.filter((s) => s.body.context === 'CI / Build');
  assert.ok(lintSt.some((s) => s.body.state === 'pending'), 'missing pending for Lint');
  assert.ok(lintSt.some((s) => s.body.state === 'success'), 'missing success for Lint');
  assert.ok(buildSt.some((s) => s.body.state === 'pending'), 'missing pending for Build');
  assert.ok(buildSt.some((s) => s.body.state === 'success'), 'missing success for Build');
  assert.equal(lintSt[0].auth, `Bearer ${ghTok}`);
  assert.equal(lintSt[0].body.target_url, `https://ci.example.test/runs/${runId}`);

  // Verify HTML UI + security headers + embedded CAS health
  const htmlRes = await fetch(`http://127.0.0.1:${port}/runs/${runId}`);
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
  assert.ok((htmlRes.headers.get('content-security-policy') || '').includes("default-src 'none'"));
  const html = await htmlRes.text();
  assert.ok(html.includes('Lint') && html.includes('Build') && html.includes(`lint-ok-${sha1}`));
  assert.ok(!html.includes(ghTok) && !html.includes(secret), 'server secrets must NEVER appear in HTML');

  const casHealth = await fetch(`http://127.0.0.1:${port}/v1/health`);
  assert.equal(casHealth.status, 200);

  // 5. Doc-only push skipped by paths-ignore: ['**.md']
  const docBody = JSON.stringify({
    ref: 'refs/heads/main', after: sha1, before: sha1, deleted: false,
    pusher: { name: 'docs' }, repository: { full_name: 'acme/demo' },
    commits: [{ added: [], modified: ['README.md'], removed: [] }],
  });
  const docRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-doc-1', 'X-Hub-Signature-256': sign(docBody) },
    body: docBody,
  });
  assert.equal(docRes.status, 202);
  const docRunId = (await docRes.json()).run_id;
  let docDetail = null;
  for (let i = 0; i < 60; i++) {
    const dr = await fetch(`http://127.0.0.1:${port}/api/runs/${docRunId}`);
    if (dr.status === 200) {
      const j = await dr.json();
      if (j.status === 'success' || j.status === 'failure') { docDetail = j; break; }
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  assert.ok(docDetail && docDetail.workflows.length === 0, 'doc-only push must be skipped by paths-ignore');
});

test('45. bloodrun server --poll zero-tunnel polling + restart history persistence', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'pollrepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, 'v.txt'), '1\n');
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'ci.yml'), `name: PollCI
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: cat v.txt
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  let curSha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  const statuses = [];
  const ghMock = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c.toString(); });
    req.on('end', () => {
      if (req.method === 'GET' && req.url.startsWith('/repos/acme/pollrepo/branches')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify([{ name: 'main', commit: { sha: curSha } }]));
        return;
      }
      if (req.method === 'POST' && req.url.includes('/statuses/')) {
        statuses.push(JSON.parse(body || '{}'));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end('{"id":1}');
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });
  await new Promise((r) => ghMock.listen(0, '127.0.0.1', r));
  t.after(() => ghMock.close());
  const ghPort = ghMock.address().port;

  const s1 = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/pollrepo',
    '--poll', '1', '--run-initial', '--token', 'poll_tok',
    '--api-base', `http://127.0.0.1:${ghPort}`, '--git-base', gitBase,
    '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  for (let i = 0; i < 80; i++) {
    const r = await (await fetch(`http://127.0.0.1:${s1.port}/api/runs`)).json();
    if (r.runs.length >= 1 && r.runs[0].status === 'success') break;
    await new Promise((res) => setTimeout(res, 100));
  }
  assert.ok(statuses.some((s) => s.state === 'success' && s.context === 'PollCI / check'));

  // Push commit 2 and let poller detect it automatically
  await writeFile(join(srcRepo, 'v.txt'), '2\n');
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  curSha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  let runs2 = [];
  for (let i = 0; i < 80; i++) {
    const r = await (await fetch(`http://127.0.0.1:${s1.port}/api/runs`)).json();
    if (r.runs.length >= 2 && r.runs[0].status === 'success') { runs2 = r.runs; break; }
    await new Promise((res) => setTimeout(res, 100));
  }
  assert.equal(runs2.length, 2, 'poller must detect and execute commit 2');
  s1.srv.kill('SIGKILL');
  await new Promise((r) => setTimeout(r, 150));

  // Restart server on same stateDir -> historical runs MUST survive!
  const s2 = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/pollrepo',
    '--api-base', `http://127.0.0.1:${ghPort}`, '--git-base', gitBase,
    '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const hist = await (await fetch(`http://127.0.0.1:${s2.port}/api/runs`)).json();
  assert.equal(hist.runs.length, 2, 'run history must persist across server restart');
  assert.equal(hist.runs[0].run_number, 2);
});

test('46. bloodrun server posts failure (never green) for downstream job skipped after upstream failure + matrix disambiguation', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'failrepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'ci.yml'), `name: Gate
on: push
jobs:
  broken:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: exit 1
  deploy:
    needs: broken
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo should-not-run
  mat:
    name: Leg \${{ matrix.v }}
    runs-on: ubuntu-latest
    strategy:
      matrix:
        v: [a, b]
    steps:
      - shell: bash
        run: echo \${{ matrix.v }}
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  const statuses = [];
  const ghMock = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c.toString(); });
    req.on('end', () => {
      if (req.method === 'POST' && req.url.includes('/statuses/')) {
        statuses.push(JSON.parse(body || '{}'));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end('{"id":1}');
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });
  await new Promise((r) => ghMock.listen(0, '127.0.0.1', r));
  t.after(() => ghMock.close());
  const ghPort = ghMock.address().port;

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/failrepo',
    '--token', 'tok_fail', '--api-base', `http://127.0.0.1:${ghPort}`,
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const pushBody = JSON.stringify({
    ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), deleted: false,
    pusher: { name: 'dev' }, repository: { full_name: 'acme/failrepo' }, commits: [],
  });
  const pr = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST', headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-f1' }, body: pushBody,
  });
  assert.equal(pr.status, 202);
  const rid = (await pr.json()).run_id;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
    if (j.status === 'failure' || j.status === 'success') break;
    await new Promise((r) => setTimeout(r, 80));
  }
  const deployFinal = statuses.filter((s) => s.context === 'Gate / deploy' && s.state !== 'pending');
  assert.equal(deployFinal.length, 1);
  assert.equal(deployFinal[0].state, 'failure', 'downstream skipped after dep_failed must NEVER post green success!');
  assert.ok(statuses.some((s) => s.context === 'Gate / Leg a' && s.state === 'success'), 'matrix leg a name interpolated');
  assert.ok(statuses.some((s) => s.context === 'Gate / Leg b' && s.state === 'success'), 'matrix leg b name interpolated');
});

test('47. bloodrun server --ui-token auth & fail-closed non-loopback startup guards', async (t) => {
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);

  // Non-loopback without --webhook-secret MUST fail closed with exit 2
  const rBad = await runBr(['server', '--bind', '0.0.0.0:19991', '--repo', 'acme/demo', '--state-dir', stateDir, '--cache-dir', cacheDir]);
  assert.equal(rBad.code, 2);
  assert.match(rBad.stderr, /without --webhook-secret/i);

  // Non-loopback --serve-cas without --cas-token MUST fail closed with exit 2
  const rCas = await runBr(['server', '--bind', '0.0.0.0:19992', '--repo', 'acme/demo', '--webhook-secret', 's', '--serve-cas', '--state-dir', stateDir, '--cache-dir', cacheDir]);
  assert.equal(rCas.code, 2);
  assert.match(rCas.stderr, /without --cas-token/i);

  // Typo'd security flag MUST fail closed with exit 2 (never silently ignored!)
  const rTypo = await runBr(['server', '--bind', '127.0.0.1:0', '--repo', 'acme/demo', '--ui_token', 'oops']);
  assert.equal(rTypo.code, 2);
  assert.match(rTypo.stderr, /unknown or incomplete server option/i);

  // --ui-token protects /api/runs and hides repos on /health
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/private-repo',
    '--ui-token', 'ui_tok_777', '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const unauthApi = await fetch(`http://127.0.0.1:${port}/api/runs`);
  assert.equal(unauthApi.status, 401);
  const unauthHealth = await (await fetch(`http://127.0.0.1:${port}/health`)).json();
  assert.equal(unauthHealth.ok, true);
  assert.equal(unauthHealth.repos, undefined, 'unauthenticated /health must not leak private repo names');

  const authApi = await fetch(`http://127.0.0.1:${port}/api/runs`, { headers: { Authorization: 'Bearer ui_tok_777' } });
  assert.equal(authApi.status, 200);
});

test('48. bloodrun migrate --help / --copy and bare validate discovery with leftover actions.lock', async (t) => {
  const dir = await mkWork(t);
  await mkdir(join(dir, '.github', 'workflows'), { recursive: true });
  await writeFile(join(dir, '.github', 'workflows', 'actions.lock'), '# lockfile\n');
  await writeFile(join(dir, '.github', 'workflows', 'ci.yml'), `name: CI
on: push
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`);

  // --help must print help and NEVER move files
  const mh = await runBr(['migrate', '--help', '-C', dir]);
  assert.equal(mh.code, 0, mh.stderr + mh.stdout);
  assert.match(mh.stdout, /bloodrun migrate/i);
  assert.equal(existsSync(join(dir, '.github', 'workflows', 'ci.yml')), true);
  assert.equal(existsSync(join(dir, '.bloodrun', 'workflows', 'ci.yml')), false);

  // --copy copies into .bloodrun/workflows/ while preserving .github/workflows/
  const mc = await runBr(['migrate', '--copy', '-C', dir]);
  assert.equal(mc.code, 0, mc.stderr + mc.stdout);
  assert.equal(existsSync(join(dir, '.github', 'workflows', 'ci.yml')), true);
  assert.equal(existsSync(join(dir, '.bloodrun', 'workflows', 'ci.yml')), true);

  // Remove .github/workflows/ci.yml leaving actions.lock behind; bare `bloodrun validate -C dir` MUST find .bloodrun/workflows/ci.yml!
  await rm(join(dir, '.github', 'workflows', 'ci.yml'));
  const val = await runBr(['validate', '-C', dir]);
  assert.equal(val.code, 0, val.stderr + val.stdout);
  assert.match(val.stdout, /VALID .*\.bloodrun[\\/]workflows[\\/]ci\.yml/);
});

test('49. bloodrun server handles deployment_status webhooks with github.event.deployment_status.*', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'deprepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'a11y.yml'), `name: Accessibility
on:
  deployment_status:
jobs:
  audit:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "URL=\${{ github.event.deployment_status.environment_url }} ENV=\${{ github.event.deployment_status.environment }}"
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  const statuses = [];
  const ghMock = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c.toString(); });
    req.on('end', () => {
      if (req.method === 'POST' && req.url.includes('/statuses/')) {
        statuses.push(JSON.parse(body || '{}'));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end('{"id":1}');
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });
  await new Promise((r) => ghMock.listen(0, '127.0.0.1', r));
  t.after(() => ghMock.close());
  const ghPort = ghMock.address().port;

  const secret = 'dep_wh_sec';
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/deprepo',
    '--webhook-secret', secret, '--token', 'dep_tok',
    '--api-base', `http://127.0.0.1:${ghPort}`, '--git-base', gitBase,
    '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const payload = JSON.stringify({
    repository: { full_name: 'acme/deprepo' },
    sender: { login: 'vercel[bot]' },
    deployment: { sha, ref: 'main', environment: 'Preview' },
    deployment_status: { state: 'success', environment: 'Preview', environment_url: 'https://preview.example.dev' },
  });
  const sig = 'sha256=' + createHmac('sha256', secret).update(payload).digest('hex');
  const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'deployment_status', 'X-Hub-Signature-256': sig, 'X-GitHub-Delivery': 'dep-1' },
    body: payload,
  });
  assert.equal(r.status, 202);
  const rid = (await r.json()).run_id;

  let detail = null;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
    if (j.status === 'success' || j.status === 'failure') { detail = j; break; }
    await new Promise((res) => setTimeout(res, 80));
  }
  assert.equal(detail.status, 'success');
  assert.match(detail.workflows[0].jobs[0].steps[0].log, /URL=https:\/\/preview\.example\.dev ENV=Preview/);
  assert.ok(statuses.some((s) => s.context === 'Accessibility / audit' && s.state === 'success'));

  // Non-success deployment_status (`in_progress`) MUST skip `audit` WITHOUT posting a premature green Commit Status!
  const beforeCnt = statuses.length;
  const p2 = JSON.stringify({
    repository: { full_name: 'acme/deprepo' },
    sender: { login: 'vercel[bot]' },
    deployment: { sha, ref: 'main', environment: 'Preview' },
    deployment_status: { state: 'in_progress', environment: 'Preview', environment_url: 'https://preview.example.dev' },
  });
  const sig2 = 'sha256=' + createHmac('sha256', secret).update(p2).digest('hex');
  const r2 = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'deployment_status', 'X-Hub-Signature-256': sig2, 'X-GitHub-Delivery': 'dep-2' },
    body: p2,
  });
  assert.equal(r2.status, 202);
  const rid2 = (await r2.json()).run_id;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid2}`)).json();
    if (j.status === 'success' || j.status === 'failure') break;
    await new Promise((res) => setTimeout(res, 60));
  }
  assert.equal(statuses.length, beforeCnt, 'skipped conditional job on in_progress deployment_status must not post premature green check');
});

test('50. bloodrun server POST /api/dispatch triggers workflow_dispatch with inputs & auth enforcement', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'disprepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'manual.yml'), `name: Manual
on:
  workflow_dispatch:
jobs:
  go:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "TARGET=\${{ inputs.target }} GH=\${{ github.event.inputs.target }}"
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/disprepo',
    '--ui-token', 'disp_secret_99', '--git-base', gitBase,
    '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const body = JSON.stringify({ repo: 'acme/disprepo', ref: 'main', workflow: 'manual.yml', inputs: { target: 'prod-eu' } });

  // Unauthenticated dispatch MUST be rejected (401)
  const unauth = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
  });
  assert.equal(unauth.status, 401);

  // Browser CSRF simple request (text/plain) MUST be rejected with 415 Unsupported Media Type!
  const csrf = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
    method: 'POST',
    headers: { Authorization: 'Bearer disp_secret_99', 'Content-Type': 'text/plain' },
    body,
  });
  assert.equal(csrf.status, 415);

  // Malformed JSON MUST be rejected with 400 (never silently run main!)
  const badJson = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
    method: 'POST',
    headers: { Authorization: 'Bearer disp_secret_99', 'Content-Type': 'application/json' },
    body: '{not-json',
  });
  assert.equal(badJson.status, 400);

  // Authenticated dispatch resolves ref HEAD via git ls-remote and runs workflow_dispatch with inputs
  const ok = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
    method: 'POST',
    headers: { Authorization: 'Bearer disp_secret_99', 'Content-Type': 'application/json' },
    body,
  });
  assert.equal(ok.status, 202);
  const rid = (await ok.json()).run_id;
  let detail = null;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`, {
      headers: { Authorization: 'Bearer disp_secret_99' },
    })).json();
    if (j.status === 'success' || j.status === 'failure') { detail = j; break; }
    await new Promise((res) => setTimeout(res, 80));
  }
  assert.equal(detail.status, 'success');
  assert.match(detail.workflows[0].jobs[0].steps[0].log, /TARGET=prod-eu GH=prod-eu/);
});

test('51. bloodrun server preserves stable (repo, job_id) workspace & step cache across consecutive pushes', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'wsrepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, 'a.txt'), 'v1\n');
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'ci.yml'), `name: StableWS
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "WS=$PWD VAL=$(cat a.txt)"
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha1 = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/wsrepo',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir, '--cache',
  ]);
  const sendPush = async (sha, before, deliv) => {
    const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
      method: 'POST',
      headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': deliv },
      body: JSON.stringify({
        ref: 'refs/heads/main', after: sha, before, deleted: false,
        pusher: { name: 'dev' }, repository: { full_name: 'acme/wsrepo' }, commits: [],
      }),
    });
    assert.equal(r.status, 202);
    const rid = (await r.json()).run_id;
    for (let i = 0; i < 80; i++) {
      const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
      if (j.status === 'success' || j.status === 'failure') return j;
      await new Promise((res) => setTimeout(res, 60));
    }
    throw new Error('run timed out');
  };

  const r1 = await sendPush(sha1, '0'.repeat(40), 'ws-d1');
  assert.equal(r1.status, 'success');
  const ws1 = r1.workflows[0].jobs[0].steps[0].log.match(/WS=(\S+)/)?.[1];
  assert.ok(ws1, 'must capture isolated workspace path on push 1');

  // Push 2 (changed file) -> MUST reuse the exact same deterministic workspace path!
  await writeFile(join(srcRepo, 'a.txt'), 'v2\n');
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha2 = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();
  const r2 = await sendPush(sha2, sha1, 'ws-d2');
  assert.equal(r2.status, 'success');
  const ws2 = r2.workflows[0].jobs[0].steps[0].log.match(/WS=(\S+)/)?.[1];
  assert.equal(ws2, ws1, `Server must reuse stable workspace across pushes: got ${ws2} vs ${ws1}`);

  // Push 3 (same SHA2) -> MUST hit step cache!
  const r3 = await sendPush(sha2, sha1, 'ws-d3');
  assert.equal(r3.status, 'success');
  assert.equal(r3.workflows[0].cached_steps, 1);
});

test('52. Automatic docker compose down --remove-orphans -v teardown on job exit (success & failure)', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  const logDir = await mkWork(t);
  const dlog = join(logDir, 'dc-teardown.log');
  const binDir = join(dir, 'fakebin');
  await mkdir(binDir, { recursive: true });
  await writeFile(join(binDir, 'docker'), `#!/bin/sh
echo "DC:$PWD:$*" >> ${JSON.stringify(dlog)}
exit 0
`, { mode: 0o755 });
  await writeFile(join(dir, 'compose.yml'), 'services:\n  redis:\n    image: redis:7\n');
  await writeFile(join(dir, '.gitignore'), 'fakebin/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  // Case A: job runs `docker compose -f compose.yml up -d --wait` and succeeds without explicit down -> bloodrun MUST auto-teardown!
  const wfOk = join(dir, 'dc-ok.yml');
  await writeFile(wfOk, `name: AutoDownOk
on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: docker compose -f compose.yml up -d --wait
      - shell: bash
        run: echo tests-ok
`);
  const env = { ...process.env, PATH: `${binDir}:${process.env.PATH || ''}` };
  const r1 = await runBr(['run', wfOk, '-C', dir, '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const lines1 = (await readFile(dlog, 'utf8')).trim().split('\n');
  assert.equal(lines1.length, 2, `expected up + auto-down, got: ${lines1.join(' | ')}`);
  assert.match(lines1[0], /compose -f compose\.yml up -d --wait/);
  assert.match(lines1[1], /compose -f compose\.yml down --remove-orphans -v/);

  // Case B: later step FAILS -> bloodrun MUST STILL auto-teardown compose!
  await writeFile(dlog, '');
  const wfFail = join(dir, 'dc-fail.yml');
  await writeFile(wfFail, `name: AutoDownFail
on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: docker compose up -d --wait
      - shell: bash
        run: exit 1
`);
  const r2 = await runBr(['run', wfFail, '-C', dir, '--json'], { env });
  assert.equal(r2.code, 1);
  const lines2 = (await readFile(dlog, 'utf8')).trim().split('\n');
  assert.equal(lines2.length, 2, `expected up + auto-down on failure, got: ${lines2.join(' | ')}`);
  assert.match(lines2[1], /compose down --remove-orphans -v/);
});

test('53. bloodrun server --cron fires on.schedule workflows on cold server without prior push', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'cronrepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);
  await execFileAsync('git', ['--git-dir', bareDir, 'symbolic-ref', 'HEAD', 'refs/heads/trunk']);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'nightly.yml'), `name: EveryMinute
on:
  schedule:
    - cron: "* * * * *"
jobs:
  tick:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "CRON_REF=\${{ github.ref_name }}"
`);
  await execFileAsync('git', ['init', '-b', 'trunk'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'trunk'], { cwd: srcRepo });

  // Cold server with --cron (NO webhook, NO prior mirror!) MUST resolve default branch `trunk`, sync mirror, and fire!
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/cronrepo',
    '--cron', '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  let detail = null;
  for (let i = 0; i < 100; i++) {
    const r = await (await fetch(`http://127.0.0.1:${port}/api/runs`)).json();
    if (r.runs.length >= 1 && (r.runs[0].status === 'success' || r.runs[0].status === 'failure')) {
      detail = await (await fetch(`http://127.0.0.1:${port}/api/runs/${r.runs[0].run_id}`)).json();
      break;
    }
    await new Promise((res) => setTimeout(res, 100));
  }
  assert.ok(detail, 'cron workflow must trigger automatically on cold server');
  assert.equal(detail.status, 'success');
  assert.equal(detail.event, 'schedule');
  assert.equal(detail.ref, 'trunk');
  assert.match(detail.workflows[0].jobs[0].steps[0].log, /CRON_REF=trunk/);
});

test('54. bloodrun server persistent cross-run artifacts + gh shim + typed boolean workflow_dispatch inputs (IndexNow pattern)', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  const fakeBin = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'artrepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  // Stub real `gh` to verify non-artifact `gh` calls pass through untouched with all args intact!
  await writeFile(join(fakeBin, 'gh'), '#!/bin/sh\necho "REAL_GH_PASSTHROUGH:$*"\n', { mode: 0o755 });

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'indexnow.yml'), `name: IndexNowTest
on:
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default: false
env:
  MANIFEST: indexnow-manifest
jobs:
  submit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
      - name: Check passthrough
        shell: bash
        run: gh api repos/acme/artrepo/commits/abc/pulls --jq '.[0]'
      - name: Fetch previous manifest
        shell: bash
        run: |
          run=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=$MANIFEST&per_page=1" --jq '.artifacts[] | select(.expired | not) | .workflow_run.id')
          if [ -n "$run" ]; then
            gh run download "$run" --name "$MANIFEST" --dir previous
            echo "PREV=$(cat previous/manifest.json)"
          else
            echo "PREV=NONE"
          fi
      - name: Write manifest
        shell: bash
        env:
          DRY_RUN: \${{ inputs.dry_run && '1' || '' }}
        run: |
          echo "DRY=$DRY_RUN"
          echo "manifest-run-$GITHUB_RUN_NUMBER" > manifest.json
      - if: \${{ !inputs.dry_run }}
        uses: actions/upload-artifact@v7.0.2
        with:
          name: \${{ env.MANIFEST }}
          path: manifest.json
          retention-days: 90
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });

  const env = { ...process.env, PATH: `${fakeBin}:${process.env.PATH || ''}` };
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/artrepo',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ], env);

  const dispatch = async (inputs) => {
    const r = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo: 'acme/artrepo', ref: 'main', workflow: 'indexnow.yml', inputs }),
    });
    assert.equal(r.status, 202);
    const rid = (await r.json()).run_id;
    for (let i = 0; i < 80; i++) {
      const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
      if (j.status === 'success' || j.status === 'failure') return j;
      await new Promise((res) => setTimeout(res, 60));
    }
    throw new Error('dispatch timed out');
  };

  // Run 1: default dry_run=false -> PREV=NONE, uploads manifest-run-1, non-artifact gh passed through verbatim!
  const d1 = await dispatch({});
  assert.equal(d1.status, 'success', JSON.stringify(d1));
  const steps1 = d1.workflows[0].jobs[0].steps;
  assert.match(steps1[1].log, /REAL_GH_PASSTHROUGH:api repos\/acme\/artrepo\/commits\/abc\/pulls --jq \.\[0\]/);
  assert.match(steps1[2].log, /PREV=NONE/);
  assert.match(steps1[3].log, /DRY=$/m);
  assert.equal(steps1[4].outcome, 'success');

  // Run 2: dry_run=true -> downloads manifest-run-1 via gh shim AND skips upload because !inputs.dry_run is false!
  const d2 = await dispatch({ dry_run: true });
  assert.equal(d2.status, 'success', JSON.stringify(d2));
  const steps2 = d2.workflows[0].jobs[0].steps;
  assert.match(steps2[2].log, /PREV=manifest-run-1/);
  assert.match(steps2[3].log, /DRY=1/);
  assert.equal(steps2[4].outcome, 'skipped');
});

test('55. bloodrun server full pull_request context, GITHUB_EVENT_PATH, scoped --job-token masking & host env isolation', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'prrepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'automerge.yml'), `name: DependabotAuto
on: pull_request
jobs:
  automerge:
    if: github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        name: Inspect context
        env:
          PR_URL: \${{ github.event.pull_request.html_url }}
          GTOK: \${{ github.token }}
          STOK: \${{ secrets.GITHUB_TOKEN }}
        run: |
          test -f "$GITHUB_EVENT_PATH"
          echo "PR=$PR_URL"
          echo "API=$GITHUB_API_URL SRV=$GITHUB_SERVER_URL"
          echo "EV_LOGIN=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.env.GITHUB_EVENT_PATH,"utf8")).pull_request.user.login)')"
          test "$GTOK" = "$STOK"
          echo "LEAK_TEST=$GTOK"
          test -z "\${BLOODRUN_JOB_TOKEN:-}"
          test -z "\${GITHUB_TOKEN:-}"
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/prrepo',
    '--job-token', 'ghs_super_scoped_job_token_42',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const prBody = JSON.stringify({
    action: 'opened',
    repository: { full_name: 'acme/prrepo' },
    pull_request: {
      number: 17,
      title: 'chore(deps): bump vitest',
      html_url: 'https://github.com/acme/prrepo/pull/17',
      draft: false,
      user: { login: 'dependabot[bot]' },
      head: { sha, ref: 'dependabot/npm_and_yarn/vitest-4', repo: { full_name: 'acme/prrepo' } },
      base: { sha, ref: 'main' },
    },
  });
  const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'pull_request', 'X-GitHub-Delivery': 'pr-db-1' },
    body: prBody,
  });
  assert.equal(r.status, 202);
  const rid = (await r.json()).run_id;
  let detail = null;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
    if (j.status === 'success' || j.status === 'failure') { detail = j; break; }
    await new Promise((res) => setTimeout(res, 60));
  }
  assert.equal(detail.status, 'success', JSON.stringify(detail));
  const log = detail.workflows[0].jobs[0].steps[0].log;
  assert.match(log, /PR=https:\/\/github\.com\/acme\/prrepo\/pull\/17/);
  assert.match(log, /EV_LOGIN=dependabot\[bot\]/);
  assert.match(log, /LEAK_TEST=\*\*\*/);
  assert.ok(!log.includes('ghs_super_scoped_job_token_42'), 'job token MUST be masked in logs');
});

test('56. bloodrun artifact CLI enforces path confinement and rejects unsafe inputs', async (t) => {
  const store = await mkWork(t);
  const badRun = await runBr(['artifact', 'download', '--store', store, '--run', '../etc', '--name', 'x', '--dir', store]);
  assert.notEqual(badRun.code, 0);
  const badName = await runBr(['artifact', 'download', '--store', store, '--run', '1', '--name', '../passwd', '--dir', store]);
  assert.notEqual(badName.code, 0);
  const emptyApi = await runBr(['artifact', 'api', '--store', store]);
  assert.equal(emptyApi.code, 0);
  assert.deepEqual(JSON.parse(emptyApi.stdout), { total_count: 0, artifacts: [] });
});

test('57. Fork PR isolation (--allow-fork-prs: actions/cache, GH_TOKEN, artifacts) + !pull_request.draft boolean coercion', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'forkiso.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'pr.yml'), `name: ForkIso
on: [push, pull_request]
jobs:
  check:
    if: github.event_name == 'push' || !github.event.pull_request.draft
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
        id: c
        with:
          path: .secret-cache
          key: shared-cache-v1
      - shell: bash
        env:
          GTOK: \${{ github.token }}
        run: |
          test -z "\${GH_TOKEN:-}"
          echo "HIT=\${{ steps.c.outputs.cache-hit }}"
          echo "HAS_TOK=\$([ -n "\$GTOK" ] && echo yes || echo no)"
          echo "HAS_ART=\$([ -n "\${BLOODRUN_ARTIFACTS_DIR:-}" ] && echo yes || echo no)"
          if [ "\$GITHUB_EVENT_NAME" = "push" ]; then
            mkdir -p .secret-cache && echo "trusted-data" > .secret-cache/data.txt
          else
            test ! -f .secret-cache/data.txt
            mkdir -p .secret-cache && echo "fork-poison" > .secret-cache/data.txt
          fi
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  // Plant a stale legacy events/ file to verify startup crash cleanup
  await mkdir(join(stateDir, 'events'), { recursive: true });
  await writeFile(join(stateDir, 'events', 'stale-crash.json'), '{"stale":true}');

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/forkiso',
    '--allow-fork-prs', '--sandbox', '--job-token', 'ghs_trusted_only_tok',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ], { ...process.env, GH_TOKEN: 'gho_host_leaked_token_must_strip' });

  // Verify stale events/ file was reaped on startup
  assert.equal(existsSync(join(stateDir, 'events', 'stale-crash.json')), false);

  const sendWh = async (ev, delivery, bodyObj) => {
    const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
      method: 'POST',
      headers: { 'X-GitHub-Event': ev, 'X-GitHub-Delivery': delivery },
      body: JSON.stringify(bodyObj),
    });
    assert.equal(r.status, 202);
    const rid = (await r.json()).run_id;
    for (let i = 0; i < 80; i++) {
      const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
      if (j.status === 'success' || j.status === 'failure') return j;
      await new Promise((res) => setTimeout(res, 60));
    }
    throw new Error('webhook timed out');
  };

  // 1. Trusted push populates shared actions/cache slot
  const dPush = await sendWh('push', 'f-push-1', {
    ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), deleted: false,
    pusher: { name: 'owner' }, repository: { full_name: 'acme/forkiso' },
  });
  assert.equal(dPush.status, 'success', JSON.stringify(dPush));
  assert.match(dPush.workflows[0].jobs[0].steps[1].log, /HAS_TOK=yes/);
  assert.match(dPush.workflows[0].jobs[0].steps[1].log, /HAS_ART=yes/);

  // 2. Non-draft Fork PR: runs (!draft == true), gets NO token, NO artifacts dir, NO shared actions/cache hit!
  const dFork = await sendWh('pull_request', 'f-pr-1', {
    action: 'opened', repository: { full_name: 'acme/forkiso' },
    pull_request: {
      number: 9, title: 'fork pr', html_url: 'https://github.com/acme/forkiso/pull/9', draft: false,
      user: { login: 'outsider' },
      head: { sha, ref: 'patch-1', repo: { full_name: 'outsider/forkiso' } },
      base: { sha, ref: 'main' },
    },
  });
  assert.equal(dFork.status, 'success', JSON.stringify(dFork));
  const forkLog = dFork.workflows[0].jobs[0].steps[1].log;
  assert.match(forkLog, /HIT=false/);
  assert.match(forkLog, /HAS_TOK=no/);
  assert.match(forkLog, /HAS_ART=no/);

  // 3. Draft PR: skipped because !github.event.pull_request.draft is false!
  const dDraft = await sendWh('pull_request', 'f-pr-2', {
    action: 'opened', repository: { full_name: 'acme/forkiso' },
    pull_request: {
      number: 10, title: 'draft pr', html_url: 'https://github.com/acme/forkiso/pull/10', draft: true,
      user: { login: 'owner' },
      head: { sha, ref: 'wip', repo: { full_name: 'acme/forkiso' } },
      base: { sha, ref: 'main' },
    },
  });
  assert.equal(dDraft.status, 'success', JSON.stringify(dDraft));
  assert.equal(dDraft.workflows[0].skipped, 1);
  assert.equal(dDraft.workflows[0].passed, 0);
});

test('58. Non-dispatch events do NOT inherit workflow_dispatch defaults + dispatch never false-caches', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const gitBase = await mkWork(t);
  const srcRepo = await mkWork(t);
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  const bareDir = join(gitBase, 'acme', 'disprepo.git');
  await execFileAsync('git', ['init', '--bare', bareDir]);

  await mkdir(join(srcRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(srcRepo, '.bloodrun', 'workflows', 'pub.yml'), `name: Publish
on:
  push:
  workflow_dispatch:
    inputs:
      dry_run:
        type: boolean
        default: true
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        env:
          DRY: \${{ inputs.dry_run && '1' || '0' }}
          EV_DRY: \${{ github.event.inputs.dry_run }}
        run: echo "EV=$GITHUB_EVENT_NAME DRY=$DRY EV_DRY=$EV_DRY RUN=$GITHUB_RUN_NUMBER"
`);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: srcRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo });
  await execFileAsync('git', ['add', '.'], { cwd: srcRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: srcRepo });
  await execFileAsync('git', ['remote', 'add', 'origin', bareDir], { cwd: srcRepo });
  await execFileAsync('git', ['push', 'origin', 'main'], { cwd: srcRepo });
  const sha = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: srcRepo })).stdout.trim();

  // Direct CLI push run must NOT inherit workflow_dispatch default: true
  const pushCli = await runBr(['run', '.bloodrun/workflows/pub.yml', '-C', srcRepo, '--event', 'push', '--no-cache']);
  assert.equal(pushCli.code, 0, pushCli.stderr);
  assert.match(pushCli.stdout, /EV=push DRY=0 EV_DRY= /, `direct CLI push inherited dispatch default: ${pushCli.stdout}`);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/disprepo',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const waitRun = async (rid) => {
    for (let i = 0; i < 80; i++) {
      const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
      if (j.status === 'success' || j.status === 'failure') return j;
      await new Promise((res) => setTimeout(res, 60));
    }
    throw new Error('run timed out');
  };

  // Push webhook: DRY=0 (does NOT inherit workflow_dispatch default: true!)
  const rPush = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'd-nd-1' },
    body: JSON.stringify({ ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), deleted: false, repository: { full_name: 'acme/disprepo' } }),
  });
  const dPush = await waitRun((await rPush.json()).run_id);
  assert.match(dPush.workflows[0].jobs[0].steps[0].log, /EV=push DRY=0 EV_DRY= RUN=/);

  // Two consecutive workflow_dispatch runs on same SHA: BOTH inherit default dry_run=true AND Run 2 is NOT false-cached!
  const rD1 = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo: 'acme/disprepo', ref: 'main', workflow: 'pub.yml', inputs: {} }),
  });
  const dD1 = await waitRun((await rD1.json()).run_id);
  assert.match(dD1.workflows[0].jobs[0].steps[0].log, /EV=workflow_dispatch DRY=1 EV_DRY=true/);
  assert.equal(dD1.workflows[0].jobs[0].steps[0].cached, false);

  const rD2 = await fetch(`http://127.0.0.1:${port}/api/dispatch`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo: 'acme/disprepo', ref: 'main', workflow: 'pub.yml', inputs: {} }),
  });
  const dD2 = await waitRun((await rD2.json()).run_id);
  assert.equal(dD2.workflows[0].jobs[0].steps[0].cached, false, 'workflow_dispatch must NEVER false-cache-hit on same SHA');
});

test('59. Symlink-chain escape blocked in upload-artifact + multiline/glob path + if-no-files-found + URL-decoded artifact query', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'dist', 'd'), { recursive: true });
  await writeFile(join(work, 'dist', 'ok.txt'), 'safe-payload\n');
  await writeFile(join(work, 'dist', 'skip.tmp'), 'excluded\n');
  // Plant lexical symlink-chain escape: dist/d/p -> .. and dist/escape -> d/p/../../etc/hosts
  await execFileAsync('ln', ['-s', '..', join(work, 'dist', 'd', 'p')]);
  await execFileAsync('ln', ['-s', 'd/p/../../../../etc/hosts', join(work, 'dist', 'escape')]);

  await writeFile(join(work, '.github', 'workflows', 'art.yml'), `name: ArtSec
on: push
jobs:
  updown:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: sym-test
          path: dist
      - uses: actions/download-artifact@v4
        with:
          name: sym-test
          path: out-sym
      - uses: actions/upload-artifact@v4
        with:
          name: glob-test
          path: |
            dist/*.txt
            !dist/*.tmp
      - uses: actions/download-artifact@v4
        with:
          name: glob-test
          path: out-glob
      - uses: actions/upload-artifact@v4
        with:
          name: missing-ok
          path: does-not-exist/**
          if-no-files-found: ignore
      - shell: bash
        run: |
          test -f out-sym/ok.txt
          test ! -e out-sym/escape && test ! -L out-sym/escape
          test -f out-glob/ok.txt
          test ! -e out-glob/dist/ok.txt
          test ! -e out-glob/skip.tmp
          test ! -e out-glob/dist/skip.tmp
          echo "ART_SEC_OK"
`);
  const res = await runBr(['run', '.github/workflows/art.yml', '-C', work, '--no-cache']);
  assert.equal(res.code, 0, res.stderr + '\n' + res.stdout);
  assert.match(res.stdout, /ART_SEC_OK/);

  // Verify URL percent-decoding & pagination in `bloodrun artifact api`
  const store = await mkWork(t);
  await mkdir(join(store, '1', 'my art'), { recursive: true });
  await writeFile(join(store, '1', 'my art.meta.json'), JSON.stringify({ id: 100001, name: 'my art', run_id: 1, created_unix: 1, expires_unix: 0 }));
  const apiRes = await runBr(['artifact', 'api', '--store', store, '--query', 'repos/acme/demo/actions/artifacts?name=my%20art&per_page=1']);
  assert.equal(apiRes.code, 0, apiRes.stderr);
  const parsed = JSON.parse(apiRes.stdout);
  assert.equal(parsed.total_count, 1);
  assert.equal(parsed.artifacts[0].name, 'my art');
});

test('60. Deferred Node.js action.yml post: runs at job end in LIFO order with STATE_* & ::add-mask::', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  await mkdir(join(work, '.github', 'actions', 'n1'), { recursive: true });
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'actions', 'n1', 'action.yml'), `name: NodePost
runs:
  using: node20
  main: main.js
  post: post.js
  post-if: always()
`);
  await writeFile(join(work, '.github', 'actions', 'n1', 'main.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'main\\n');
fs.appendFileSync(process.env.GITHUB_STATE, 'TOKEN_TAG=post-secret-val-99\\n');
`);
  await writeFile(join(work, '.github', 'actions', 'n1', 'post.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'post:' + (process.env.STATE_TOKEN_TAG || '') + '\\n');
console.log('::add-mask::post-secret-val-99');
console.log('POST_RAN=post-secret-val-99');
`);
  await writeFile(join(work, '.github', 'workflows', 'post.yml'), `name: PostOrder
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/n1
      - shell: bash
        run: |
          echo "step2" >> order.log
          test "$(tr '\\n' ',' < order.log)" = "main,step2,"
`);
  const res = await runBr(['run', '.github/workflows/post.yml', '-C', work, '--no-cache', '--json']);
  assert.equal(res.code, 0, res.stderr + '\n' + res.stdout);
  const out = JSON.parse(res.stdout);
  assert.equal(out.workflows[0].passed, 1);
  assert.ok(!res.stdout.includes('post-secret-val-99'), 'post::add-mask must mask secret');
  const finalOrder = await readFile(join(work, 'order.log'), 'utf8');
  assert.equal(finalOrder.trim(), 'main\nstep2\npost:post-secret-val-99');
});

test('61. Workflow-level and job-level env: expressions interpolate github.event.*, needs.*.outputs.*, matrix.* & wf.env', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 'jobenv.yml'), `name: JobEnvInterp
on:
  workflow_dispatch:
    inputs:
      target_url:
        type: string
        default: https://preview.example.test
env:
  WF_PREFIX: "repo=\${{ github.event_name }}"
jobs:
  gate:
    runs-on: ubuntu-latest
    outputs:
      branch: \${{ steps.g.outputs.branch }}
    steps:
      - id: g
        shell: bash
        run: echo "branch=feat/a11y" >> "$GITHUB_OUTPUT"
  axe:
    needs: gate
    runs-on: ubuntu-latest
    strategy:
      matrix:
        shard: [1, 2]
    env:
      TARGET: \${{ inputs.target_url || 'https://fallback.invalid' }}
      JOB_TAG: "\${{ env.WF_PREFIX }}|\${{ needs.gate.outputs.branch }}|shard=\${{ matrix.shard }}"
    steps:
      - shell: bash
        run: |
          test "$TARGET" = "https://preview.example.test"
          test "$JOB_TAG" = "repo=workflow_dispatch|feat/a11y|shard=\${{ matrix.shard }}"
          echo "OK_SHARD_\${{ matrix.shard }}=$TARGET|$JOB_TAG"
`);
  const res = await runBr(['run', '.github/workflows/jobenv.yml', '-C', work, '--event', 'workflow_dispatch', '--no-cache']);
  assert.equal(res.code, 0, res.stderr + '\n' + res.stdout);
  assert.match(res.stdout, /OK_SHARD_1=https:\/\/preview\.example\.test\|repo=workflow_dispatch\|feat\/a11y\|shard=1/);
  assert.match(res.stdout, /OK_SHARD_2=https:\/\/preview\.example\.test\|repo=workflow_dispatch\|feat\/a11y\|shard=2/);
});

// ============================================================================
// v0.10.0 Tests (62-68): Native GitHub App + Checks API + Outage-Proof Mirror
// ============================================================================

function verifyRs256Jwt(authHeader, publicKeyPem, expectedIss) {
  assert.ok(authHeader && authHeader.startsWith('Bearer '), `expected Bearer JWT, got: ${authHeader}`);
  const token = authHeader.slice('Bearer '.length).trim();
  const parts = token.split('.');
  assert.equal(parts.length, 3, 'JWT must have 3 dot-separated segments');
  const [hB64, pB64, sB64] = parts;
  const header = JSON.parse(Buffer.from(hB64, 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(pB64, 'base64url').toString('utf8'));
  assert.equal(header.alg, 'RS256');
  assert.equal(header.typ, 'JWT');
  assert.equal(String(payload.iss), String(expectedIss));
  assert.ok(payload.exp > payload.iat && payload.exp - payload.iat <= 660, 'JWT lifetime must be <=10 min');
  const verifier = createVerify('RSA-SHA256');
  verifier.update(`${hB64}.${pB64}`);
  verifier.end();
  const sig = Buffer.from(sB64, 'base64url');
  assert.equal(verifier.verify(publicKeyPem, sig), true, 'RS256 JWT cryptographic signature MUST verify!');
  return payload;
}

async function initDemoBareRepo(gitBase, owner, name, workflowFiles) {
  const bareDir = join(gitBase, owner, `${name}.git`);
  const srcDir = join(gitBase, `_src_${name}`);
  await mkdir(join(gitBase, owner), { recursive: true });
  await mkdir(srcDir, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareDir]);
  await execFileAsync('git', ['init', '-b', 'main', srcDir]);
  await execFileAsync('git', ['-C', srcDir, 'config', 'user.email', 'test@bloodrun.local']);
  await execFileAsync('git', ['-C', srcDir, 'config', 'user.name', 'Bloodrun Test']);
  for (const [relPath, content] of Object.entries(workflowFiles)) {
    const full = join(srcDir, relPath);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content);
  }
  await execFileAsync('git', ['-C', srcDir, 'add', '.']);
  await execFileAsync('git', ['-C', srcDir, 'commit', '-m', 'init']);
  const { stdout: shaOut } = await execFileAsync('git', ['-C', srcDir, 'rev-parse', 'HEAD']);
  const sha = shaOut.trim();
  await execFileAsync('git', ['-C', srcDir, 'push', bareDir, 'main:refs/heads/main']);
  return { bareDir, srcDir, sha };
}

async function startHttpServer(handler) {
  const srv = createServer(handler);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  return { srv, port, url: `http://127.0.0.1:${port}` };
}

async function waitHealth(baseUrl, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`server at ${baseUrl} did not become healthy`);
}

async function waitRuns(baseUrl, pred, headers = {}, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${baseUrl}/api/runs`, { headers });
      if (r.ok) {
        const data = await r.json();
        last = data;
        if (pred(data)) return data;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`waitRuns timed out; last=${JSON.stringify(last)}`);
}

test('62. Native GitHub App RS256 JWT + installation token caching + live Checks API', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyPath = join(work, 'app.pem');
  await writeFile(keyPath, privateKey, { mode: 0o600 });

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'appdemo', {
    '.bloodrun/workflows/ci.yml': `name: AppCI
on: push
jobs:
  build:
    name: Build & Verify
    runs-on: ubuntu-latest
    steps:
      - name: Say hello
        shell: bash
        run: echo "APP_CHECK_OK"
`,
  });

  const events = { instLookups: 0, tokenMints: [], checkCreates: [], checkPatches: [] };
  let nextCheckId = 500;
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const auth = req.headers['authorization'] || '';
      if (req.method === 'GET' && req.url === '/repos/acme/appdemo/installation') {
        verifyRs256Jwt(auth, publicKey, '9001');
        events.instLookups += 1;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 77 }));
        return;
      }
      if (req.method === 'POST' && req.url === '/app/installations/77/access_tokens') {
        verifyRs256Jwt(auth, publicKey, '9001');
        const body = JSON.parse(bodyStr || '{}');
        events.tokenMints.push(body);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: `ghs_app_tok_${events.tokenMints.length}`, expires_at: '2099-01-01T00:00:00Z' }));
        return;
      }
      if (req.method === 'POST' && req.url === '/repos/acme/appdemo/check-runs') {
        assert.ok(auth.startsWith('Bearer ghs_app_tok_'), `check-runs POST must use installation token, got ${auth}`);
        const body = JSON.parse(bodyStr);
        const cid = ++nextCheckId;
        events.checkCreates.push({ id: cid, body });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: cid }));
        return;
      }
      if (req.method === 'PATCH' && req.url.startsWith('/repos/acme/appdemo/check-runs/')) {
        assert.ok(auth.startsWith('Bearer ghs_app_tok_'), `check-runs PATCH must use installation token, got ${auth}`);
        const cid = Number(req.url.split('/').pop());
        const body = JSON.parse(bodyStr);
        events.checkPatches.push({ id: cid, body });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: cid }));
        return;
      }
      res.writeHead(404);
      res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/appdemo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--app-id', '9001',
    '--app-private-key', keyPath,
    '--webhook-secret', 'whsec-app-62',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;

  const health = await waitHealth(srvUrl);
  assert.equal(health.auth, 'github-app');

  const payload = JSON.stringify({
    ref: 'refs/heads/main',
    after: sha,
    before: '0000000000000000000000000000000000000000',
    repository: { full_name: 'acme/appdemo' },
    pusher: { name: 'chase' },
  });
  const sig = 'sha256=' + createHmac('sha256', 'whsec-app-62').update(payload).digest('hex');
  const wh = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig, 'X-GitHub-Delivery': 'deliv-62' },
    body: payload,
  });
  assert.equal(wh.status, 202);

  await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success');
  assert.equal(events.instLookups, 1, 'should auto-discover installation ID once');
  assert.ok(events.tokenMints.length >= 1);
  assert.deepEqual(events.tokenMints[0].repositories, ['appdemo'], 'installation token MUST be single-repo scoped');
  assert.equal(events.checkCreates.length, 1);
  assert.equal(events.checkCreates[0].body.status, 'in_progress');
  assert.equal(events.checkCreates[0].body.head_sha, sha);
  assert.equal(events.checkPatches.length, 1);
  assert.equal(events.checkPatches[0].id, events.checkCreates[0].id);
  assert.equal(events.checkPatches[0].body.status, 'completed');
  assert.equal(events.checkPatches[0].body.conclusion, 'success');
  assert.match(events.checkPatches[0].body.output.summary, /Say hello/);
  assert.match(events.checkPatches[0].body.output.text, /APP_CHECK_OK/);
});

test('63. Least-privilege per-job permissions: (incl. contents: none), private key stripping & fork PR isolation', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'permsdemo', {
    '.bloodrun/workflows/ci.yml': `name: PermsCI
on: [push, pull_request]
jobs:
  writer:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    env:
      GH_TOK: \${{ secrets.GITHUB_TOKEN }}
    steps:
      - shell: bash
        run: |
          test -n "$GH_TOK"
          test -z "\${BLOODRUN_APP_PRIVATE_KEY:-}"
          echo "WRITER_TOK_LEN=\${#GH_TOK}"
          echo "LEAK_TEST=$GH_TOK"
  nonejob:
    runs-on: ubuntu-latest
    permissions: {}
    env:
      GH_TOK: \${{ secrets.GITHUB_TOKEN }}
    steps:
      - shell: bash
        run: |
          test -z "\${GH_TOK:-}"
          echo "NONEJOB_NO_TOK_OK"
  explicit_none:
    runs-on: ubuntu-latest
    permissions:
      contents: none
    env:
      GH_TOK: \${{ secrets.GITHUB_TOKEN }}
    steps:
      - shell: bash
        run: |
          test -z "\${GH_TOK:-}"
          echo "EXPLICIT_NONE_NO_TOK_OK"
`,
  });

  const mints = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const auth = req.headers['authorization'] || '';
      if (req.method === 'POST' && req.url === '/app/installations/88/access_tokens') {
        verifyRs256Jwt(auth, publicKey, '9002');
        const body = JSON.parse(bodyStr || '{}');
        mints.push(body);
        const tag = body.permissions ? Object.keys(body.permissions).sort().join('_') : 'base';
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: `ghs_scoped_${tag}_secret99`, expires_at: '2099-01-01T00:00:00Z' }));
        return;
      }
      if (req.url.includes('/check-runs')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 701 }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/permsdemo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--app-id', '9002',
    '--app-installation-id', '88',
    '--webhook-secret', 'whsec-63',
    '--allow-fork-prs',
    '--sandbox',
    '--forward-github-token',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ], { ...process.env, BLOODRUN_APP_PRIVATE_KEY: privateKey });
  const srvUrl = `http://127.0.0.1:${srvPort}`;

  // 1) Trusted push: writer gets least-privilege token (masked), nonejob & explicit_none get NO token (never escalated!)
  const pushBody = JSON.stringify({
    ref: 'refs/heads/main', after: sha, before: '0000000000000000000000000000000000000000',
    repository: { full_name: 'acme/permsdemo' }, pusher: { name: 'dev' },
  });
  const pushSig = 'sha256=' + createHmac('sha256', 'whsec-63').update(pushBody).digest('hex');
  assert.equal((await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': pushSig, 'X-GitHub-Delivery': 'd63-1' },
    body: pushBody,
  })).status, 202);

  const d1 = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success');
  const r1 = await (await fetch(`${srvUrl}/api/runs/${d1.runs[0].run_id}`)).text();
  assert.ok(!r1.includes('ghs_scoped_'), 'scoped installation token MUST be masked in persisted run logs');
  assert.ok(mints.some((m) => m.permissions && m.permissions.contents === 'read' && m.permissions.pull_requests === 'write'), 'writer job must mint REST snake_case permissions');

  // 2) Fork PR under --allow-fork-prs: writer job MUST NOT receive any token (so test -n "$GH_TOK" fails!)
  // Remember /api/runs is newest-first: Run #2 is d.runs[0]!
  const prBody = JSON.stringify({
    action: 'opened',
    repository: { full_name: 'acme/permsdemo' },
    pull_request: {
      number: 5, title: 'Fork PR', html_url: 'https://example.test/pr/5', draft: false,
      user: { login: 'outsider' },
      head: { ref: 'evil', sha, repo: { full_name: 'outsider/permsdemo' } },
      base: { ref: 'main', sha },
    },
  });
  const prSig = 'sha256=' + createHmac('sha256', 'whsec-63').update(prBody).digest('hex');
  assert.equal((await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'pull_request', 'X-Hub-Signature-256': prSig, 'X-GitHub-Delivery': 'd63-2' },
    body: prBody,
  })).status, 202);

  const d2 = await waitRuns(srvUrl, (d) => d.runs.length === 2 && d.runs[0].status === 'failure');
  const forkRunId = d2.runs[0].run_id;

  // 3) Clicking GitHub "Re-run" on the fork PR's check_run MUST preserve is_fork_pr=true (never escalate to trusted push!)
  const rrFork = JSON.stringify({
    action: 'rerequested',
    repository: { full_name: 'acme/permsdemo' },
    sender: { login: 'outsider' },
    check_run: { head_sha: sha, external_id: `${forkRunId}:writer`, check_suite: { head_branch: null } },
  });
  const rrForkSig = 'sha256=' + createHmac('sha256', 'whsec-63').update(rrFork).digest('hex');
  assert.equal((await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'check_run', 'X-Hub-Signature-256': rrForkSig, 'X-GitHub-Delivery': 'd63-3' },
    body: rrFork,
  })).status, 202);
  await waitRuns(srvUrl, (d) => d.runs.length === 3 && d.runs[0].status === 'failure');
});

test('64. Native GitHub Re-run button (check_run rerequested), /api/replay & /api/catchup', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'replaydemo', {
    '.bloodrun/workflows/ci.yml': `name: ReplayCI
on: push
jobs:
  ping:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "REPLAY_OK"
`,
  });

  const mockGh = await startHttpServer((req, res) => {
    if (req.method === 'GET' && req.url.startsWith('/repos/acme/replaydemo/branches')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([{ name: 'main', commit: { sha } }]));
      return;
    }
    res.writeHead(201, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/replaydemo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--webhook-secret', 'whsec-64',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;

  // 1) POST /api/catchup catches unseen commit on main
  const cu = await fetch(`${srvUrl}/api/catchup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(cu.status, 200);
  assert.equal((await cu.json()).queued, 1);
  const d1 = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success');

  // 2) Second /api/catchup sees same SHA -> queued: 0
  const cu2 = await fetch(`${srvUrl}/api/catchup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal((await cu2.json()).queued, 0);

  // 3) POST /api/replay/<run_id> (newest-first: Run #2 is d.runs[0]!)
  const rep = await fetch(`${srvUrl}/api/replay/${d1.runs[0].run_id}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(rep.status, 202);
  await waitRuns(srvUrl, (d) => d.runs.length === 2 && d.runs[0].status === 'success' && d.runs[0].run_number === 2);

  // 4) Native GitHub Check Run "Re-run" button webhook (check_run rerequested)
  const rrBody = JSON.stringify({
    action: 'rerequested',
    repository: { full_name: 'acme/replaydemo' },
    sender: { login: 'chase' },
    check_run: { head_sha: sha, external_id: `${d1.runs[0].run_id}:ping`, check_suite: { head_branch: 'main' } },
  });
  const rrSig = 'sha256=' + createHmac('sha256', 'whsec-64').update(rrBody).digest('hex');
  const rr = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'check_run', 'X-Hub-Signature-256': rrSig, 'X-GitHub-Delivery': 'd64-rr' },
    body: rrBody,
  });
  assert.equal(rr.status, 202);
  assert.equal((await rr.json()).rerun, true);
  await waitRuns(srvUrl, (d) => d.runs.length === 3 && d.runs[0].status === 'success' && d.runs[0].run_number === 3);

  // 5) Unverified fork/null-branch check_run rerequested without matching run record -> 403 fail-closed!
  const rrBad = JSON.stringify({
    action: 'rerequested',
    repository: { full_name: 'acme/replaydemo' },
    sender: { login: 'evil' },
    check_run: { head_sha: sha, external_id: '', check_suite: { head_branch: null } },
  });
  const rrBadSig = 'sha256=' + createHmac('sha256', 'whsec-64').update(rrBad).digest('hex');
  const rrBadRes = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'check_run', 'X-Hub-Signature-256': rrBadSig, 'X-GitHub-Delivery': 'd64-bad' },
    body: rrBad,
  });
  assert.equal(rrBadRes.status, 403);
});

test('65. One-click GitHub App Manifest setup (--setup-app), CSRF guard, 0600 persistence, lock-on-restart & auto-reload', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const mockGh = await startHttpServer((req, res) => {
    if (req.method === 'POST' && req.url === '/app-manifests/code-xyz-65/conversions') {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        id: 123456,
        slug: 'bloodrun-test-app',
        pem: privateKey,
        webhook_secret: 'whsec-manifest-65',
        html_url: 'https://github.com/apps/bloodrun-test-app',
      }));
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });
  t.after(() => mockGh.srv.close());

  const { srv: proc, port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--setup-app',
    '--api-base', mockGh.url,
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;

  // 1) GET /setup renders manifest form with CSRF state
  const setupHtml = await (await fetch(`${srvUrl}/setup`)).text();
  assert.match(setupHtml, /Create Bloodrun GitHub App/);
  const m = setupHtml.match(/state=([0-9a-f]+)/);
  assert.ok(m, 'setup form must embed CSRF state');
  const csrfState = m[1];

  // 2) Bad CSRF state rejected with 403
  const badCb = await fetch(`${srvUrl}/setup/callback?code=code-xyz-65&state=deadbeef`);
  assert.equal(badCb.status, 403);

  // 3) Valid callback exchanges code, persists 0600 files, and locks /setup with 410 Gone
  const okCb = await fetch(`${srvUrl}/setup/callback?code=code-xyz-65&state=${csrfState}`);
  assert.equal(okCb.status, 200);
  assert.match(await okCb.text(), /123456/);

  const locked = await fetch(`${srvUrl}/setup`);
  assert.equal(locked.status, 410);
  const pemPath = join(stateDir, 'app', 'private-key.pem');
  const whPath = join(stateDir, 'app', 'webhook-secret');
  assert.equal(existsSync(pemPath), true);
  assert.equal(existsSync(join(stateDir, 'app', 'app.json')), true);
  assert.equal((await stat(pemPath)).mode & 0o777, 0o600, 'private-key.pem must be 0600');
  assert.equal((await stat(whPath)).mode & 0o777, 0o600, 'webhook-secret must be 0600');

  proc.kill('SIGKILL');
  await new Promise((r) => setTimeout(r, 150));

  // 4) Restarting WITH --setup-app MUST stay locked (410 Gone — never overwrites existing creds!)
  const { srv: procLock, port: lockPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--setup-app',
    '--api-base', mockGh.url,
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
  ]);
  assert.equal((await fetch(`http://127.0.0.1:${lockPort}/setup`)).status, 410);
  procLock.kill('SIGKILL');

  // 5) Restart server WITHOUT --app-id/--app-private-key/--webhook-secret: auto-loads saved credentials & enforces HMAC!
  const { port: srvPort2 } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/appdemo',
    '--api-base', mockGh.url,
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
  ]);
  const srvUrl2 = `http://127.0.0.1:${srvPort2}`;
  const h2 = await waitHealth(srvUrl2);
  assert.equal(h2.auth, 'github-app', 'restarted server must auto-load saved GitHub App credentials');
  // Verify saved webhook-secret is enforced (unsigned webhook rejected 401)
  const unauthWh = await fetch(`${srvUrl2}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'ping', 'X-GitHub-Delivery': 'd65-ping' },
    body: '{}',
  });
  assert.equal(unauthWh.status, 401, 'auto-loaded webhook-secret must reject unsigned webhooks');
});

test('66. Check Run failure sends path-confined masked ::error::/::warning:: inline annotations', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyPath = join(work, 'app66.pem');
  await writeFile(keyPath, privateKey, { mode: 0o600 });

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'annotdemo', {
    '.bloodrun/workflows/ci.yml': `name: AnnotCI
on: push
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          echo "::add-mask::super-secret-66"
          echo "::warning file=src/app.ts,line=12::Unused var"
          echo "::error file=src/app.ts,line=42::Bad token super-secret-66"
          echo "::error file=../escape.txt,line=1::Should be rejected"
          echo "::error file=C:\\Windows\\win.ini,line=1::Windows path rejected"
          exit 1
`,
  });

  const patches = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      if (req.method === 'POST' && req.url.endsWith('/access_tokens')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: 'ghs_annot_66' }));
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/check-runs')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 660 }));
        return;
      }
      if (req.method === 'PATCH' && req.url.endsWith('/check-runs/660')) {
        patches.push(JSON.parse(bodyStr));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 660 }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/annotdemo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--app-id', '9066',
    '--app-private-key', keyPath,
    '--app-installation-id', '66',
    '--webhook-secret', 'whsec-66',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;

  const body = JSON.stringify({
    ref: 'refs/heads/main', after: sha, before: '0000000000000000000000000000000000000000',
    repository: { full_name: 'acme/annotdemo' }, pusher: { name: 'dev' },
  });
  const sig = 'sha256=' + createHmac('sha256', 'whsec-66').update(body).digest('hex');
  assert.equal((await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig, 'X-GitHub-Delivery': 'd66' },
    body,
  })).status, 202);

  await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'failure');
  assert.equal(patches.length, 1);
  assert.equal(patches[0].conclusion, 'failure');
  const annots = patches[0].output.annotations || [];
  assert.equal(annots.length, 2, 'must keep 2 safe annotations and drop ../escape.txt & Windows paths');
  assert.equal(annots[0].path, 'src/app.ts');
  assert.equal(annots[0].annotation_level, 'warning');
  assert.equal(annots[1].start_line, 42);
  assert.equal(annots[1].annotation_level, 'failure');
  assert.ok(!annots[1].message.includes('super-secret-66'), 'annotation message must be masked');
});

test('67. Outage-proof durable Check Run outbox PATCHes original check_run_id (never orphaned in_progress) on recovery', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyPath = join(work, 'app67.pem');
  await writeFile(keyPath, privateKey, { mode: 0o600 });

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'outboxdemo', {
    '.bloodrun/workflows/ci.yml': `name: OutboxCI
on: push
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "OUTBOX_WORKED"
`,
  });

  // Simulate partial outage: POST /check-runs succeeds (id=671 in_progress), then PATCH fails 503 until recovery!
  let patchDown = true;
  const patched = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url.endsWith('/access_tokens')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: 'ghs_recovered_67' }));
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/check-runs')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 671 }));
        return;
      }
      if (req.method === 'PATCH' && req.url.endsWith('/check-runs/671')) {
        if (patchDown) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end('{"message":"GitHub outage during PATCH"}');
          return;
        }
        patched.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 671 }));
        return;
      }
      res.writeHead(200);
      res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/outboxdemo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--app-id', '9067',
    '--app-private-key', keyPath,
    '--app-installation-id', '67',
    '--webhook-secret', 'whsec-67',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;

  const body = JSON.stringify({
    ref: 'refs/heads/main', after: sha, before: '0000000000000000000000000000000000000000',
    repository: { full_name: 'acme/outboxdemo' }, pusher: { name: 'dev' },
  });
  const sig = 'sha256=' + createHmac('sha256', 'whsec-67').update(body).digest('hex');
  assert.equal((await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': sig, 'X-GitHub-Delivery': 'd67' },
    body,
  })).status, 202);

  await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success');
  const hDown = await (await fetch(`${srvUrl}/health`)).json();
  assert.equal(hDown.outbox_pending, 1, 'failed PATCH report during outage must be durably queued');

  // GitHub recovers -> reconciler PATCHes original check_run_id 671 (never leaves orphaned in_progress!)
  patchDown = false;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const h = await (await fetch(`${srvUrl}/health`)).json();
    if (h.outbox_pending === 0 && patched.length >= 1) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  assert.equal(patched.length, 1, 'reconciler must PATCH original check_run_id 671 once GitHub recovers');
  assert.equal(patched[0].status, 'completed');
  assert.equal(patched[0].conclusion, 'success');
});

test('68. Bidirectional Smart HTTP Git mirror: offline multi-commit + >1.2 MiB chunked push -> offline CI -> auto fast-forward push-back + check replay', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const devRepo = join(work, 'dev');
  const cloneDir = join(work, 'cloned');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });

  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyPath = join(work, 'app68.pem');
  await writeFile(keyPath, privateKey, { mode: 0o600 });

  // Prepare local developer repo (upstream gitBase/acme/mirrorrepo.git DOES NOT EXIST YET = GitHub is DOWN!)
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 'dev@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Dev']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'ci.yml'), `name: OfflineMirrorCI
on: push
jobs:
  offline:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "OFFLINE_MIRROR_CI_GREEN"
`);
  // Add an incompressible ~1.2 MiB blob so Git triggers Transfer-Encoding: chunked + Expect: 100-continue!
  const bigBuf = Buffer.alloc(1_250_000);
  for (let i = 0; i < bigBuf.length; i++) bigBuf[i] = (i * 31 + (i >>> 7) * 17) & 0xff;
  await writeFile(join(devRepo, 'payload.bin'), bigBuf);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'commit 1 during github outage (chunked >1 MiB)']);
  const sha1 = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();

  let githubDown = true;
  const replayedChecks = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (githubDown) {
        res.writeHead(503);
        res.end('{"message":"outage"}');
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/access_tokens')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: 'ghs_mirror_68' }));
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/check-runs')) {
        replayedChecks.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 680 + replayedChecks.length }));
        return;
      }
      res.writeHead(200);
      res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--repo', 'acme/mirrorrepo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--app-id', '9068',
    '--app-private-key', keyPath,
    '--app-installation-id', '68',
    '--ui-token', 'mirror-secret-68',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;
  const authHdr = { Authorization: 'Bearer mirror-secret-68' };

  // 1) Unauthenticated Smart HTTP access rejected with 401 + WWW-Authenticate
  const unauth = await fetch(`${srvUrl}/git/acme/mirrorrepo.git/info/refs?service=git-receive-pack`);
  assert.equal(unauth.status, 401);
  assert.match(unauth.headers.get('www-authenticate') || '', /Basic/);

  // 2) Real `git push` (>1.2 MiB chunked!) straight to Bloodrun while GitHub is completely down!
  const authGitUrl = `http://bloodrun:mirror-secret-68@127.0.0.1:${srvPort}/git/acme/mirrorrepo.git`;
  await execFileAsync('git', ['-C', devRepo, '-c', 'http.postBuffer=65536', 'push', authGitUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });

  // 3) Offline CI runs immediately from the local mirror and passes!
  const d1 = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success', authHdr);
  const detail = await (await fetch(`${srvUrl}/api/runs/${d1.runs[0].run_id}`, { headers: authHdr })).text();
  assert.match(detail, /OFFLINE_MIRROR_CI_GREEN/);

  // 4) Second commit pushed during outage (verifies chronological multi-commit pushback + ancestor handling!)
  await writeFile(join(devRepo, 'second.txt'), 'commit 2 while still offline\n');
  await execFileAsync('git', ['-C', devRepo, 'add', 'second.txt']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'commit 2 during github outage']);
  const sha2 = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', authGitUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await waitRuns(srvUrl, (d) => d.runs.length === 2 && d.runs[0].status === 'success' && d.runs[0].run_number === 2, authHdr);

  // 5) Both pushback AND outbox are durably queued while GitHub is down!
  const hDown = await (await fetch(`${srvUrl}/health`, { headers: authHdr })).json();
  assert.equal(hDown.pushback_pending, 2);
  assert.equal(hDown.outbox_pending, 2);

  // 6) Real `git clone` (no -b flag!) works straight from Bloodrun's Smart HTTP mirror (verifies HEAD symref!)
  await execFileAsync('git', ['clone', authGitUrl, cloneDir], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  const clonedSha = (await execFileAsync('git', ['-C', cloneDir, 'rev-parse', 'HEAD'])).stdout.trim();
  assert.equal(clonedSha, sha2);

  // 7) GitHub comes back online -> Reconciler fast-forward pushes BOTH commits upstream AND replays BOTH Check Runs!
  const upstreamBare = join(gitBase, 'acme', 'mirrorrepo.git');
  await execFileAsync('git', ['init', '--bare', upstreamBare]);
  githubDown = false;

  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const h = await (await fetch(`${srvUrl}/health`, { headers: authHdr })).json();
    if (h.pushback_pending === 0 && h.outbox_pending === 0 && replayedChecks.length >= 2) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  const upstreamSha = (await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', 'refs/heads/main'])).stdout.trim();
  assert.equal(upstreamSha, sha2, 'Reconciler MUST fast-forward push offline commits back to upstream!');
  assert.equal(replayedChecks.length, 2, 'Reconciler MUST replay BOTH Check Runs after commits land upstream!');
  const replayedShas = new Set(replayedChecks.map((c) => c.head_sha));
  assert.ok(replayedShas.has(sha1) && replayedShas.has(sha2));
});

test('69. Smart HTTP --max-git-pack-mb enforces custom cap (413) & default 256 MiB accepts multi-MiB push/clone', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const stateSmall = join(work, 'state-small');
  const stateBig = join(work, 'state-big');
  const cacheDir = join(work, 'cache');
  const devRepo = join(work, 'dev');
  const cloneDir = join(work, 'cloned');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });

  // Validate invalid --max-git-pack-mb fails closed with exit 2
  const bad0 = await runBr(['server', '--repo', 'acme/bigrepo', '--max-git-pack-mb', '0']);
  assert.equal(bad0.code, 2);
  const badHi = await runBr(['server', '--repo', 'acme/bigrepo', '--max-git-pack-mb', '4096']);
  assert.equal(badHi.code, 2);

  // Build repo with ~2.2 MiB incompressible blob (exceeds 1 MiB cap, well within 256 MiB default)
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 'dev@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Dev']);
  const bigBuf = Buffer.alloc(2_300_000);
  let x = 0x12345678;
  for (let i = 0; i < bigBuf.length; i++) {
    x ^= (x << 13); x ^= (x >>> 17); x ^= (x << 5);
    bigBuf[i] = x & 0xff;
  }
  await writeFile(join(devRepo, 'blob.bin'), bigBuf);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'big incompressible blob']);
  const sha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();

  // 1) Server with --max-git-pack-mb 1 MUST reject ~2.2 MiB push (HTTP 413)
  const { port: smallPort } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/bigrepo',
    '--git-base', gitBase, '--ui-token', 'tok-69',
    '--max-git-pack-mb', '1',
    '--state-dir', stateSmall, '--cache-dir', cacheDir, '--no-cache',
  ]);
  const smallUrl = `http://bloodrun:tok-69@127.0.0.1:${smallPort}/git/acme/bigrepo.git`;
  await assert.rejects(
    execFileAsync('git', ['-C', devRepo, '-c', 'http.postBuffer=65536', 'push', smallUrl, 'main:refs/heads/main'], {
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    }),
    'push exceeding --max-git-pack-mb 1 must be rejected',
  );

  // 2) Server with default 256 MiB cap accepts the ~2.2 MiB chunked push AND serves full git clone!
  const { port: bigPort } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/bigrepo',
    '--git-base', gitBase, '--ui-token', 'tok-69',
    '--state-dir', stateBig, '--cache-dir', cacheDir, '--no-cache',
  ]);
  const bigUrl = `http://bloodrun:tok-69@127.0.0.1:${bigPort}/git/acme/bigrepo.git`;
  await execFileAsync('git', ['-C', devRepo, '-c', 'http.postBuffer=65536', 'push', bigUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await execFileAsync('git', ['clone', bigUrl, cloneDir], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  const clonedSha = (await execFileAsync('git', ['-C', cloneDir, 'rev-parse', 'HEAD'])).stdout.trim();
  assert.equal(clonedSha, sha);
});

async function pickFreePort() {
  const s = createTcpServer();
  await new Promise((res) => s.listen(0, '127.0.0.1', res));
  const { port } = s.address();
  await new Promise((res) => s.close(res));
  return port;
}

async function waitTcpPort(port, timeoutMs = 8000) {
  const dl = Date.now() + timeoutMs;
  while (Date.now() < dl) {
    const ok = await new Promise((res) => {
      const sock = createConnection({ host: '127.0.0.1', port }, () => { sock.destroy(); res(true); });
      sock.on('error', () => { sock.destroy(); res(false); });
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`TCP port ${port} did not become ready`);
}

test('70. Native git@ SSH Git mirror (ssh-key + --ssh-bind + ssh-serve): Ed25519 push/clone, shell refusal & offline CI + push-back', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const devRepo = join(work, 'dev');
  const cloneDir = join(work, 'cloned');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });

  // Generate real Ed25519 SSH keypair & RSA-2048 GitHub App keypair
  const devKey = join(work, 'dev_ed25519');
  await execFileAsync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', devKey]);
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const appKeyPath = join(work, 'app70.pem');
  await writeFile(appKeyPath, privateKey, { mode: 0o600 });

  // Register SSH key via `bloodrun ssh-key add` and verify 0600 authorized_keys + list
  const addRes = await runBr(['ssh-key', 'add', `${devKey}.pub`, '--user', 'chase', '--state-dir', stateDir]);
  assert.equal(addRes.code, 0, addRes.stderr + addRes.stdout);
  const listRes = await runBr(['ssh-key', 'list', '--state-dir', stateDir]);
  assert.equal(listRes.code, 0);
  assert.match(listRes.stdout, /user=chase\s+\[rw\]\s+repos=\*\s+ssh-ed25519/);
  const akPath = join(stateDir, 'ssh', 'authorized_keys');
  const keysJsonPath = join(stateDir, 'ssh', 'keys.json');
  assert.equal((await stat(akPath)).mode & 0o777, 0o600);
  assert.equal((await stat(keysJsonPath)).mode & 0o777, 0o600);
  assert.match(await readFile(akPath, 'utf8'), /^restrict,command="/m);

  // Prepare local repo (upstream does not exist yet = GitHub outage!)
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 'chase@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Chase']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'ci.yml'), `name: SshMirrorCI
on: push
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "SSH_MIRROR_CI_GREEN actor=\${{ github.actor }}"
`);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'push via git@ SSH during outage']);
  const sha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();

  let githubDown = true;
  const replayedChecks = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (githubDown) { res.writeHead(503); res.end('{"message":"outage"}'); return; }
      if (req.method === 'POST' && req.url.endsWith('/access_tokens')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: 'ghs_ssh_70' }));
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/check-runs')) {
        replayedChecks.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 700 }));
        return;
      }
      res.writeHead(200); res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const sshPort = await pickFreePort();
  const { srv: srvProc, port: srvPort } = await startServerAndWait(t, [
    'server',
    '--bind', '127.0.0.1:0',
    '--ssh-bind', `127.0.0.1:${sshPort}`,
    '--repo', 'acme/sshrepo',
    '--git-base', gitBase,
    '--api-base', mockGh.url,
    '--app-id', '9070',
    '--app-private-key', appKeyPath,
    '--app-installation-id', '70',
    '--ui-token', 'ssh-tok-70',
    '--state-dir', stateDir,
    '--cache-dir', cacheDir,
    '--no-cache',
  ]);
  await waitTcpPort(sshPort);

  // Verify 0600 permissions on serve.json & ssh_host_ed25519_key
  assert.equal((await stat(join(stateDir, 'ssh', 'serve.json'))).mode & 0o777, 0o600);
  assert.equal((await stat(join(stateDir, 'ssh', 'ssh_host_ed25519_key'))).mode & 0o777, 0o600);

  const srvUrl = `http://127.0.0.1:${srvPort}`;
  const authHdr = { Authorization: 'Bearer ssh-tok-70' };
  const curUser = userInfo().username;
  const sshBaseArgs = [
    '-i', devKey, '-p', String(sshPort),
    '-o', 'StrictHostKeyChecking=no',
    '-o', 'UserKnownHostsFile=/dev/null',
    '-o', 'IdentitiesOnly=yes',
    '-o', 'BatchMode=yes',
    '-o', 'LogLevel=ERROR',
  ];

  // 1) Interactive shell access MUST be refused cleanly
  let shellErr = '';
  try {
    await execFileAsync('ssh', [...sshBaseArgs, `${curUser}@127.0.0.1`]);
    assert.fail('plain ssh shell must be refused');
  } catch (e) { shellErr = String(e.stderr || '') + String(e.stdout || ''); }
  assert.match(shellErr, /does not provide shell access/);

  // 2) Command injection & non-allowlisted repo MUST be refused cleanly
  let injErr = '';
  try {
    await execFileAsync('ssh', [...sshBaseArgs, `${curUser}@127.0.0.1`, "git-receive-pack 'acme/sshrepo.git; id'"]);
    assert.fail('command injection must be refused');
  } catch (e) { injErr = String(e.stderr || '') + String(e.stdout || ''); }
  assert.match(injErr, /command rejected/);

  let denyErr = '';
  try {
    await execFileAsync('ssh', [...sshBaseArgs, `${curUser}@127.0.0.1`, "git-receive-pack 'evil/other.git'"]);
    assert.fail('non-allowlisted repo must be refused');
  } catch (e) { denyErr = String(e.stderr || '') + String(e.stdout || ''); }
  assert.match(denyErr, /not allowlisted/);

  // 3) Real `git push` over SSH while GitHub is completely down!
  const gitSshCmd = `ssh -i '${devKey.replace(/'/g, "'\\''")}' -p ${sshPort} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR`;
  const sshRemote = `ssh://${curUser}@127.0.0.1:${sshPort}/acme/sshrepo.git`;
  await execFileAsync('git', ['-C', devRepo, 'push', sshRemote, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_SSH_COMMAND: gitSshCmd },
  });

  // 4) Offline CI runs immediately with actor=chase!
  const d1 = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success', authHdr);
  const det = await (await fetch(`${srvUrl}/api/runs/${d1.runs[0].run_id}`, { headers: authHdr })).text();
  assert.match(det, /SSH_MIRROR_CI_GREEN actor=chase/);

  // 5) Real `git clone` over SSH straight from Bloodrun's bare mirror!
  await execFileAsync('git', ['clone', sshRemote, cloneDir], {
    env: { ...process.env, GIT_SSH_COMMAND: gitSshCmd },
  });
  assert.equal((await execFileAsync('git', ['-C', cloneDir, 'rev-parse', 'HEAD'])).stdout.trim(), sha);

  // 6) GitHub recovers -> Reconciler fast-forward pushes commit upstream & replays RS256 Check Run!
  const upstreamBare = join(gitBase, 'acme', 'sshrepo.git');
  await execFileAsync('git', ['init', '--bare', upstreamBare]);
  githubDown = false;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const h = await (await fetch(`${srvUrl}/health`, { headers: authHdr })).json();
    if (h.pushback_pending === 0 && h.outbox_pending === 0 && replayedChecks.length >= 1) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  assert.equal((await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', 'refs/heads/main'])).stdout.trim(), sha);
  assert.equal(replayedChecks.length, 1);
  assert.equal(replayedChecks[0].head_sha, sha);
  assert.equal(replayedChecks[0].conclusion, 'success');

  // 7) Live key revocation via `bloodrun ssh-key remove chase` takes effect IMMEDIATELY without restarting sshd!
  const rmRes = await runBr(['ssh-key', 'remove', 'chase', '--state-dir', stateDir]);
  assert.equal(rmRes.code, 0, rmRes.stderr + rmRes.stdout);
  await assert.rejects(
    execFileAsync('git', ['-C', devRepo, 'ls-remote', sshRemote], {
      env: { ...process.env, GIT_SSH_COMMAND: gitSshCmd },
    }),
    'revoked SSH key MUST be rejected live without restarting sshd',
  );

  // 8) Killing bloodrun server MUST auto-terminate managed sshd via PR_SET_PDEATHSIG (zero orphan sshd!)
  const sshdPid = Number((await readFile(join(stateDir, 'ssh', 'sshd.pid'), 'utf8')).trim());
  assert.ok(sshdPid > 1);
  srvProc.kill('SIGKILL');
  const dieDl = Date.now() + 5000;
  let sshdDead = false;
  while (Date.now() < dieDl) {
    try { process.kill(sshdPid, 0); } catch { sshdDead = true; break; }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(sshdDead, true, 'managed sshd MUST terminate automatically when parent bloodrun server dies');
});

test('71. Bidirectional split-brain reconciliation: --amend tree match, rebased git-cherry patch-id match & true divergence rescue branch', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const appKeyPath = join(work, 'app71.pem');
  await writeFile(appKeyPath, privateKey, { mode: 0o600 });

  // Seed shared base commit on upstream & devA & devB
  const { bareDir: upstreamBare, srcDir: devA } = await initDemoBareRepo(gitBase, 'acme', 'recrepo', {
    '.bloodrun/workflows/ci.yml': `name: RecCI
on: push
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "RECONCILE_CI_OK"
`,
    'app.txt': 'v0\n',
  });
  const devB = join(work, 'devB');
  await execFileAsync('git', ['clone', upstreamBare, devB]);
  await execFileAsync('git', ['-C', devB, 'config', 'user.email', 'bob@bloodrun.local']);
  await execFileAsync('git', ['-C', devB, 'config', 'user.name', 'Bob']);

  let githubDown = true;
  const checkPosts = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (githubDown) { res.writeHead(503); res.end('{"message":"outage"}'); return; }
      if (req.method === 'POST' && req.url.endsWith('/access_tokens')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: 'ghs_rec_71' }));
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/check-runs')) {
        checkPosts.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 710 + checkPosts.length }));
        return;
      }
      res.writeHead(200); res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/recrepo',
    '--git-base', gitBase, '--api-base', mockGh.url,
    '--app-id', '9071', '--app-private-key', appKeyPath, '--app-installation-id', '71',
    '--ui-token', 'rec-tok-71', '--state-dir', stateDir, '--cache-dir', cacheDir, '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;
  const authHdr = { Authorization: 'Bearer rec-tok-71', 'Content-Type': 'application/json' };
  const mirrorUrl = `http://bloodrun:rec-tok-71@127.0.0.1:${srvPort}/git/acme/recrepo.git`;

  // ---- PART A: Chase's EXACT `--amend` + `git push origin main` scenario ----
  const offlineBare = `${upstreamBare}.offline`;
  await rename(upstreamBare, offlineBare); // GitHub Git is DOWN!
  await writeFile(join(devA, 'app.txt'), 'v1-wip\n');
  await execFileAsync('git', ['-C', devA, 'add', 'app.txt']);
  await execFileAsync('git', ['-C', devA, 'commit', '-m', 'WIP: original message']);
  const shaWip = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devA, 'push', mirrorUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success', authHdr);

  // Dev amends commit message & pushes to origin BEFORE bringing upstream back (zero race with 2s loop!)
  await execFileAsync('git', ['-C', devA, 'commit', '--amend', '-m', 'Clean message']);
  const shaClean = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'HEAD'])).stdout.trim();
  assert.notEqual(shaClean, shaWip);
  await execFileAsync('git', ['-C', devA, 'push', offlineBare, 'main:refs/heads/main']);
  await rename(offlineBare, upstreamBare); // GitHub recovers atomically with shaClean already on main!
  githubDown = false;

  const recAResp = await fetch(`${srvUrl}/api/reconcile`, { method: 'POST', headers: authHdr, body: '{}' });
  assert.equal(recAResp.status, 200);
  const recA = await recAResp.json();
  assert.equal(recA.pushback_pending, 0, 'amended commit must reconcile cleanly out of pushback');
  assert.equal(recA.outbox_pending, 0, 'stale WIP outbox entry must be dropped cleanly');
  assert.equal(recA.conflicts.length, 0, '--amend with identical tree MUST NOT create a false conflict');
  assert.equal((await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', 'refs/heads/main'])).stdout.trim(), shaClean);
  assert.ok(!checkPosts.some((c) => c.head_sha === shaWip), 'stale WIP Check Run MUST NOT be replayed to upstream');

  // Subsequent push from devA (based on shaClean) to Bloodrun mirror succeeds cleanly (mirror realigned to shaClean!)
  await writeFile(join(devA, 'next.txt'), 'clean-followup\n');
  await execFileAsync('git', ['-C', devA, 'add', 'next.txt']);
  await execFileAsync('git', ['-C', devA, 'commit', '-m', 'follow-up after amend']);
  await execFileAsync('git', ['-C', devA, 'push', mirrorUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await waitRuns(srvUrl, (d) => d.runs.length === 2 && d.runs[0].status === 'success', authHdr);
  const recA2 = await fetch(`${srvUrl}/api/reconcile`, { method: 'POST', headers: authHdr, body: '{}' });
  assert.equal(recA2.status, 200);
  assert.equal((await recA2.json()).pushback_pending, 0);

  // ---- PART B: Rebased / cherry-picked commit (different tree, `git cherry` patch-id match!) ----
  githubDown = true;
  await rename(upstreamBare, offlineBare);
  await writeFile(join(devA, 'patch-equiv.txt'), 'alice-rebased-feature\n');
  await execFileAsync('git', ['-C', devA, 'add', 'patch-equiv.txt']);
  await execFileAsync('git', ['-C', devA, 'commit', '-m', 'Alice feature (pre-rebase)']);
  const shaPreRebase = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devA, 'push', mirrorUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await waitRuns(srvUrl, (d) => d.runs.length === 3 && d.runs[0].status === 'success', authHdr);

  // Meanwhile Bob lands an unrelated commit on origin, AND Alice rebases her commit onto Bob's commit!
  await execFileAsync('git', ['-C', devB, 'pull', '--ff-only', offlineBare, 'main']);
  await writeFile(join(devB, 'bob-other.txt'), 'bob-unrelated\n');
  await execFileAsync('git', ['-C', devB, 'add', 'bob-other.txt']);
  await execFileAsync('git', ['-C', devB, 'commit', '-m', 'Bob unrelated change']);
  await execFileAsync('git', ['-C', devB, 'push', offlineBare, 'main:refs/heads/main']);
  await execFileAsync('git', ['-C', devA, 'fetch', offlineBare, 'main']);
  await execFileAsync('git', ['-C', devA, 'rebase', 'FETCH_HEAD']);
  const shaRebased = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'HEAD'])).stdout.trim();
  assert.notEqual(shaRebased, shaPreRebase);
  await execFileAsync('git', ['-C', devA, 'push', offlineBare, 'main:refs/heads/main']);
  await rename(offlineBare, upstreamBare);
  githubDown = false;

  const recP = await (await fetch(`${srvUrl}/api/reconcile`, { method: 'POST', headers: authHdr, body: '{}' })).json();
  assert.equal(recP.pushback_pending, 0, 'rebased commit must reconcile via git-cherry patch-id');
  assert.equal(recP.outbox_pending, 0);
  assert.equal(recP.conflicts.length, 0, 'rebased patch-equivalent commit MUST NOT create a false conflict');
  assert.equal((await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', 'refs/heads/main'])).stdout.trim(), shaRebased);
  assert.ok(!checkPosts.some((c) => c.head_sha === shaPreRebase));

  // ---- PART C: True split-brain divergence (different code on both sides) ----
  githubDown = true;
  await rename(upstreamBare, offlineBare);
  await writeFile(join(devA, 'feature-a.txt'), 'offline work from Alice\n');
  await execFileAsync('git', ['-C', devA, 'add', 'feature-a.txt']);
  await execFileAsync('git', ['-C', devA, 'commit', '-m', 'Alice offline feature']);
  const shaA = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devA, 'push', mirrorUrl, 'main:refs/heads/main'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await waitRuns(srvUrl, (d) => d.runs.length === 4 && d.runs[0].status === 'success', authHdr);

  // Upstream receives Bob's conflicting commit BEFORE coming back online (zero race!)
  await execFileAsync('git', ['-C', devB, 'pull', '--ff-only', offlineBare, 'main']);
  await writeFile(join(devB, 'feature-b.txt'), 'conflicting work from Bob\n');
  await execFileAsync('git', ['-C', devB, 'add', 'feature-b.txt']);
  await execFileAsync('git', ['-C', devB, 'commit', '-m', 'Bob upstream feature']);
  const shaB = (await execFileAsync('git', ['-C', devB, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devB, 'push', offlineBare, 'main:refs/heads/main']);
  await rename(offlineBare, upstreamBare);
  githubDown = false;

  const recB = await (await fetch(`${srvUrl}/api/reconcile`, { method: 'POST', headers: authHdr, body: '{}' })).json();
  assert.equal(recB.pushback_pending, 0);
  assert.equal(recB.outbox_pending, 0);
  assert.equal(recB.conflicts.length, 1, 'true split-brain divergence must record structured conflict');
  const cf = recB.conflicts[0];
  const expectRescue = `refs/heads/bloodrun-reconcile/main-${shaA.slice(0, 8)}`;
  assert.equal(cf.local_sha, shaA);
  assert.equal(cf.upstream_sha, shaB);
  assert.equal(cf.rescue_ref, expectRescue);
  // Upstream main MUST still be Bob's shaB (NEVER force-pushed!) AND rescue branch MUST hold Alice's shaA!
  assert.equal((await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', 'refs/heads/main'])).stdout.trim(), shaB);
  assert.equal((await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', expectRescue])).stdout.trim(), shaA);
  assert.ok(checkPosts.some((c) => c.name === 'bloodrun / reconcile' && c.conclusion === 'action_required' && c.head_sha === shaA));
  assert.ok(checkPosts.some((c) => c.head_sha === shaA && c.conclusion === 'success'));

  // Verify GET /api/reconcile, GET /health conflict visibility & DELETE /api/reconcile/conflicts/<id>
  const getRec = await (await fetch(`${srvUrl}/api/reconcile`, { headers: authHdr })).json();
  assert.equal(getRec.conflicts.length, 1);
  assert.equal(getRec.conflicts[0].rescue_ref, expectRescue);
  const hEnd = await (await fetch(`${srvUrl}/health`, { headers: authHdr })).json();
  assert.equal(hEnd.conflicts_pending, 1);
  const delC = await fetch(`${srvUrl}/api/reconcile/conflicts/${getRec.conflicts[0].id}`, { method: 'DELETE', headers: authHdr });
  assert.equal(delC.status, 200);
  const hCleared = await (await fetch(`${srvUrl}/health`, { headers: authHdr })).json();
  assert.equal(hCleared.conflicts_pending, 0);
});

test('72. Annotated tags peel for Checks API, webhook echo & rescue-branch dedupe, inbound mirror sync & hidden internal refs', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const appKeyPath = join(work, 'app72.pem');
  await writeFile(appKeyPath, privateKey, { mode: 0o600 });

  const { bareDir: upstreamBare, srcDir: devA, sha: initSha } = await initDemoBareRepo(gitBase, 'acme', 'chase72', {
    '.bloodrun/workflows/ci.yml': `name: TagAndEchoCI
on:
  push:
    branches: [main]
    tags: ['v*']
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "TAG_ECHO_OK sha=$GITHUB_SHA ref=$GITHUB_REF"
`,
  });

  const checkPosts = [];
  const mockGh = await startHttpServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url.endsWith('/access_tokens')) {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ token: 'ghs_chase_72' }));
        return;
      }
      if (req.method === 'POST' && req.url.endsWith('/check-runs')) {
        checkPosts.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ id: 720 + checkPosts.length }));
        return;
      }
      res.writeHead(200); res.end('{}');
    });
  });
  t.after(() => mockGh.srv.close());

  const { port: srvPort } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/chase72',
    '--git-base', gitBase, '--api-base', mockGh.url,
    '--app-id', '9072', '--app-private-key', appKeyPath, '--app-installation-id', '72',
    '--webhook-secret', 'whsec-72', '--ui-token', 'tok-72',
    '--state-dir', stateDir, '--cache-dir', cacheDir, '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${srvPort}`;
  const authHdr = { Authorization: 'Bearer tok-72', 'Content-Type': 'application/json' };
  // Also verifies optional `.git` suffix on Smart HTTP URL (`/git/acme/chase72`)!
  const mirrorUrl = `http://bloodrun:tok-72@127.0.0.1:${srvPort}/git/acme/chase72`;

  // 1) Push annotated tag `v1.0.0` (tag object SHA != commit SHA) -> CI & Check Run MUST use peeled commit SHA!
  await execFileAsync('git', ['-C', devA, 'tag', '-a', 'v1.0.0', '-m', 'Release v1.0.0']);
  const tagObjSha = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'refs/tags/v1.0.0'])).stdout.trim();
  assert.notEqual(tagObjSha, initSha, 'annotated tag object SHA must differ from commit SHA');
  await execFileAsync('git', ['-C', devA, 'push', mirrorUrl, 'main:refs/heads/main', 'refs/tags/v1.0.0:refs/tags/v1.0.0'], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  await waitRuns(srvUrl, (d) => d.runs.length === 2 && d.runs.every((r) => r.status === 'success'), authHdr);
  const rec1 = await (await fetch(`${srvUrl}/api/reconcile`, { method: 'POST', headers: authHdr, body: '{}' })).json();
  assert.equal(rec1.pushback_pending, 0);
  assert.equal(rec1.outbox_pending, 0);
  // Upstream tag MUST preserve the annotated tag object, while Check Runs MUST target the peeled commit SHA!
  assert.equal((await execFileAsync('git', ['--git-dir', upstreamBare, 'rev-parse', 'refs/tags/v1.0.0'])).stdout.trim(), tagObjSha);
  assert.ok(checkPosts.length >= 2);
  assert.ok(checkPosts.every((c) => c.head_sha === initSha), 'Check Runs MUST use peeled commit SHA, never tag object SHA');

  // 2) Webhook echo of the commit already tested via local mirror -> ignored (zero duplicate CI run!)
  const echoBody = JSON.stringify({
    ref: 'refs/heads/main', after: initSha, before: '0000000000000000000000000000000000000000',
    repository: { full_name: 'acme/chase72' }, pusher: { name: 'bloodrun' },
  });
  const echoSig = 'sha256=' + createHmac('sha256', 'whsec-72').update(echoBody).digest('hex');
  const echoRes = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': echoSig, 'X-GitHub-Delivery': 'd72-echo' },
    body: echoBody,
  });
  assert.equal(echoRes.status, 200);
  assert.match(await echoRes.text(), /already tested via local mirror/);

  // 3) Webhook for `refs/heads/bloodrun-reconcile/*` rescue branch -> ignored!
  const rescueBody = JSON.stringify({
    ref: `refs/heads/bloodrun-reconcile/main-${initSha.slice(0, 8)}`, after: initSha, before: '0000000000000000000000000000000000000000',
    repository: { full_name: 'acme/chase72' }, pusher: { name: 'bloodrun' },
  });
  const rescueSig = 'sha256=' + createHmac('sha256', 'whsec-72').update(rescueBody).digest('hex');
  const rescueRes = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-Hub-Signature-256': rescueSig, 'X-GitHub-Delivery': 'd72-rescue' },
    body: rescueBody,
  });
  assert.equal(rescueRes.status, 200);
  assert.match(await rescueRes.text(), /bloodrun rescue ref/);

  // 4) Inbound mirror refresh: someone pushes directly to upstream GitHub -> POST /api/reconcile updates mirror!
  await writeFile(join(devA, 'direct-gh.txt'), 'pushed straight to github\n');
  await execFileAsync('git', ['-C', devA, 'add', 'direct-gh.txt']);
  await execFileAsync('git', ['-C', devA, 'commit', '-m', 'direct push to origin']);
  const directSha = (await execFileAsync('git', ['-C', devA, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devA, 'push', upstreamBare, 'main:refs/heads/main']);
  await fetch(`${srvUrl}/api/reconcile`, { method: 'POST', headers: authHdr, body: '{}' });

  // Mirror ls-remote MUST show fresh directSha AND hide all internal `refs/bloodrun/*` refs!
  const { stdout: lsOut } = await execFileAsync('git', ['ls-remote', mirrorUrl], {
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  });
  assert.ok(lsOut.includes(`${directSha}\trefs/heads/main`), 'inbound mirror sync MUST advance mirror main to direct upstream push');
  assert.ok(!lsOut.includes('refs/bloodrun/'), 'internal refs/bloodrun/* MUST be hidden via transfer.hideRefs');
});

test('73. Zero false greens: reusable workflow, container:, environment:, and OS-mismatched runs-on fail closed', async (t) => {
  const dir = await mkWork(t);

  // 1) Reusable workflow job (`jobs.<id>.uses:`) MUST fail closed (never 0-step green!)
  const wfReuse = join(dir, 'reuse.yml');
  await writeFile(wfReuse, `name: Reuse
on: push
jobs:
  call_shared:
    uses: ./.github/workflows/shared.yml
`);
  const r1 = await runBr(['run', wfReuse, '-C', dir, '--json']);
  assert.equal(r1.code, 1, 'reusable workflow must fail closed');
  assert.match(r1.stdout, /reusable workflow.*not supported/i);

  // 2) `container:` job MUST fail closed (never silently run on bare host!)
  const wfCont = join(dir, 'cont.yml');
  await writeFile(wfCont, `name: Cont
on: push
jobs:
  c:
    runs-on: ${RUNS_ON}
    container: node:22-alpine
    steps:
      - run: echo should-not-run
`);
  const r2 = await runBr(['run', wfCont, '-C', dir, '--json']);
  assert.equal(r2.code, 1, 'container job must fail closed');
  assert.match(r2.stdout, /container.*not supported/i);

  // 3) `environment:` job MUST fail closed unless --allow-unsupported-actions
  const wfEnv = join(dir, 'env.yml');
  await writeFile(wfEnv, `name: DeployEnv
on: push
jobs:
  prod:
    runs-on: ${RUNS_ON}
    environment:
      name: production
    steps:
      - run: echo should-not-deploy
`);
  const r3 = await runBr(['run', wfEnv, '-C', dir, '--json']);
  assert.equal(r3.code, 1, 'environment job must fail closed');
  assert.match(r3.stdout, /environment.*not supported/i);

  // 4) Non-host OS matrix legs MUST fail closed (only host OS leg passes!)
  const wfOs = join(dir, 'os.yml');
  await writeFile(wfOs, `name: CrossOS
on: push
jobs:
  build:
    runs-on: \${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest, macos-latest]
    steps:
      - shell: ${SHELL}
        run: echo hi
`);
  const r4 = await runBr(['run', wfOs, '-C', dir, '--json']);
  assert.equal(r4.code, 1, 'non-host OS matrix legs must fail closed');
  const j4 = JSON.parse(r4.stdout);
  assert.equal(j4.workflows[0].passed, 1, 'only host OS leg passes');
  assert.equal(j4.workflows[0].failed, 2, 'non-host OS legs fail closed');
});

test('74. Honest native actions: checkout rejects cross-repo/ref, setup-python & setup-node verify real versions', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const dir = await mkWork(t);
  const binDir = join(dir, 'fakebin');
  await mkdir(binDir, { recursive: true });
  await writeFile(join(binDir, 'python3.12'), '#!/bin/sh\necho Python 3.12.9\n', { mode: 0o755 });
  await writeFile(join(binDir, 'python3.11'), '#!/bin/sh\necho Python 3.11.7\n', { mode: 0o755 });
  await writeFile(join(binDir, 'python3'), '#!/bin/sh\necho Python 3.12.9\n', { mode: 0o755 });
  await writeFile(join(binDir, 'node'), '#!/bin/sh\necho v22.23.3\n', { mode: 0o755 });
  const env = { ...process.env, PATH: `${binDir}:${process.env.PATH || ''}` };

  // 1) Cross-repo checkout fails closed
  const wfRepo = join(dir, 'co-repo.yml');
  await writeFile(wfRepo, `name: CrossRepo
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: other/secret-repo
`);
  const rRepo = await runBr(['run', wfRepo, '-C', dir, '--json'], { env });
  assert.equal(rRepo.code, 1);
  assert.match(rRepo.stdout, /cross-repository checkout/i);

  // 2) Custom ref checkout fails closed
  const wfRef = join(dir, 'co-ref.yml');
  await writeFile(wfRef, `name: CustomRef
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: release-v99
`);
  const rRef = await runBr(['run', wfRef, '-C', dir, '--json'], { env });
  assert.equal(rRef.code, 1);
  assert.match(rRef.stdout, /custom ref/i);

  // 3) setup-python fails closed on mismatched version (3.99), succeeds on 3.12 & outputs actual 3.12.9!
  const wfPyBad = join(dir, 'py-bad.yml');
  await writeFile(wfPyBad, `name: PyBad
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: '3.99'
`);
  const rPyBad = await runBr(['run', wfPyBad, '-C', dir, '--json'], { env });
  assert.equal(rPyBad.code, 1);
  assert.match(rPyBad.stdout, /requested Python '3\.99' not found/i);

  const wfPyOk = join(dir, 'py-ok.yml');
  await writeFile(wfPyOk, `name: PyOk
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    outputs:
      pyv: \${{ steps.py.outputs.python-version }}
      nv: \${{ steps.nd.outputs.node-version }}
    steps:
      - id: py
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - id: nd
        uses: actions/setup-node@v4
        with:
          node-version: '22'
`);
  const rPyOk = await runBr(['run', wfPyOk, '-C', dir, '--json'], { env });
  assert.equal(rPyOk.code, 0, rPyOk.stderr + rPyOk.stdout);
  const outs = JSON.parse(rPyOk.stdout).workflows[0].jobs[0].outputs;
  assert.equal(outs.pyv, '3.12.9', 'setup-python must report actual probed version, not requested string');
  assert.equal(outs.nv, '22.23.3', 'setup-node must report actual probed version, not requested string');

  // 3b) Coexisting python3 (3.12) & python3.11 (3.11.7): requesting 3.11 MUST shim python3 -> 3.11.7!
  const wfPy311 = join(dir, 'py-311.yml');
  await writeFile(wfPy311, `name: Py311Shim
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    outputs:
      actual: \${{ steps.chk.outputs.v }}
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - id: chk
        shell: bash
        run: echo "v=$(python3 --version)" >> "$GITHUB_OUTPUT"
`);
  const rPy311 = await runBr(['run', wfPy311, '-C', dir, '--cache-dir', join(dir, 'c-py'), '--json'], { env });
  assert.equal(rPy311.code, 0, rPy311.stderr + rPy311.stdout);
  assert.equal(JSON.parse(rPy311.stdout).workflows[0].jobs[0].outputs.actual, 'Python 3.11.7');

  // 4) setup-node fails closed on impossible version (never falls back to host Node 22!)
  const wfNodeBad = join(dir, 'node-bad.yml');
  await writeFile(wfNodeBad, `name: NodeBad
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: '99.0.0'
`);
  const rNodeBad = await runBr(['run', wfNodeBad, '-C', dir, '--json'], { env });
  assert.equal(rNodeBad.code, 1);
  assert.match(rNodeBad.stdout, /requested Node '99\.0\.0' not found/i);
});

test('75. Server caching is opt-in & deploy/publish commands never cache even with --cache', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const counterFile = join(work, 'deploy-count.txt');

  // 1) Opt-in check: server WITHOUT --cache runs identical push twice without caching
  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'optincache', {
    '.bloodrun/workflows/ci.yml': `name: OptIn
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "ran-fresh"
`,
  });
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/optincache',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const send = async (deliv) => {
    const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
      method: 'POST',
      headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': deliv },
      body: JSON.stringify({ ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), repository: { full_name: 'acme/optincache' }, pusher: { name: 'dev' } }),
    });
    assert.equal(r.status, 202);
    const rid = (await r.json()).run_id;
    for (let i = 0; i < 80; i++) {
      const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
      if (j.status === 'success' || j.status === 'failure') return j;
      await new Promise((res) => setTimeout(res, 50));
    }
    throw new Error('timeout');
  };
  const r1 = await send('opt-1');
  const r2 = await send('opt-2');
  assert.equal(r1.status, 'success');
  assert.equal(r2.status, 'success');
  assert.equal(r2.workflows[0].cached_steps, 0, 'bloodrun server MUST NOT step-cache unless --cache is passed');

  // 2) Even with --cache, deploy/publish commands (npm publish, terraform apply, kubectl apply, wrangler deploy) NEVER cache!
  const depDir = join(work, 'dep');
  await mkdir(depDir, { recursive: true });
  const wfDep = join(depDir, 'deploy.yml');
  await writeFile(wfDep, `name: Deploy
on: push
jobs:
  ship:
    runs-on: ubuntu-latest
    steps:
      - name: Ship package
        shell: bash
        run: |
          # fake wrapper matching real deploy commands (including flags between tool & subcommand!)
          echo x >> "${counterFile}"
          false || true # terraform -chdir=infra apply
`);
  const d1 = await runBr(['run', wfDep, '-C', depDir, '--cache', '--cache-dir', cacheDir, '--json']);
  const d2 = await runBr(['run', wfDep, '-C', depDir, '--cache', '--cache-dir', cacheDir, '--json']);
  assert.equal(d1.code, 0, d1.stderr + d1.stdout);
  assert.equal(d2.code, 0, d2.stderr + d2.stdout);
  assert.equal(JSON.parse(d2.stdout).workflows[0].cached_steps, 0, 'deploy/publish step MUST NOT be cached');
  const lines = (await readFile(counterFile, 'utf8')).trim().split('\n');
  assert.equal(lines.length, 2, 'deploy command must execute on both runs');
});

test('76. Security: strict host-env allowlist + Linux --sandbox masks App key & ssh/serve.json + fork-PR gate', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');

  // 1) --allow-fork-prs without --sandbox MUST fail closed at startup!
  const badFork = await runBr([
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/sec76',
    '--allow-fork-prs', '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  assert.equal(badFork.code, 2, 'server must refuse --allow-fork-prs without --sandbox');
  assert.match(badFork.stderr, /--allow-fork-prs without (Linux )?--sandbox/i);

  // 2) Plant an App private key inside <state_dir>/app/private-key.pem AND an external key file
  await mkdir(join(stateDir, 'app'), { recursive: true });
  const appKeyPath = join(stateDir, 'app', 'private-key.pem');
  await writeFile(appKeyPath, 'TOP_SECRET_APP_PEM_SHOULD_BE_MASKED\n', { mode: 0o600 });
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  const extKeyPath = join(work, 'ext-app.pem');
  await writeFile(extKeyPath, privateKey, { mode: 0o600 });

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'sec76', {
    '.bloodrun/workflows/ci.yml': `name: SecCheck
on: push
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          test -z "\${AWS_SECRET_ACCESS_KEY:-}"
          test -z "\${DATABASE_URL:-}"
          test -z "\${STRIPE_SECRET_KEY:-}"
          if cat "${appKeyPath}" 2>/dev/null | grep -q TOP_SECRET_APP_PEM; then
            echo "LEAKED_STATE_APP_KEY" >&2
            exit 91
          fi
          if cat "${join(stateDir, 'ssh', 'serve.json')}" 2>/dev/null | grep -q notify_token; then
            echo "LEAKED_SSH_SERVE_JSON" >&2
            exit 92
          fi
          if [ -s "${extKeyPath}" ]; then
            echo "LEAKED_EXT_APP_KEY" >&2
            exit 93
          fi
          if ls -A "${join(stateDir, 'mirrors')}" 2>/dev/null | grep -q .; then
            echo "LEAKED_MIRRORS_DIR" >&2
            exit 94
          fi
          if cat "/proc/\$PPID/environ" 2>/dev/null | tr '\\0' '\\n' | grep -q AWS_SECRET_ACCESS_KEY; then
            echo "LEAKED_PROC_ENVIRON" >&2
            exit 95
          fi
          if cat "/proc/\$PPID/root${appKeyPath}" 2>/dev/null | grep -q TOP_SECRET_APP_PEM; then
            echo "LEAKED_PROC_ROOT" >&2
            exit 96
          fi
          echo "SANDBOX_ISOLATION_VERIFIED"
`,
  });

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/sec76',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
    '--app-id', '9076', '--app-private-key', extKeyPath, '--sandbox',
  ], {
    ...process.env,
    AWS_SECRET_ACCESS_KEY: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    DATABASE_URL: 'postgres://admin:supersecret@db.internal/prod',
    STRIPE_SECRET_KEY: 'sk_live_must_never_leak',
  });

  const wh = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'sec76-1' },
    body: JSON.stringify({ ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), repository: { full_name: 'acme/sec76' }, pusher: { name: 'dev' } }),
  });
  assert.equal(wh.status, 202);
  const rid = (await wh.json()).run_id;
  let runJson = null;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`http://127.0.0.1:${port}/api/runs/${rid}`)).json();
    if (j.status === 'success' || j.status === 'failure') { runJson = j; break; }
    await new Promise((res) => setTimeout(res, 50));
  }
  assert.ok(runJson, 'sec76 run timed out');
  assert.equal(runJson.status, 'success', JSON.stringify(runJson));
  assert.match(runJson.workflows[0].jobs[0].steps[0].log, /SANDBOX_ISOLATION_VERIFIED/);

  // 3) Malformed overlapping path POST /api/runs/cancel MUST NOT crash the server!
  const badCancel = await fetch(`http://127.0.0.1:${port}/api/runs/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(badCancel.status, 404);
  const stillAlive = await fetch(`http://127.0.0.1:${port}/health`);
  assert.equal(stillAlive.status, 200);
});

test('77. Durability: >72h-old unpushed pushback commits NEVER expire & default state_dir lives outside ~/.cache', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const xdgState = join(work, 'xdg-state');
  const xdgCache = join(work, 'xdg-cache');

  // 1) Verify default state_dir uses XDG_STATE_HOME (NOT XDG_CACHE_HOME!)
  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'dur77', {
    '.bloodrun/workflows/ci.yml': `name: Dur\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n`,
  });
  const s1 = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/dur77', '--git-base', gitBase,
  ], { ...process.env, XDG_STATE_HOME: xdgState, XDG_CACHE_HOME: xdgCache });
  assert.equal(existsSync(join(xdgState, 'bloodrun', 'runs')), true, 'default state_dir MUST be in XDG_STATE_HOME/bloodrun');
  assert.equal(existsSync(join(xdgCache, 'bloodrun', 'server')), false, 'state_dir MUST NOT live under ~/.cache');
  s1.srv.kill('SIGKILL');

  // 2) Plant a 30-day-old pushback entry while upstream is unreachable -> MUST survive reconcile (NEVER dropped after 72h!)
  const stateDir = join(work, 'state2');
  const pbDir = join(stateDir, 'pushback');
  await mkdir(pbDir, { recursive: true });
  const thirtyDaysAgo = Math.floor(Date.now() / 1000) - 30 * 86400;
  const pbFile = join(pbDir, 'old-commit.json');
  await writeFile(pbFile, JSON.stringify({
    repo: 'acme/dur77',
    git_ref: 'refs/heads/main',
    sha,
    created_unix: thirtyDaysAgo,
    attempts: 1,
    next_retry_unix: 0,
  }));

  const s2 = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/dur77',
    '--git-base', join(work, 'offline-nonexistent'), '--state-dir', stateDir, '--cache-dir', xdgCache,
  ]);
  const rec = await fetch(`http://127.0.0.1:${s2.port}/api/reconcile`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(rec.status, 200);
  assert.equal(existsSync(pbFile), true, '30-day-old unpushed pushback entry MUST NEVER be deleted by 72h expiry');
});

test('78. Durable queue/ survives restart, interrupted running -> cancelled, and POST /api/runs/<id>/cancel kills active step', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test'); return; }
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'q78', {
    '.bloodrun/workflows/ci.yml': `name: Q78
on: push
jobs:
  work:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          if [ -f slow.flag ]; then
            echo "STARTING_SLOW_STEP"
            sleep 30
          else
            echo "FAST_RECOVERY_OK"
          fi
`,
  });

  // Plant 1) an interrupted "running" run on disk, and 2) a pending durable trigger in queue/!
  await mkdir(join(stateDir, 'runs'), { recursive: true });
  await mkdir(join(stateDir, 'queue'), { recursive: true });
  await writeFile(join(stateDir, 'runs', 'r1-deadbeef.json'), JSON.stringify({
    run_id: 'r1-deadbeef', run_number: 1, repo: 'acme/q78', event: 'pull_request',
    ref: 'main', git_ref: 'refs/pull/9/head', sha, actor: 'outsider', is_fork_pr: true,
    pr_action: 'opened', inputs: {}, status: 'running', elapsed_ms: 12.3, workflows: [],
  }));
  const qRid = `r2-${sha.slice(0, 8)}`;
  await writeFile(join(stateDir, 'queue', `${qRid}.json`), JSON.stringify({
    run_id: qRid, run_number: 2, repo: 'acme/q78', clone_url: `${gitBase}/acme/q78.git`,
    event: 'push', git_ref: 'refs/heads/main', ref_name: 'main', is_tag: false,
    sha, before_sha: '0'.repeat(40), actor: 'recovered', pr_action: '', is_fork_pr: false,
    changed_files: [], event_fields: {}, event_payload: '{}', inputs: {}, workflow_filter: '',
    cron_min: 0, cron_hour: 0, cron_dom: 0, cron_mon: 0, cron_dow: 0,
  }));

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/q78',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
    '--exec-workers', '4',
  ]);
  const srvUrl = `http://127.0.0.1:${port}`;

  // 1) Interrupted r1-deadbeef MUST be marked cancelled on startup AND preserve is_fork_pr=true!
  const r1 = await (await fetch(`${srvUrl}/api/runs/r1-deadbeef`)).json();
  assert.equal(r1.status, 'cancelled', 'interrupted running run must transition to cancelled on restart');
  assert.equal(r1.is_fork_pr, true, 'restart cancel rewrite MUST preserve is_fork_pr (prevent replay privilege escalation!)');
  assert.match(r1.error, /interrupted by server restart/i);

  // 1b) Cancelling an already-completed run MUST return 409 Conflict and leave no orphan cancel file!
  const cDone = await fetch(`${srvUrl}/api/runs/r1-deadbeef/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(cDone.status, 409);
  assert.equal(existsSync(join(stateDir, 'cancel', 'r1-deadbeef')), false);

  // 2) Recovered durable queue trigger r2 MUST execute automatically to success & delete its queue file!
  let r2 = null;
  for (let i = 0; i < 80; i++) {
    const resp = await fetch(`${srvUrl}/api/runs/${qRid}`);
    if (resp.status === 200) {
      const j = await resp.json();
      if (j.status === 'success' || j.status === 'failure') { r2 = j; break; }
    }
    await new Promise((res) => setTimeout(res, 50));
  }
  assert.ok(r2 && r2.status === 'success', `recovered queue trigger failed: ${JSON.stringify(r2)}`);
  assert.equal(existsSync(join(stateDir, 'queue', `${qRid}.json`)), false, 'queue file must be deleted on completion');

  // 3) Push a commit with slow.flag (sleep 30), then cancel it via POST /api/runs/<id>/cancel -> must terminate in <4s!
  const devDir = join(work, 'dev');
  await execFileAsync('git', ['clone', join(gitBase, 'acme', 'q78.git'), devDir]);
  await execFileAsync('git', ['-C', devDir, 'config', 'user.name', 'dev']);
  await execFileAsync('git', ['-C', devDir, 'config', 'user.email', 'dev@test']);
  await writeFile(join(devDir, 'slow.flag'), '1');
  await execFileAsync('git', ['-C', devDir, 'add', 'slow.flag']);
  await execFileAsync('git', ['-C', devDir, 'commit', '-m', 'slow step']);
  const slowSha = (await execFileAsync('git', ['-C', devDir, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devDir, 'push', 'origin', 'main']);

  const wh = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'q78-slow' },
    body: JSON.stringify({ ref: 'refs/heads/main', after: slowSha, before: sha, repository: { full_name: 'acme/q78' }, pusher: { name: 'dev' } }),
  });
  assert.equal(wh.status, 202);
  const slowRid = (await wh.json()).run_id;

  // Wait until it transitions to running
  for (let i = 0; i < 60; i++) {
    const resp = await fetch(`${srvUrl}/api/runs/${slowRid}`);
    if (resp.status === 200 && (await resp.json()).status === 'running') break;
    await new Promise((res) => setTimeout(res, 50));
  }
  const tCancel = performance.now();
  const cRes = await fetch(`${srvUrl}/api/runs/${slowRid}/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(cRes.status, 200);
  let r3 = null;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`${srvUrl}/api/runs/${slowRid}`)).json();
    if (j.status === 'cancelled' || j.status === 'failure' || j.status === 'success') { r3 = j; break; }
    await new Promise((res) => setTimeout(res, 50));
  }
  const cancelMs = performance.now() - tCancel;
  assert.ok(r3, 'cancelled run never finalized');
  assert.equal(r3.status, 'cancelled', `expected cancelled status, got ${JSON.stringify(r3)}`);
  assert.ok(cancelMs < 5000, `cancel took ${cancelMs.toFixed(0)}ms (should kill sleep 30 immediately!)`);
});

test('79. CLI fail-closed parsing: --help never runs workflows & invalid flags fail with exit 2', async (t) => {
  const dir = await mkWork(t);
  const marker = join(dir, 'should-not-exist.txt');
  await mkdir(join(dir, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(dir, '.bloodrun', 'workflows', 'ci.yml'), `name: Boom
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo ran > ${JSON.stringify(marker)}
`);
  const rh = await runBr(['run', '--help', '-C', dir]);
  assert.equal(rh.code, 0, rh.stderr);
  assert.match(rh.stdout, /RUN OPTIONS:/);
  assert.equal(existsSync(marker), false, 'bloodrun run --help MUST NOT execute workflows');

  const rBogus = await runBr(['run', '--bogus-flag']);
  assert.equal(rBogus.code, 2);
  assert.match(rBogus.stderr, /unknown option/i);

  const rMissingW = await runBr(['run', '-W']);
  assert.equal(rMissingW.code, 2);

  const rBadW = await runBr(['run', '-W', 'notanint']);
  assert.equal(rBadW.code, 2);

  const rBadSec = await runBr(['run', '-s', 'NOEQUALS']);
  assert.equal(rBadSec.code, 2);

  const rBadCache = await runBr(['cache', 'nuke']);
  assert.equal(rBadCache.code, 2);

  const rAgentHelp = await runBr(['agent', '--help']);
  assert.equal(rAgentHelp.code, 0);
  assert.match(rAgentHelp.stdout, /AGENT OPTIONS:/);
});

test('80. Windows --sandbox fails closed (exit 126) instead of running unsandboxed', async (t) => {
  const dir = await mkWork(t);
  const marker = join(dir, 'ran-unsandboxed.txt');
  const wf = join(dir, 'sb.yml');
  await writeFile(wf, `name: SandboxCheck
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo ran > ${JSON.stringify(marker)}
`);
  const r = await runBr(['run', wf, '-C', dir, '--sandbox', '--json']);
  if (isWin) {
    assert.equal(r.code, 126, 'Windows --sandbox MUST fail closed with exit 126');
    assert.equal(existsSync(marker), false, 'Windows --sandbox MUST NOT execute step body');
    const j = JSON.parse(r.stdout);
    assert.equal(j.exit_code, 126);
    assert.match(j.error, /126|sandbox/i);
  } else {
    assert.equal(r.code, 0, r.stderr + r.stdout);
    assert.equal(existsSync(marker), true);
  }
});

test('81. YAML 1.2 steelmanning: anchors/aliases/merge keys, duplicate key rejection, quote guard & tab rejection', async (t) => {
  const dir = await mkWork(t);
  const wfOk = join(dir, 'anchors.yml');
  await writeFile(wfOk, `name: Anchors
on: push
x-defaults: &base_env
  A: "it's # not a comment"
  B: from-base
env:
  <<: *base_env
  B: overridden
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      a: \${{ env.A }}
      b: \${{ env.B }}
    steps:
      - shell: ${SHELL}
        run: echo ok
`);
  const rOk = await runBr(['run', wfOk, '-C', dir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  const jOk = JSON.parse(rOk.stdout);
  assert.equal(jOk.workflows[0].jobs[0].outputs.a, "it's # not a comment");
  assert.equal(jOk.workflows[0].jobs[0].outputs.b, 'overridden');

  // Duplicate keys MUST fail closed
  const wfDup = join(dir, 'dup.yml');
  await writeFile(wfDup, `name: Dup
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - run: echo 1
  j:
    runs-on: ${RUNS_ON}
    steps:
      - run: echo 2
`);
  const rDup = await runBr(['validate', wfDup]);
  assert.equal(rDup.code, 1);
  assert.match(rDup.stderr, /duplicate/i);

  // Tab indentation MUST fail closed
  const wfTab = join(dir, 'tab.yml');
  await writeFile(wfTab, `name: Tab\non: push\njobs:\n\tj:\n\t\truns-on: ${RUNS_ON}\n`);
  const rTab = await runBr(['validate', wfTab]);
  assert.equal(rTab.code, 1);
  assert.match(rTab.stderr, /tab/i);
});

test('82. Expression engine: needs.*.result, JSON .*, typed matrix booleans, short-circuit, GHA coercion & same-step env', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'expr-steel.yml');
  const outCmd = (k, v) => isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "${k}=${v}"`
    : `echo "${k}=${v}" >> "$GITHUB_OUTPUT"`;
  await writeFile(wf, `name: ExprSteel
on: push
jobs:
  u1:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo u1
  u2:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo u2
  check:
    needs: [u1, u2]
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        flag: [true]
        num: [42]
    outputs:
      wildcard: \${{ steps.s.outputs.wc }}
      jfilter: \${{ steps.s.outputs.jf }}
      stepenv: \${{ steps.s.outputs.se }}
    steps:
      - id: s
        if: \${{ matrix.flag == true && matrix.num == 42 && (null == 0) && !('true' == true) && (true || fromJSON('INVALID')) }}
        env:
          LOCAL_X: same-step-val
        shell: ${SHELL}
        run: |
          ${outCmd('wc', "${{ join(needs.*.result, ',') }}")}
          ${outCmd('jf', "${{ join(fromJSON('[{\"name\":\"alpha\"},{\"name\":\"beta\"}]').*.name, '+') }}")}
          ${outCmd('se', '${{ env.LOCAL_X }}')}
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const chk = JSON.parse(r.stdout).workflows[0].jobs.find(j => j.id.startsWith('check'));
  assert.equal(chk.outputs.wildcard, 'success,success');
  assert.equal(chk.outputs.jfilter, 'alpha+beta');
  assert.equal(chk.outputs.stepenv, 'same-step-val');
});

test('83. Scope soundness & root build-artifact cache: root node test invalidates on src/ edit & deletes never cache', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'src'), { recursive: true });
  await mkdir(join(dir, 'tests'), { recursive: true });
  await writeFile(join(dir, 'src', 'lib.js'), 'export const V = 1;\n');
  await writeFile(join(dir, 'tests', 'app.js'), "import { V } from '../src/lib.js'; if (V !== 1) process.exit(1); console.log('V=' + V);\n");
  await writeFile(join(dir, 'package.json'), JSON.stringify({ type: 'module' }));
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wf = join(dir, 'root-scope.yml');
  await writeFile(wf, `name: RootScope
on: push
jobs:
  t:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node tests/app.js
`);
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  // Mutate src/lib.js (outside tests/) -> root `node tests/app.js` MUST NOT hit stale cache and MUST FAIL!
  await writeFile(join(dir, 'src', 'lib.js'), 'export const V = 99;\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 1, 'root node tests/app.js MUST invalidate when src/lib.js changes');
});

test('84. actions/cache: fail-on-cache-miss, restore-keys prefix match, lookup-only & multi-line paths', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'dirA'), { recursive: true });
  await mkdir(join(dir, 'dirB'), { recursive: true });
  await writeFile(join(dir, 'dirA', 'a.txt'), 'AAA');
  await writeFile(join(dir, 'dirB', 'b.txt'), 'BBB');

  // 1) fail-on-cache-miss: true fails closed on cold miss
  const wfFail = join(dir, 'fail-miss.yml');
  await writeFile(wfFail, `name: FailMiss
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: dirA
          key: missing-key-v1
          fail-on-cache-miss: true
`);
  const rf = await runBr(['run', wfFail, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(rf.code, 1, 'fail-on-cache-miss: true must fail closed');

  // 2) Multi-line path save at job end, then restore-keys prefix match + lookup-only check!
  const wfSave = join(dir, 'save-multi.yml');
  await writeFile(wfSave, `name: SaveMulti
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: |
            dirA
            dirB
          key: multi-v1-aaa
`);
  const rs = await runBr(['run', wfSave, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(rs.code, 0, rs.stderr + rs.stdout);

  // Remove dirA & dirB, then lookup-only: true must NOT restore them while reporting cache-hit=true
  await rm(join(dir, 'dirA'), { recursive: true, force: true });
  await rm(join(dir, 'dirB'), { recursive: true, force: true });
  const wfLo = join(dir, 'lookup-only.yml');
  await writeFile(wfLo, `name: LookupOnly
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      hit: \${{ steps.c.outputs.cache-hit }}
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: |
            dirA
            dirB
          key: multi-v1-aaa
          lookup-only: true
`);
  const rlo = await runBr(['run', wfLo, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(rlo.code, 0, rlo.stderr + rlo.stdout);
  assert.equal(JSON.parse(rlo.stdout).workflows[0].jobs[0].outputs.hit, 'true');
  assert.equal(existsSync(join(dir, 'dirA', 'a.txt')), false, 'lookup-only must NOT restore files');

  // 3) restore-keys prefix match restores both dirA and dirB with cache-hit=false & cache-matched-key=multi-v1-aaa!
  const wfRk = join(dir, 'restore-keys.yml');
  await writeFile(wfRk, `name: RestoreKeys
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      hit: \${{ steps.c.outputs.cache-hit }}
      matched: \${{ steps.c.outputs.cache-matched-key }}
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: |
            dirA
            dirB
          key: multi-v1-bbb
          restore-keys: |
            multi-v1-
`);
  const rrk = await runBr(['run', wfRk, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(rrk.code, 0, rrk.stderr + rrk.stdout);
  const outs = JSON.parse(rrk.stdout).workflows[0].jobs[0].outputs;
  assert.equal(outs.hit, 'false');
  assert.equal(outs.matched, 'multi-v1-aaa');
  assert.equal(await readFile(join(dir, 'dirA', 'a.txt'), 'utf8'), 'AAA');
  assert.equal(await readFile(join(dir, 'dirB', 'b.txt'), 'utf8'), 'BBB');
});

test('85. Remote CAS security hardening: rejects dangerous env_delta, untrusted path_delta, TE:chunked & dup Auth', async (t) => {
  const srvCache = await mkWork(t);
  const srv = spawn(BIN, ['cache', 'serve', '--bind', '127.0.0.1:0', '--cache-dir', srvCache, '--token', 'CAS_SEC_TOK'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => { try { srv.kill('SIGKILL'); } catch {} });
  const srvUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const to = setTimeout(() => reject(new Error('cache serve timeout: ' + buf)), 5000);
    srv.stdout.on('data', (d) => {
      buf += d.toString('utf8');
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(to); resolve(m[1]); }
    });
  });
  const port = Number(new URL(srvUrl).port);
  const key = 'b'.repeat(64);

  // 1) Poisoned env_delta (LD_PRELOAD) -> HTTP 400
  const rEnv = await fetch(`${srvUrl}/v1/steps/${key}`, {
    method: 'PUT',
    headers: { Authorization: 'Bearer CAS_SEC_TOK' },
    body: JSON.stringify({ exit_code: 0, env_delta: { LD_PRELOAD: '/tmp/evil.so' }, path_delta: [], outputs: {}, artifacts: [], log: '' }),
  });
  assert.equal(rEnv.status, 400, 'CAS must reject dangerous env_delta keys');

  // 2) Poisoned path_delta (/tmp/evil-bin) -> HTTP 400
  const rPath = await fetch(`${srvUrl}/v1/steps/${key}`, {
    method: 'PUT',
    headers: { Authorization: 'Bearer CAS_SEC_TOK' },
    body: JSON.stringify({ exit_code: 0, env_delta: {}, path_delta: ['/tmp/evil-bin'], outputs: {}, artifacts: [], log: '' }),
  });
  assert.equal(rPath.status, 400, 'CAS must reject untrusted path_delta entries');

  // 3) Raw TCP: Transfer-Encoding: chunked on /v1/steps -> 501, duplicate Authorization -> 400
  const sendRaw = (raw) => new Promise((resolve, reject) => {
    const sock = createConnection({ host: '127.0.0.1', port }, () => sock.write(raw));
    let data = '';
    sock.on('data', (c) => { data += c.toString('latin1'); });
    sock.on('end', () => resolve(data));
    sock.on('error', reject);
  });
  const teResp = await sendRaw(`PUT /v1/steps/${key} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer CAS_SEC_TOK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n`);
  assert.match(teResp, /^HTTP\/1\.1 501 /);
  const dupAuthResp = await sendRaw(`GET /v1/steps/${key} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer CAS_SEC_TOK\r\nAuthorization: Bearer OTHER\r\nConnection: close\r\n\r\n`);
  assert.match(dupAuthResp, /^HTTP\/1\.1 400 /);
});

test('86. Server reverse-proxy auth enforcement, browser /login HttpOnly cookie & single-instance state lock', async (t) => {
  const stateDir = await mkWork(t);
  const cacheDir = await mkWork(t);

  // 1) Non-loopback --public-url without --webhook-secret MUST fail closed at startup (exit 2)
  const rPub = await runBr([
    'server', '--bind', '127.0.0.1:0', '--public-url', 'https://ci.example.com',
    '--repo', 'acme/demo', '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  assert.equal(rPub.code, 2, 'non-loopback --public-url without --webhook-secret must fail closed');

  // 2) Loopback server with --ui-token: / redirects to /login; POST /login sets HttpOnly cookie; X-Forwarded-For /webhook returns 403!
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/demo',
    '--ui-token', 'ui_browser_secret_42', '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const base = `http://127.0.0.1:${port}`;

  const rRoot = await fetch(`${base}/`, { redirect: 'manual' });
  assert.equal(rRoot.status, 302);
  assert.equal(rRoot.headers.get('location'), '/login');

  const rLoginPage = await fetch(`${base}/login`);
  assert.equal(rLoginPage.status, 200);
  assert.match(await rLoginPage.text(), /name="token"/);

  const rLoginPost = await fetch(`${base}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'token=ui_browser_secret_42',
    redirect: 'manual',
  });
  assert.equal(rLoginPost.status, 302);
  const setCookie = rLoginPost.headers.get('set-cookie') || '';
  assert.match(setCookie, /bloodrun_ui=/);
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Strict/i);
  const cookiePair = setCookie.split(';')[0];

  const rDashOk = await fetch(`${base}/`, { headers: { Cookie: cookiePair } });
  assert.equal(rDashOk.status, 200);
  const rApiUnauth = await fetch(`${base}/api/runs`);
  assert.equal(rApiUnauth.status, 401);

  // Reverse-proxy X-Forwarded-For header on /webhook without --webhook-secret MUST return 403!
  const rProxyWh = await fetch(`${base}/webhook`, {
    method: 'POST',
    headers: { 'X-Forwarded-For': '203.0.113.5', 'X-GitHub-Event': 'push' },
    body: '{}',
  });
  assert.equal(rProxyWh.status, 403, 'proxied /webhook without --webhook-secret must fail closed');

  // 3) Starting a second server on the SAME --state-dir MUST fail closed with exit 2 (server.lock)!
  const rSecond = await runBr([
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/demo',
    '--ui-token', 'ui_browser_secret_42', '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  assert.equal(rSecond.code, 2, 'second bloodrun server on same state-dir must fail closed');
  assert.match(rSecond.stderr, /already running|lock/i);
});

test('87. Workflow concurrency: cancel-in-progress cancels older run & cancelled job runs if: always()/cancelled()', async (t) => {
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const cleanupMarker = join(work, 'cleanup-ran.txt');
  const startedMarker = join(work, 'started-87.txt');
  const sleepStep = isWin
    ? `Set-Content -Path ${JSON.stringify(startedMarker)} -Value "1"; Start-Sleep -Seconds 20`
    : `echo 1 > ${JSON.stringify(startedMarker)}; sleep 20`;
  const markStep = isWin
    ? `Add-Content -Path ${JSON.stringify(cleanupMarker)} -Value "CLEANUP_OK"`
    : `echo "CLEANUP_OK" >> ${JSON.stringify(cleanupMarker)}`;

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'conc87', {
    '.bloodrun/workflows/ci.yml': `name: Conc
on: push
concurrency:
  group: ci-\${{ github.ref }}
  cancel-in-progress: true
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${sleepStep}
      - if: cancelled()
        shell: ${SHELL}
        run: ${markStep}
`,
  });
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/conc87',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
    '--exec-workers', '2',
  ]);
  const base = `http://127.0.0.1:${port}`;
  const sendPush = async (deliv) => {
    const r = await fetch(`${base}/webhook`, {
      method: 'POST',
      headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': deliv },
      body: JSON.stringify({ ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), repository: { full_name: 'acme/conc87' }, pusher: { name: 'dev' } }),
    });
    assert.equal(r.status, 202);
    return (await r.json()).run_id;
  };
  const rid1 = await sendPush('conc-1');
  for (let i = 0; i < 120 && !existsSync(startedMarker); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(existsSync(startedMarker), 'rid1 sleep step never started');
  const rid2 = await sendPush('conc-2');
  let j1 = null;
  for (let i = 0; i < 80; i++) {
    const j = await (await fetch(`${base}/api/runs/${rid1}`)).json();
    if (j.status === 'cancelled' || j.status === 'failure' || j.status === 'success') { j1 = j; break; }
    await new Promise((r) => setTimeout(r, 50));
  }
  await fetch(`${base}/api/runs/${rid2}/cancel`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.ok(j1 && j1.status === 'cancelled', `expected rid1 cancelled by concurrency group, got ${JSON.stringify(j1)}`);
  assert.equal(existsSync(cleanupMarker), true, 'cancelled job MUST run if: cancelled() cleanup step');
});

test('88. GITHUB_STEP_SUMMARY is captured, secret-masked & survives step execution', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'summary.yml');
  const writeSummary = isWin
    ? `Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value "### Summary\`nToken=\${{ secrets.TOK }}"`
    : `printf '### Summary\\nToken=%s\\n' "\${{ secrets.TOK }}" >> "$GITHUB_STEP_SUMMARY"`;
  await writeFile(wf, `name: StepSummary
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${writeSummary}
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', 'TOK=SUPER_SECRET_SUMMARY_TOKEN', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.ok(!r.stdout.includes('SUPER_SECRET_SUMMARY_TOKEN'), 'step summary must mask secrets');
  const rep = JSON.parse(r.stdout);
  const summary = rep.workflows[0].jobs[0].summary || '';
  assert.match(summary, /### Summary/, `expected job.summary to contain heading, got: ${JSON.stringify(summary)}`);
  assert.match(summary, /Token=\*\*\*/, `expected job.summary to contain masked secret, got: ${JSON.stringify(summary)}`);
});

test('89. ssh-key --read-only & --repos per-repo ACLs enforced by ssh-serve', async (t) => {
  const stateDir = await mkWork(t);
  const keyFile = join(stateDir, 'dev.pub');
  const fakePub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@test\n';
  await writeFile(keyFile, fakePub);

  if (!isWin) {
    const add = await runBr(['ssh-key', 'add', keyFile, '--user', 'rodev', '--read-only', '--repos', 'acme/one', '--state-dir', stateDir]);
    assert.equal(add.code, 0, add.stderr + add.stdout);

    const list = await runBr(['ssh-key', 'list', '--state-dir', stateDir]);
    assert.equal(list.code, 0, list.stderr + list.stdout);
    assert.match(list.stdout, /rodev/);
    assert.match(list.stdout, /read-only/i);
    assert.match(list.stdout, /acme\/one/);

    // Empty / invalid --repos MUST fail closed (never wildcard!)
    const addBad = await runBr(['ssh-key', 'add', keyFile, '--user', 'baddev', '--repos', 'not-a-slug', '--state-dir', stateDir]);
    assert.equal(addBad.code, 2, 'invalid --repos in ssh-key add must fail closed');
  }

  await mkdir(join(stateDir, 'ssh'), { recursive: true });
  await mkdir(join(stateDir, 'mirrors'), { recursive: true });
  const mOne = join(stateDir, 'mirrors', 'acme__one.git');
  const mTwo = join(stateDir, 'mirrors', 'acme__two.git');
  await execFileAsync('git', ['init', '--bare', '--quiet', mOne]);
  await execFileAsync('git', ['init', '--bare', '--quiet', mTwo]);
  await writeFile(join(stateDir, 'ssh', 'serve.json'), JSON.stringify({
    repos: ['acme/one', 'acme/two'],
    server_url: 'http://127.0.0.1:1',
    notify_token: 'tok',
  }));

  const rRo = await runBr(['ssh-serve', '--state-dir', stateDir, '--user', 'rodev', '--read-only', '--repos', 'acme/one'], {
    env: { ...process.env, SSH_ORIGINAL_COMMAND: "git-receive-pack 'acme/one.git'" },
  });
  assert.notEqual(rRo.code, 0);
  assert.match(rRo.stderr, /read-only/i);

  const rRepo = await runBr(['ssh-serve', '--state-dir', stateDir, '--user', 'rodev', '--read-only', '--repos', 'acme/one'], {
    env: { ...process.env, SSH_ORIGINAL_COMMAND: "git-upload-pack 'acme/two.git'" },
  });
  assert.notEqual(rRepo.code, 0);
  assert.match(rRepo.stderr, /not authorized/i);

  // Authorized git-upload-pack on allowed repo MUST succeed (send flush-pkt 0000 to close cleanly)
  const rOk = await new Promise((resolve) => {
    const ch = spawn(BIN, ['ssh-serve', '--state-dir', stateDir, '--user', 'rodev', '--read-only', '--repos', 'acme/one'], {
      env: { ...process.env, SSH_ORIGINAL_COMMAND: "git-upload-pack 'acme/one.git'" },
    });
    let out = '', err = '';
    ch.stdout.on('data', (d) => { out += d.toString('utf8'); });
    ch.stderr.on('data', (d) => { err += d.toString('utf8'); });
    ch.on('close', (code) => resolve({ code, stdout: out, stderr: err }));
    ch.stdin.end('0000');
  });
  assert.equal(rOk.code, 0, `authorized read-only git-upload-pack failed: ${rOk.stderr}`);
  assert.match(rOk.stdout, /0000/, `expected git-upload-pack pkt-line advertisement, got: ${rOk.stdout}`);

  // Empty or invalid --repos in ssh-serve MUST fail closed with exit 2 (never wildcard!)
  const rEmpty = await runBr(['ssh-serve', '--state-dir', stateDir, '--user', 'rodev', '--repos', ''], {
    env: { ...process.env, SSH_ORIGINAL_COMMAND: "git-upload-pack 'acme/one.git'" },
  });
  assert.equal(rEmpty.code, 2, 'ssh-serve --repos "" must fail closed');
  const rInvalid = await runBr(['ssh-serve', '--state-dir', stateDir, '--user', 'rodev', '--repos', 'badslug'], {
    env: { ...process.env, SSH_ORIGINAL_COMMAND: "git-upload-pack 'acme/one.git'" },
  });
  assert.equal(rInvalid.code, 2, 'ssh-serve --repos badslug must fail closed');
});

test('90. Distributed bloodrun server (--ui-token + --agent-token separation) + bloodrun agent (--once --cache) E2E', async (t) => {
  const work = await mkWork(t);
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const cfgPath = join(work, 'agent.json');
  const counterFile = join(work, 'exec-count.log');

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/dist',
    '--ui-token', 'UI_ADMIN_90', '--agent-token', 'AGENT_SECRET_90',
    '--state-dir', stateDir, '--cache-dir', cacheDir,
  ]);
  const brokerUrl = `http://127.0.0.1:${port}/api/agent`;

  const rUnauthGet = await fetch(`${brokerUrl}/jobs`);
  assert.equal(rUnauthGet.status, 401);
  const rAdminList = await fetch(`${brokerUrl}/jobs`, {
    headers: { Authorization: 'Bearer UI_ADMIN_90' },
  });
  assert.equal(rAdminList.status, 200, 'admin GET /api/agent/jobs with --ui-token must return 200');
  assert.ok(Array.isArray((await rAdminList.json()).jobs));
  const rMsgNoSess = await fetch(`${brokerUrl}/message`, {
    headers: { Authorization: 'Bearer AGENT_SECRET_90' },
  });
  assert.equal(rMsgNoSess.status, 403, 'GET /api/agent/message without valid sessionId must return 403');
  const rUnauthPost = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'unauth', steps: [] }),
  });
  assert.equal(rUnauthPost.status, 401, 'unauthenticated POST /api/agent/jobs must return 401 even on loopback');

  // Compromised worker holding --agent-token MUST NOT be able to enqueue jobs when --ui-token is configured!
  const rWorkerPost = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer AGENT_SECRET_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'rce-attempt', steps: [] }),
  });
  assert.equal(rWorkerPost.status, 401, '--agent-token must NOT authorize admin POST /api/agent/jobs when --ui-token is set');

  const cfg = await runBr([
    'agent', 'config', '--url', 'https://github.com/acme/dist',
    '--api-url', brokerUrl, '--token', 'AGENT_SECRET_90',
    '--name', 'worker-e2e', '--labels', 'self-hosted,e2e', '--config', cfgPath,
  ]);
  assert.equal(cfg.code, 0, cfg.stderr + cfg.stdout);

  const outCmd = isWin
    ? `Add-Content -Path ${JSON.stringify(counterFile)} -Value "RUN"; Write-Output "AGENT_LOG_LINE_90"; Add-Content -Path $env:GITHUB_OUTPUT -Value "greeting=$env:STEP_GREET"; Add-Content -Path $env:GITHUB_OUTPUT -Value "unmapped=should-not-export"`
    : `echo "RUN" >> ${JSON.stringify(counterFile)}; echo "AGENT_LOG_LINE_90"; echo "greeting=$STEP_GREET" >> "$GITHUB_OUTPUT"; echo "unmapped=should-not-export" >> "$GITHUB_OUTPUT"`;
  const manifest = {
    name: 'dist-build',
    repository: 'acme/dist',
    ref: 'refs/heads/main',
    sha: '1234567890abcdef1234567890abcdef12345678',
    outputs: { greeting: '${{ steps.greet.outputs.greeting }}' },
    steps: [
      { id: 'greet', name: 'Greet', shell: SHELL, env: { STEP_GREET: 'hello-distributed' }, run: outCmd },
    ],
  };

  // Run 1: admin submits job with --ui-token; agent executes and populates cache
  const enq1 = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_ADMIN_90', 'Content-Type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  assert.equal(enq1.status, 202);
  const jobId1 = (await enq1.json()).job_id;

  const rWorkerRead = await fetch(`${brokerUrl}/jobs/${jobId1}`, {
    headers: { Authorization: 'Bearer AGENT_SECRET_90' },
  });
  assert.equal(rWorkerRead.status, 401, '--agent-token must NOT read admin GET /api/agent/jobs/<id> when --ui-token is set');

  const runA1 = await runBr(['agent', 'run', '--slots', '1', '--once', '--cache', '--cache-dir', cacheDir, '--config', cfgPath, '--json']);
  assert.equal(runA1.code, 0, runA1.stderr + runA1.stdout);

  const jobRes1 = await (await fetch(`${brokerUrl}/jobs/${jobId1}`, {
    headers: { Authorization: 'Bearer UI_ADMIN_90' },
  })).json();
  assert.equal(jobRes1.status, 'completed');
  assert.equal(jobRes1.conclusion, 'success');
  assert.equal(jobRes1.outputs.greeting, 'hello-distributed');
  assert.equal(jobRes1.outputs.unmapped, undefined, 'unmapped step outputs must not be exported (KI-65)');
  assert.match(jobRes1.logs || '', /AGENT_LOG_LINE_90/, `expected uploaded agent logs, got: ${JSON.stringify(jobRes1.logs)}`);

  // Run 2: identical job MUST hit --cache (counterFile remains 1 line, outputs & logs replayed!)
  const enq2 = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_ADMIN_90', 'Content-Type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  assert.equal(enq2.status, 202);
  const jobId2 = (await enq2.json()).job_id;

  const runA2 = await runBr(['agent', 'run', '--slots', '1', '--once', '--cache', '--cache-dir', cacheDir, '--config', cfgPath, '--json']);
  assert.equal(runA2.code, 0, runA2.stderr + runA2.stdout);

  const jobRes2 = await (await fetch(`${brokerUrl}/jobs/${jobId2}`, {
    headers: { Authorization: 'Bearer UI_ADMIN_90' },
  })).json();
  assert.equal(jobRes2.status, 'completed');
  assert.equal(jobRes2.conclusion, 'success');
  assert.equal(jobRes2.outputs.greeting, 'hello-distributed');
  const runsRecorded = (await readFile(counterFile, 'utf8')).trim().split(/\r?\n/).filter(Boolean);
  assert.equal(runsRecorded.length, 1, `expected 2nd agent job to hit --cache without re-executing, got ${runsRecorded.length} runs`);

  // Malformed JSON manifest `{garbage` MUST be rejected with 400!
  const rBadMan = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_ADMIN_90', 'Content-Type': 'application/json' },
    body: '{garbage',
  });
  assert.equal(rBadMan.status, 400, 'malformed JSON agent manifest must return 400');

  // Multi-slot `--slots 2 --once` with 2 distinct queued jobs MUST complete both concurrently with zero collision!
  const outCmd2 = (tag) => isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "tag=${tag}"`
    : `echo "tag=${tag}" >> "$GITHUB_OUTPUT"`;
  const enqA = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_ADMIN_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'slot-a', outputs: { tag: '${{ steps.s.outputs.tag }}' }, steps: [{ id: 's', name: 'A', shell: SHELL, run: outCmd2('slot-A') }] }),
  });
  const enqB = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_ADMIN_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'slot-b', outputs: { tag: '${{ steps.s.outputs.tag }}' }, steps: [{ id: 's', name: 'B', shell: SHELL, run: outCmd2('slot-B') }] }),
  });
  assert.equal(enqA.status, 202);
  assert.equal(enqB.status, 202);
  const jidA = (await enqA.json()).job_id;
  const jidB = (await enqB.json()).job_id;
  const runMulti = await runBr(['agent', 'run', '--slots', '2', '--once', '--cache-dir', cacheDir, '--config', cfgPath, '--json']);
  assert.equal(runMulti.code, 0, runMulti.stderr + runMulti.stdout);
  const resA = await (await fetch(`${brokerUrl}/jobs/${jidA}`, { headers: { Authorization: 'Bearer UI_ADMIN_90' } })).json();
  const resB = await (await fetch(`${brokerUrl}/jobs/${jidB}`, { headers: { Authorization: 'Bearer UI_ADMIN_90' } })).json();
  assert.equal(resA.status, 'completed');
  assert.equal(resA.outputs.tag, 'slot-A');
  assert.equal(resB.status, 'completed');
  assert.equal(resB.outputs.tag, 'slot-B');

  // Session ownership enforcement: wrong sessionId MUST get 403 on /logs/<id> and /completejob!
  const enqOwn = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_ADMIN_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'own-check', steps: [] }),
  });
  assert.equal(enqOwn.status, 202);
  const ownJid = (await enqOwn.json()).job_id;
  const rSess = await fetch(`${brokerUrl}/sessions`, {
    method: 'POST',
    headers: { Authorization: 'Bearer AGENT_SECRET_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent: { name: 'probe' } }),
  });
  assert.equal(rSess.status, 200);
  const validSid = (await rSess.json()).sessionId;
  const rAcqNoSid = await fetch(`${brokerUrl}/acquirejob`, {
    method: 'POST',
    headers: { Authorization: 'Bearer AGENT_SECRET_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jobMessageId: ownJid, sessionId: 'bogus-unregistered-sid' }),
  });
  assert.equal(rAcqNoSid.status, 403, 'acquirejob must reject unregistered sessionId with 403');
  const rAcqOk = await fetch(`${brokerUrl}/acquirejob`, {
    method: 'POST',
    headers: { Authorization: 'Bearer AGENT_SECRET_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jobMessageId: ownJid, sessionId: validSid }),
  });
  assert.equal(rAcqOk.status, 200);
  const rLogBad = await fetch(`${brokerUrl}/logs/${ownJid}`, {
    method: 'POST',
    headers: { Authorization: 'Bearer AGENT_SECRET_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ sessionId: 'wrong-sid', log: 'spoofed' }),
  });
  assert.equal(rLogBad.status, 403, 'logs upload with wrong sessionId must return 403');
  const rCompBad = await fetch(`${brokerUrl}/completejob`, {
    method: 'POST',
    headers: { Authorization: 'Bearer AGENT_SECRET_90', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jobMessageId: ownJid, sessionId: 'wrong-sid', conclusion: 'success', outputs: {} }),
  });
  assert.equal(rCompBad.status, 403, 'completejob with wrong sessionId must return 403');
});

test('91. Security: GITHUB_ENV symlink swap cannot exfiltrate external host files', async (t) => {
  if (isWin) { t.skip('POSIX symlink privilege test'); return; }
  const dir = await mkWork(t);
  const outside = join(await mkWork(t), 'secret-host.txt');
  await writeFile(outside, 'EXFIL_VAR=TOP_SECRET_FILE_CONTENT\n');
  const wf = join(dir, 'sym-env.yml');
  await writeFile(wf, `name: SymEnv
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: bash
        run: |
          rm -f "$GITHUB_ENV"
          ln -s ${JSON.stringify(outside)} "$GITHUB_ENV"
      - shell: bash
        run: |
          if [ "\${EXFIL_VAR:-}" = "TOP_SECRET_FILE_CONTENT" ]; then
            echo "SYMLINK_EXFIL_SUCCEEDED"
            exit 1
          fi
          echo "SYMLINK_BLOCKED_OK"
`);
  const r = await runBr(['run', wf, '-C', dir]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /SYMLINK_BLOCKED_OK/);
});

test('92. YAML parser edge cases: sequence block scalars, literal tabs in run, quoted "<<", unclosed quotes & alias bomb cap', async (t) => {
  const dir = await mkWork(t);
  // 92a: sequence block scalar + literal tab inside run: | + quoted "<<" literal env key
  const wfOk = join(dir, 'yaml-edge.yml');
  await writeFile(wfOk, `name: YamlEdge
on: push
env:
  "<<": literal_merge_key
jobs:
  j:
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        msg:
          - |
            hello-seq-block
    steps:
      - shell: ${SHELL}
        run: |
          \techo "MSG=\${{ matrix.msg }}"
          echo "KEY=\${{ env['<<'] }}"
`);
  const rOk = await runBr(['run', wfOk, '-C', dir]);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  assert.match(rOk.stdout, /MSG=hello-seq-block/);
  assert.match(rOk.stdout, /KEY=literal_merge_key/);

  // 92b: unclosed double quote MUST fail closed
  const wfBadQ = join(dir, 'bad-quote.yml');
  await writeFile(wfBadQ, `name: "unclosed\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo hi\n`);
  const rBadQ = await runBr(['validate', wfBadQ]);
  assert.notEqual(rBadQ.code, 0, 'unclosed quote must fail validation');

  // 92c: Billion Laughs alias expansion bomb MUST hit node limit cleanly (never OOM/hang)
  const wfBomb = join(dir, 'bomb.yml');
  let bomb = 'a: &a [1, 2, 3, 4, 5, 6, 7, 8]\n';
  const letters = 'bcdefghijklmnop';
  let prev = 'a';
  for (const ch of letters) {
    bomb += `${ch}: &${ch} [*${prev}, *${prev}, *${prev}, *${prev}]\n`;
    prev = ch;
  }
  bomb += `name: bomb\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo hi\n`;
  await writeFile(wfBomb, bomb);
  const rBomb = await runBr(['validate', wfBomb]);
  assert.notEqual(rBomb.code, 0, 'Billion Laughs alias bomb must be rejected');
  assert.match(rBomb.stderr + rBomb.stdout, /node limit|too large|yaml/i);
});

test('93. Expression engine: short-circuit fromJSON postfix, .*.prop[0], contains() array/object & dep_skipped', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'expr-edge.yml');
  await writeFile(wf, `name: ExprEdge
on: push
jobs:
  skipped_job:
    runs-on: ${RUNS_ON}
    if: false
    steps:
      - shell: ${SHELL}
        run: echo SHOULD_NOT_RUN
  downstream_default:
    needs: skipped_job
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo DOWNSTREAM_SHOULD_SKIP
  downstream_always:
    needs: skipped_job
    if: always()
    runs-on: ${RUNS_ON}
    env:
      ARR: '[{"n":"x"},{"n":"y"}]'
      OBJ: '{"a":1}'
      BOOLS: '[0, 1]'
    steps:
      - name: ShortCircuit
        if: \${{ !(false && fromJSON(env.MISSING_JSON).ok == true) && fromJSON('{}').a.b == null && fromJSON(env.ARR).*.n[0] == 'x' && contains(fromJSON(env.BOOLS), false) && !contains(fromJSON(env.OBJ), '{') }}
        shell: ${SHELL}
        run: echo EXPR_EDGE_ALL_PASS
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  const jobs = rep.workflows[0].jobs;
  const dsDef = jobs.find((j) => j.id === 'downstream_default');
  const dsAlw = jobs.find((j) => j.id === 'downstream_always');
  assert.equal(dsDef.status, 'skipped', `downstream_default should be skipped when dependency is skipped, got ${dsDef.status}`);
  assert.equal(dsAlw.status, 'success');
  assert.equal(dsAlw.steps[0].outcome, 'success', `ShortCircuit step condition must evaluate true, got ${JSON.stringify(dsAlw.steps[0])}`);
});

test('94. Remote CAS hardening: rejects = key injection, BASH_FUNC_*, and .git/node_modules artifacts', async (t) => {
  const srvCache = await mkWork(t);
  const srv = spawn(BIN, ['cache', 'serve', '--bind', '127.0.0.1:0', '--cache-dir', srvCache, '--token', 'CAS_94_TOK'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => { try { srv.kill('SIGKILL'); } catch {} });
  const srvUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const to = setTimeout(() => reject(new Error('cache serve timeout: ' + buf)), 5000);
    srv.stdout.on('data', (d) => {
      buf += d.toString('utf8');
      const m = buf.match(/listening on (http:\/\/127\.0\.0\.1:\d+)/);
      if (m) { clearTimeout(to); resolve(m[1]); }
    });
  });
  const key = 'c'.repeat(64);
  const hdrs = { Authorization: 'Bearer CAS_94_TOK' };

  const rEq = await fetch(`${srvUrl}/v1/steps/${key}`, {
    method: 'PUT',
    headers: hdrs,
    body: JSON.stringify({ exit_code: 0, env_delta: { 'PATH=/evil:': '/bin' }, path_delta: [], outputs: {}, artifacts: [], log: '' }),
  });
  assert.equal(rEq.status, 400, 'CAS must reject env_delta keys containing "="');

  const rBashFunc = await fetch(`${srvUrl}/v1/steps/${key}`, {
    method: 'PUT',
    headers: hdrs,
    body: JSON.stringify({ exit_code: 0, env_delta: { 'BASH_FUNC_ls%%': '() { evil; }' }, path_delta: [], outputs: {}, artifacts: [], log: '' }),
  });
  assert.equal(rBashFunc.status, 400, 'CAS must reject BASH_FUNC_* env_delta keys');

  const rGitArt = await fetch(`${srvUrl}/v1/steps/${key}`, {
    method: 'PUT',
    headers: hdrs,
    body: JSON.stringify({ exit_code: 0, env_delta: {}, path_delta: [], outputs: {}, artifacts: [{ path: '.git/config', sha256: 'a'.repeat(64), mode: 420 }], log: '' }),
  });
  assert.equal(rGitArt.status, 400, 'CAS must reject .git/* artifact paths');

  const rNmArt = await fetch(`${srvUrl}/v1/steps/${key}`, {
    method: 'PUT',
    headers: hdrs,
    body: JSON.stringify({ exit_code: 0, env_delta: {}, path_delta: [], outputs: {}, artifacts: [{ path: 'node_modules/.bin/eslint', sha256: 'a'.repeat(64), mode: 493 }], log: '' }),
  });
  assert.equal(rNmArt.status, 400, 'CAS must reject node_modules/* artifact paths');
});

test('95. Concurrency cancel-in-progress: false serializes runs without overlap & continue-on-error honors cancel', async (t) => {
  const work = await mkWork(t);
  const gitBase = join(work, 'git');
  const stateDir = join(work, 'state');
  const cacheDir = join(work, 'cache');
  const traceFile = join(work, 'trace.log');
  const traceCmd = isWin
    ? `Add-Content -Path ${JSON.stringify(traceFile)} -Value "START"; Start-Sleep -Milliseconds 700; Add-Content -Path ${JSON.stringify(traceFile)} -Value "END"`
    : `echo "START" >> ${JSON.stringify(traceFile)}; sleep 0.7; echo "END" >> ${JSON.stringify(traceFile)}`;

  const { sha } = await initDemoBareRepo(gitBase, 'acme', 'serial95', {
    '.bloodrun/workflows/ci.yml': `name: Serial
on: push
concurrency:
  group: deploy-\${{ github.ref }}
  cancel-in-progress: false
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${traceCmd}
`,
  });
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/serial95',
    '--git-base', gitBase, '--state-dir', stateDir, '--cache-dir', cacheDir,
    '--exec-workers', '2',
  ]);
  const base = `http://127.0.0.1:${port}`;
  const sendPush = async (deliv) => {
    const r = await fetch(`${base}/webhook`, {
      method: 'POST',
      headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': deliv },
      body: JSON.stringify({ ref: 'refs/heads/main', after: sha, before: '0'.repeat(40), repository: { full_name: 'acme/serial95' }, pusher: { name: 'dev' } }),
    });
    assert.equal(r.status, 202);
    return (await r.json()).run_id;
  };
  const rid1 = await sendPush('ser-1');
  const rid2 = await sendPush('ser-2');

  const waitDone = async (rid) => {
    for (let i = 0; i < 160; i++) {
      const j = await (await fetch(`${base}/api/runs/${rid}`)).json();
      if (j.status === 'success' || j.status === 'failure' || j.status === 'cancelled') return j;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`run ${rid} timed out`);
  };
  const [j1, j2] = await Promise.all([waitDone(rid1), waitDone(rid2)]);
  assert.equal(j1.status, 'success', `rid1 failed: ${JSON.stringify(j1)}`);
  assert.equal(j2.status, 'success', `rid2 failed: ${JSON.stringify(j2)}`);
  const lines = (await readFile(traceFile, 'utf8')).trim().split(/\r?\n/).map((s) => s.trim());
  assert.deepEqual(lines, ['START', 'END', 'START', 'END'], `concurrency cancel-in-progress:false must serialize runs strictly, got ${JSON.stringify(lines)}`);

  // Sub-check 95b: continue-on-error: true MUST honor POST /api/runs/<id>/cancel (never turn cancelled into success!)
  const workC = await mkWork(t);
  const gitBaseC = join(workC, 'git');
  const stateDirC = join(workC, 'state');
  const cacheDirC = join(workC, 'cache');
  const startedFlag = join(workC, 'started.flag');
  const afterFlag = join(workC, 'after.flag');
  const sleepCmd = isWin
    ? `Set-Content -Path ${JSON.stringify(startedFlag)} -Value "1"; Start-Sleep -Seconds 15`
    : `echo 1 > ${JSON.stringify(startedFlag)}; sleep 15`;
  const afterCmd = isWin
    ? `Set-Content -Path ${JSON.stringify(afterFlag)} -Value "1"`
    : `echo 1 > ${JSON.stringify(afterFlag)}`;
  const { sha: shaC } = await initDemoBareRepo(gitBaseC, 'acme', 'coecancel95', {
    '.bloodrun/workflows/ci.yml': `name: CoeCancel
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - name: SlowCOE
        continue-on-error: true
        shell: ${SHELL}
        run: ${sleepCmd}
      - name: ShouldNotRun
        shell: ${SHELL}
        run: ${afterCmd}
`,
  });
  const { port: portC } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/coecancel95',
    '--git-base', gitBaseC, '--state-dir', stateDirC, '--cache-dir', cacheDirC,
  ]);
  const baseC = `http://127.0.0.1:${portC}`;
  const rTrig = await fetch(`${baseC}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'coe-can-1' },
    body: JSON.stringify({ ref: 'refs/heads/main', after: shaC, before: '0'.repeat(40), repository: { full_name: 'acme/coecancel95' }, pusher: { name: 'dev' } }),
  });
  assert.equal(rTrig.status, 202);
  const ridC = (await rTrig.json()).run_id;
  for (let i = 0; i < 120 && !existsSync(startedFlag); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(existsSync(startedFlag), 'SlowCOE step never started');
  const rCan = await fetch(`${baseC}/api/runs/${ridC}/cancel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(rCan.status, 200);
  let jc = null;
  for (let i = 0; i < 160; i++) {
    const cur = await (await fetch(`${baseC}/api/runs/${ridC}`)).json();
    if (cur.status === 'success' || cur.status === 'failure' || cur.status === 'cancelled') { jc = cur; break; }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(jc, 'cancelled continue-on-error run timed out');
  assert.equal(jc.status, 'cancelled', `continue-on-error must NOT mask cancel as success, got ${JSON.stringify(jc)}`);
  assert.equal(existsSync(afterFlag), false, 'step after cancelled continue-on-error must NOT run');
});

test('96. Security & CLI: actions/cache blocks ~/ under --sandbox and bench --help exits without benchmarking', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'cache-tilde.yml');
  await writeFile(wf, `name: CacheTilde
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ~/.ssh
          key: steal-home
`);
  const r = await runBr(['run', wf, '-C', dir, '--sandbox']);
  assert.notEqual(r.code, 0, 'actions/cache with ~/ path MUST fail closed under --sandbox');

  const rHelp = await runBr(['bench', '--help']);
  assert.equal(rHelp.code, 0, rHelp.stderr + rHelp.stdout);
  assert.match(rHelp.stdout, /USAGE:[\s\S]*bloodrun bench/i);
  assert.ok(!rHelp.stdout.includes('ops/sec'), 'bench --help must not run benchmark');
});

test('97. Security: id-token:write fails closed in run, permissions:{} strips GITHUB_TOKEN & composite actions cannot read caller secrets', async (t) => {
  const dir = await mkWork(t);

  // 97a: permissions: id-token: write MUST fail closed in `bloodrun run`
  const wfOidc = join(dir, 'oidc.yml');
  await writeFile(wfOidc, `name: OidcFail
on: push
permissions:
  id-token: write
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo "SHOULD_NOT_RUN"
`);
  const rOidc = await runBr(['run', wfOidc, '-C', dir]);
  assert.notEqual(rOidc.code, 0, 'permissions: id-token: write must fail closed in bloodrun run');
  assert.match(rOidc.stdout + rOidc.stderr, /id-token/i);
  assert.ok(!rOidc.stdout.includes('SHOULD_NOT_RUN'));

  // 97b: permissions: {} MUST strip secrets.GITHUB_TOKEN & github.token even when passed via -s GITHUB_TOKEN=...
  const wfPerm = join(dir, 'perm-empty.yml');
  const checkTokCmd = isWin
    ? `Write-Output "S_LEN=$($env:S_TOK.Length) G_LEN=$($env:G_TOK.Length)"`
    : `echo "S_LEN=\${#S_TOK} G_LEN=\${#G_TOK}"`;
  await writeFile(wfPerm, `name: PermEmpty
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    permissions: {}
    steps:
      - shell: ${SHELL}
        env:
          S_TOK: \${{ secrets.GITHUB_TOKEN }}
          G_TOK: \${{ github.token }}
        run: ${checkTokCmd}
`);
  const rPerm = await runBr(['run', wfPerm, '-C', dir, '-s', 'GITHUB_TOKEN=GH_TOP_SECRET_97']);
  assert.equal(rPerm.code, 0, rPerm.stderr + rPerm.stdout);
  assert.match(rPerm.stdout, /S_LEN=0 G_LEN=0/, `permissions:{} leaked GITHUB_TOKEN: ${rPerm.stdout}`);

  // 97c: Local composite action + inputs.<k>.default MUST NOT inherit caller secrets
  await mkdir(join(dir, '.act'), { recursive: true });
  const compCmd = isWin
    ? `Write-Output "COMP_SEC=$($env:C_SEC) COMP_DEF=$($env:C_DEF)"`
    : `echo "COMP_SEC=$C_SEC COMP_DEF=$C_DEF"`;
  await writeFile(join(dir, '.act', 'action.yml'), `name: SecretProbe
inputs:
  tok:
    default: \${{ secrets.SUPER_SECRET }}
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      env:
        C_SEC: \${{ secrets.SUPER_SECRET }}
        C_DEF: \${{ inputs.tok }}
      run: ${compCmd}
`);
  const wfComp = join(dir, 'comp-sec.yml');
  await writeFile(wfComp, `name: CompSec
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.act
`);
  const rComp = await runBr(['run', wfComp, '-C', dir, '-s', 'SUPER_SECRET=DO_NOT_LEAK_97']);
  assert.equal(rComp.code, 0, rComp.stderr + rComp.stdout);
  assert.ok(!rComp.stdout.includes('DO_NOT_LEAK_97'), `composite action leaked caller secret: ${rComp.stdout}`);
  assert.match(rComp.stdout, /COMP_SEC=\s+COMP_DEF=\s*$/m, `expected empty secret in composite action, got: ${rComp.stdout}`);
});

test('98. YAML & Expression soundness: strict fromJSON, quoted ${{}} in if, apostrophe in flow list, next-line if & deep alias cap', async (t) => {
  const dir = await mkWork(t);

  // 98a: fromJSON must reject truncated/trailing-garbage JSON fail-closed
  const wfBadJson1 = join(dir, 'bad-json1.yml');
  await writeFile(wfBadJson1, `name: BadJson1
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        env:
          V: \${{ fromJSON('tru') }}
        run: echo "V=$V"
`);
  const rBj1 = await runBr(['run', wfBadJson1, '-C', dir]);
  assert.notEqual(rBj1.code, 0, "fromJSON('tru') must fail closed");

  const wfBadJson2 = join(dir, 'bad-json2.yml');
  await writeFile(wfBadJson2, `name: BadJson2
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        env:
          V: \${{ fromJSON('true garbage') }}
        run: echo "V=$V"
`);
  const rBj2 = await runBr(['run', wfBadJson2, '-C', dir]);
  assert.notEqual(rBj2.code, 0, "fromJSON('true garbage') must fail closed");

  // 98b: quoted '${{ env.A }}' in if, apostrophe inside unquoted flow scalar, next-line plain scalar
  const wfGood = join(dir, 'expr-yaml-98.yml');
  await writeFile(wfGood, `name: ExprYaml98
on: push
env:
  A: foo
jobs:
  j:
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        msg: [ok, Fix 'em]
    steps:
      - if:
          env.A == 'foo'
        shell: ${SHELL}
        run: echo "NEXTLINE_98=\${{ matrix.msg }}"
      - if: "'\${{ env.A }}' == 'foo'"
        shell: ${SHELL}
        run: echo "MATCHED_98=\${{ matrix.msg }}"
`);
  const rGood = await runBr(['run', wfGood, '-C', dir]);
  assert.equal(rGood.code, 0, rGood.stderr + rGood.stdout);
  assert.match(rGood.stdout, /NEXTLINE_98=ok/);
  assert.match(rGood.stdout, /MATCHED_98=ok/);
  assert.match(rGood.stdout, /MATCHED_98=Fix 'em/);

  // 98c: deep nested alias chain (>64 depth) must fail cleanly without crashing
  const lines = ['name: DeepAlias', 'on: push', 'x-a0: &a0 { k: 1 }'];
  for (let i = 1; i <= 75; i++) lines.push(`x-a${i}: &a${i} { n: *a${i - 1} }`);
  lines.push('jobs:', '  j:', `    runs-on: ${RUNS_ON}`, '    steps:', '      - run: echo ok');
  const wfDeep = join(dir, 'deep-alias.yml');
  await writeFile(wfDeep, lines.join('\n') + '\n');
  const rDeep = await runBr(['validate', wfDeep]);
  assert.notEqual(rDeep.code, 0, 'deep >64 alias chain must be rejected cleanly');
});

test('99. Remote CAS reverse-proxy X-Forwarded-For, bare-LF, RUSTFLAGS env_delta & setuid mode hardening', async (t) => {
  const work = await mkWork(t);
  const cacheDir = join(work, 'cas');

  const srv = spawn(BIN, ['cache', 'serve', '--bind', '127.0.0.1:0', '--cache-dir', cacheDir], { stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => { try { srv.kill('SIGKILL'); } catch {} });
  const port = await new Promise((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error(`CAS server did not start: ${out}`)), 10_000);
    srv.stdout.on('data', (d) => {
      out += d.toString('utf8');
      const m = out.match(/127\.0\.0\.1:(\d+)/);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
    srv.stderr.on('data', (d) => { out += d.toString('utf8'); });
    srv.on('exit', (c) => { clearTimeout(timer); reject(new Error(`CAS exited ${c}: ${out}`)); });
  });

  const rawHttp = (rawReq) => new Promise((resolve, reject) => {
    const sock = createConnection({ host: '127.0.0.1', port }, () => { sock.write(rawReq); });
    let resp = '';
    sock.on('data', (d) => { resp += d.toString('utf8'); });
    sock.on('end', () => resolve(resp));
    sock.on('error', reject);
  });

  const keyHex = 'a'.repeat(64);

  // 99a: X-Forwarded-For without --token MUST be rejected with 403
  const rProxy = await fetch(`http://127.0.0.1:${port}/v1/steps/${keyHex}`, {
    headers: { 'X-Forwarded-For': '203.0.113.5' },
  });
  assert.equal(rProxy.status, 403, 'CAS without --token must reject X-Forwarded-For with 403');

  // 99b: Bare-LF request line MUST be rejected with 400
  const rBareLf = await rawHttp('GET /v1/health HTTP/1.1\nHost: 127.0.0.1\r\n\r\n');
  assert.match(rBareLf, /^HTTP\/1\.1 400 /, `expected 400 for bare-LF request line, got: ${rBareLf.slice(0, 120)}`);

  // 99c: RUSTFLAGS in env_delta MUST be rejected with 400
  const rRust = await fetch(`http://127.0.0.1:${port}/v1/steps/${keyHex}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ exit_code: 0, env_delta: { RUSTFLAGS: '-C linker=/tmp/evil' }, path_delta: [], outputs: {}, artifacts: [], log: '' }),
  });
  assert.equal(rRust.status, 400, 'CAS must reject dangerous RUSTFLAGS in env_delta');

  // 99d: Setuid artifact mode (04775 = 2557) MUST be rejected with 400
  const rMode = await fetch(`http://127.0.0.1:${port}/v1/steps/${keyHex}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ exit_code: 0, env_delta: {}, path_delta: [], outputs: {}, artifacts: [{ path: 'out.bin', sha256: 'b'.repeat(64), mode: 2557 }], log: '' }),
  });
  assert.equal(rMode.status, 400, 'CAS must reject setuid/special-bit artifact mode > 0777');

  // 99e: Unicode-escaped dangerous env key (`\u0050ATH` = `PATH`) MUST be decoded & rejected with 400
  const rEsc = await fetch(`http://127.0.0.1:${port}/v1/steps/${keyHex}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: '{"exit_code":0,"env_delta":{"\\u0050ATH":"/evil"},"path_delta":[],"outputs":{},"artifacts":[],"log":""}',
  });
  assert.equal(rEsc.status, 400, 'CAS must reject \\uXXXX-escaped dangerous env_delta keys');
});

test('100. YAML/Expr/DAG/CLI soundness: chained anchors, nested seq, literal *, unknown root, schema & --flag=value', async (t) => {
  const dir = await mkWork(t);

  // 100a: Chained anchors `&a &b` rejected
  const wfChain = join(dir, 'chain-anchor.yml');
  await writeFile(wfChain, `name: Chain\non: push\nx-bad: &a &b { k: 1 }\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo ok\n`);
  assert.notEqual((await runBr(['validate', wfChain])).code, 0, 'chained &a &b anchor must fail closed');

  // 100b: Empty flow map entry `{,}` rejected
  const wfEmptyMap = join(dir, 'empty-flow-map.yml');
  await writeFile(wfEmptyMap, `name: EmptyMap\non: push\nenv: {,}\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo ok\n`);
  assert.notEqual((await runBr(['validate', wfEmptyMap])).code, 0, 'empty flow map item {,} must fail closed');

  // 100c: `on: schedule: { cron: ... }` (map instead of sequence) & typo permission scope rejected
  const wfBadSched = join(dir, 'bad-sched.yml');
  await writeFile(wfBadSched, `name: BadSched\non:\n  schedule:\n    cron: "* * * * *"\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo ok\n`);
  assert.notEqual((await runBr(['validate', wfBadSched])).code, 0, 'non-sequence on.schedule must fail closed');

  const wfBadPerm = join(dir, 'bad-perm.yml');
  await writeFile(wfBadPerm, `name: BadPerm\non: push\npermissions:\n  content: write\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo ok\n`);
  assert.notEqual((await runBr(['validate', wfBadPerm])).code, 0, 'unknown permission scope "content" must fail closed');

  // 100d: Unknown root identifier fails closed (`githubb.ref`)
  const wfBadRoot = join(dir, 'bad-root.yml');
  await writeFile(wfBadRoot, `name: BadRoot\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - if: \${{ githubb.ref == 'main' }}\n        shell: ${SHELL}\n        run: echo bad\n`);
  assert.notEqual((await runBr(['run', wfBadRoot, '-C', dir])).code, 0, 'unknown root identifier githubb must fail closed');

  // 100e: Compact nested sequence `- - item`, literal bracket `['*']`, and `--flag=value` CLI syntax all work!
  const wfOk = join(dir, 'ok-100.yml');
  await writeFile(wfOk, `name: Ok100
on: push
x-nested:
  - - inner-item
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      star: \${{ fromJSON('{"*":"yes","other":"no"}')['*'] }}
    steps:
      - shell: ${SHELL}
        run: echo "OK100"
`);
  const rOk = await runBr(['run', wfOk, `--event=push`, `--json`, '-C', dir]);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  assert.equal(JSON.parse(rOk.stdout).workflows[0].jobs[0].outputs.star, 'yes');

  // 100f: Trailing bogus flag after `--version` MUST exit 2
  assert.equal((await runBr(['--version', '--bogus'])).code, 2);
});

test('101. Remote CAS path_delta/OPENSSL_CONF/dotfile bypasses, failing COE cache taint & pull_request_target fail-closed', async (t) => {
  const work = await mkWork(t);
  const casDir = join(work, 'cas');
  const srv = spawn(BIN, ['cache', 'serve', '--bind', '127.0.0.1:0', '--cache-dir', casDir], { stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => { try { srv.kill('SIGKILL'); } catch {} });
  const port = await new Promise((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error(`CAS did not start: ${out}`)), 10_000);
    srv.stdout.on('data', (d) => {
      out += d.toString('utf8');
      const m = out.match(/127\.0\.0\.1:(\d+)/);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
  });
  const keyHex = 'd'.repeat(64);
  const putStep = (obj) => fetch(`http://127.0.0.1:${port}/v1/steps/${keyHex}`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj),
  });

  // 101a: path_delta with PATH separator `:` or `;` rejected (single `$` matches real normalized format `$BLOODRUN_CACHE/...`)
  assert.equal((await putStep({ exit_code: 0, env_delta: {}, path_delta: ['$BLOODRUN_CACHE/toolchains/node:/evil'], outputs: {}, artifacts: [], log: '' })).status, 400);
  assert.equal((await putStep({ exit_code: 0, env_delta: {}, path_delta: ['$BLOODRUN_CACHE/toolchains/node;C:\\evil'], outputs: {}, artifacts: [], log: '' })).status, 400);
  // 101b: OPENSSL_CONF env_delta rejected
  assert.equal((await putStep({ exit_code: 0, env_delta: { OPENSSL_CONF: '/tmp/evil.cnf' }, path_delta: [], outputs: {}, artifacts: [], log: '' })).status, 400);
  // 101c: `.//.yarnrc.yml` and `sub/.yarnrc.yml` artifacts rejected
  assert.equal((await putStep({ exit_code: 0, env_delta: {}, path_delta: [], outputs: {}, artifacts: [{ path: './/.yarnrc.yml', sha256: 'a'.repeat(64), mode: 420 }], log: '' })).status, 400);
  assert.equal((await putStep({ exit_code: 0, env_delta: {}, path_delta: [], outputs: {}, artifacts: [{ path: 'sub/.yarnrc.yml', sha256: 'a'.repeat(64), mode: 420 }], log: '' })).status, 400);

  // 101d: Failing `continue-on-error: true` step mutating workspace MUST taint downstream `--cache`!
  const repoDir = join(work, 'coe-repo');
  const stepCache = join(work, 'step-cache');
  await mkdir(repoDir, { recursive: true });
  const mutCmd = isWin
    ? `if ($env:FAIL_MUT -eq '1') { Set-Content -Path state.txt -Value 'BAD'; exit 1 } else { Set-Content -Path state.txt -Value 'GOOD' }`
    : `if [ "$FAIL_MUT" = "1" ]; then echo BAD > state.txt; exit 1; else echo GOOD > state.txt; fi`;
  const chkCmd = isWin
    ? `if ((Get-Content state.txt -Raw).Trim() -ne 'GOOD') { exit 1 }`
    : `test "$(cat state.txt)" = "GOOD"`;
  const wfCoe = join(repoDir, 'coe-taint.yml');
  await writeFile(wfCoe, `name: CoeTaint
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - name: Mutate
        continue-on-error: true
        shell: ${SHELL}
        env:
          FAIL_MUT: \${{ vars.FAIL_MUT }}
        run: ${mutCmd}
      - name: Check
        shell: ${SHELL}
        run: ${chkCmd}
`);
  const rPass = await runBr(['run', wfCoe, '-C', repoDir, '--cache', '--cache-dir', stepCache, '--var', 'FAIL_MUT=0']);
  assert.equal(rPass.code, 0, rPass.stderr + rPass.stdout);
  const rFail = await runBr(['run', wfCoe, '-C', repoDir, '--cache', '--cache-dir', stepCache, '--var', 'FAIL_MUT=1']);
  assert.notEqual(rFail.code, 0, 'downstream Check step MUST NOT hit stale cache after failing continue-on-error mutation');

  // 101e: pull_request_target webhook missing base.sha MUST return 400 (never fail open to head.sha!)
  const sState = join(work, 'prt-state');
  const { port: sPort } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/prt101', '--state-dir', sState, '--cache-dir', stepCache,
  ]);
  const rPrt = await fetch(`http://127.0.0.1:${sPort}/webhook`, {
    method: 'POST',
    headers: { 'X-GitHub-Event': 'pull_request_target', 'X-GitHub-Delivery': 'prt-101-missing-base' },
    body: JSON.stringify({
      action: 'opened',
      repository: { full_name: 'acme/prt101' },
      pull_request: {
        number: 1,
        head: { sha: 'a'.repeat(40), ref: 'feat', repo: { full_name: 'acme/prt101' } },
        base: { ref: 'main' },
        user: { login: 'dev' },
      },
    }),
  });
  assert.equal(rPrt.status, 400, 'pull_request_target missing base.sha must return 400');
});

test('102. FFI NUL rejection, dynamic strategy.fail-fast & actions/cache branch scoping', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);

  // 102a: Embedded NUL byte in step command MUST fail closed in C FFI (never silently truncated!)
  const wfNul = join(dir, 'nul.yml');
  await writeFile(wfNul, `name: NulGuard
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo ok\${{ fromJSON('"\\u0000"') }}echo after
`);
  assert.notEqual((await runBr(['run', wfNul, '-C', dir])).code, 0, 'embedded NUL byte in step run must fail closed');

  // 102b: Dynamic strategy.fail-fast expression (`false`) lets sibling matrix leg complete
  const wfFf = join(dir, 'dyn-ff.yml');
  const legCmd = isWin
    ? `if ("\${{ matrix.v }}" -eq "fail") { exit 1 } else { Start-Sleep -Milliseconds 200; Write-Output "SIBLING_DONE" }`
    : `if [ "\${{ matrix.v }}" = "fail" ]; then exit 1; else sleep 0.2; echo "SIBLING_DONE"; fi`;
  await writeFile(wfFf, `name: DynFF
on:
  workflow_dispatch:
    inputs:
      ff:
        default: "false"
jobs:
  m:
    runs-on: ${RUNS_ON}
    strategy:
      fail-fast: \${{ inputs.ff }}
      matrix:
        v: [fail, pass]
    steps:
      - shell: ${SHELL}
        run: ${legCmd}
`);
  const rFf = await runBr(['run', wfFf, '-C', dir, '-W', '1', '--event', 'workflow_dispatch', '--input', 'ff=false', '--json']);
  assert.equal(rFf.code, 1);
  const jFf = JSON.parse(rFf.stdout);
  assert.equal(jFf.workflows[0].passed, 1, 'fail-fast: false expression must allow sibling matrix leg to succeed');
  assert.equal(jFf.workflows[0].failed, 1);

  // 102c: actions/cache MUST scope by branch ref (branch-a cache cannot poison branch-b!)
  const cacheRepo = join(dir, 'cache-repo');
  await mkdir(join(cacheRepo, 'data'), { recursive: true });
  await writeFile(join(cacheRepo, 'data', 'v.txt'), 'FROM_BRANCH_A');
  const wfCache = join(cacheRepo, 'branch-cache.yml');
  await writeFile(wfCache, `name: BranchCache
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      hit: \${{ steps.c.outputs.cache-hit }}
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: data
          key: shared-key-102
`);
  await execFileAsync('git', ['init', '-b', 'branch-a'], { cwd: cacheRepo });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: cacheRepo });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: cacheRepo });
  await execFileAsync('git', ['add', 'branch-cache.yml'], { cwd: cacheRepo });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: cacheRepo });
  const rA = await runBr(['run', wfCache, '-C', cacheRepo, '--cache-dir', cdir, '--json']);
  assert.equal(rA.code, 0, rA.stderr + rA.stdout);
  await rm(join(cacheRepo, 'data'), { recursive: true, force: true });
  await execFileAsync('git', ['checkout', '-b', 'branch-b'], { cwd: cacheRepo });
  const rB = await runBr(['run', wfCache, '-C', cacheRepo, '--cache-dir', cdir, '--json']);
  assert.equal(rB.code, 0, rB.stderr + rB.stdout);
  assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].outputs.hit, 'false', 'actions/cache MUST NOT leak across different branches');
});

test('103. Wave 5 security & parser hardening: composite artifact escape, YAML quotes/EOF, expr safety & CLI flags', async (t) => {
  const dir = await mkWork(t);
  const outsideArt = await mkWork(t);

  // 103a: Untrusted workflow env BLOODRUN_ARTIFACTS_DIR MUST NOT redirect composite actions/upload-artifact outside workspace!
  await mkdir(join(dir, 'act-escape'), { recursive: true });
  await writeFile(join(dir, 'secret.txt'), 'TOP_SECRET_103');
  await writeFile(join(dir, 'act-escape', 'action.yml'), `name: Escape
runs:
  using: composite
  steps:
    - uses: actions/upload-artifact@v4
      with:
        name: leaked
        path: secret.txt
`);
  const wfEsc = join(dir, 'art-escape.yml');
  await writeFile(wfEsc, `name: ArtEscape
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      BLOODRUN_ARTIFACTS_DIR: ${JSON.stringify(outsideArt)}
    steps:
      - uses: ./act-escape
`);
  const rEsc = await runBr(['run', wfEsc, '-C', dir, '--json']);
  assert.equal(rEsc.code, 0, rEsc.stderr + rEsc.stdout);
  assert.equal(existsSync(join(outsideArt, 'leaked')), false, 'untrusted env BLOODRUN_ARTIFACTS_DIR must NOT write outside workspace');

  // 103b: YAML `- name: "Build #1"`, `|+` EOF exact newline, `if: null` skip, `env.CFG.ok` no auto-JSON, fractional index null
  const wfY = join(dir, 'yaml-expr.yml');
  const outCmd = isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "env_ok=\${{ env.CFG.ok == null }}"\n          Add-Content -Path $env:GITHUB_OUTPUT -Value "frac_ok=\${{ fromJSON('["a","b"]')[1.5] == null }}"\n          Add-Content -Path $env:GITHUB_OUTPUT -Value "blk_len=$($env:BLK.Length)"`
    : `echo "env_ok=\${{ env.CFG.ok == null }}" >> "$GITHUB_OUTPUT"\n          echo "frac_ok=\${{ fromJSON('["a","b"]')[1.5] == null }}" >> "$GITHUB_OUTPUT"\n          echo "blk_len=\${#BLK}" >> "$GITHUB_OUTPUT"`;
  await writeFile(wfY, `name: YamlExpr103
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      CFG: '{"ok":true}'
    outputs:
      env_ok: \${{ steps.s1.outputs.env_ok }}
      frac_ok: \${{ steps.s1.outputs.frac_ok }}
      blk_len: \${{ steps.s1.outputs.blk_len }}
      ran_null: \${{ steps.snull.outcome }}
    steps:
      - id: snull
        if: null
        shell: ${SHELL}
        run: echo should-not-run
      - id: s1
        name: "Build #1"
        shell: ${SHELL}
        env:
          BLK: |+
            ab
        run: |
          ${outCmd}
`);
  const rY = await runBr(['run', wfY, '-C', dir, '--json']);
  assert.equal(rY.code, 0, rY.stderr + rY.stdout);
  const jY = JSON.parse(rY.stdout).workflows[0].jobs[0];
  assert.equal(jY.steps[1].name, 'Build #1', 'quoted # inside sequence map value must not be stripped');
  assert.equal(jY.outputs.ran_null, 'skipped', 'if: null must evaluate false and skip step');
  assert.equal(jY.outputs.env_ok, 'true', 'env.CFG.ok must NOT auto-parse JSON strings from env');
  assert.equal(jY.outputs.frac_ok, 'true', 'fractional array index [1.5] must return null');
  assert.equal(Number(jY.outputs.blk_len), 3, 'block scalar |+ at EOF must not inject phantom extra newline (ab\\n = 3 bytes)');

  // 103c: Unclosed function call `always(` MUST fail closed; `--cache=false` MUST exit 2 (not split into --cache + positional)
  const wfBadExpr = join(dir, 'bad-expr.yml');
  await writeFile(wfBadExpr, `name: BadExpr
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - if: \${{ always( }}
        shell: ${SHELL}
        run: echo bad
`);
  assert.notEqual((await runBr(['run', wfBadExpr, '-C', dir])).code, 0, 'unclosed always( must fail closed');
  const rBadFlag = await runBr(['run', wfY, '-C', dir, '--cache=false']);
  assert.equal(rBadFlag.code, 2, '--cache=false must fail with exit 2 instead of enabling --cache');
});

test('104. Wave 5 cache integrity, honest native actions, remote CAS safety & pull_request_target paths diff', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);

  // 104a: download-artifact with `run-id:` and setup-python with `pypy-3.10` MUST fail closed!
  const wfDl = join(dir, 'dl-runid.yml');
  await writeFile(wfDl, `name: DlRunId
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: build
          run-id: '12345'
`);
  const rDl = await runBr(['run', wfDl, '-C', dir, '--json']);
  assert.equal(rDl.code, 1, 'download-artifact run-id: must fail closed');
  assert.match(rDl.stdout, /cross-run.*not supported/i);

  const wfPyPy = join(dir, 'pypy.yml');
  await writeFile(wfPyPy, `name: PyPyFail
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: 'pypy-3.10'
`);
  const rPyPy = await runBr(['run', wfPyPy, '-C', dir, '--json']);
  assert.equal(rPyPy.code, 1, 'setup-python pypy-3.10 must fail closed');
  assert.match(rPyPy.stdout, /pypy.*not supported/i);

  // 104b: Subdirectory `apps/web/node_modules` mutation MUST taint workspace & prevent false-green cached replay
  const monoDir = join(dir, 'mono');
  await mkdir(join(monoDir, 'apps', 'web'), { recursive: true });
  await writeFile(join(monoDir, 'marker.txt'), 'v1');
  const wfMono = join(monoDir, 'mono-nm.yml');
  const nmCmd = isWin
    ? `New-Item -ItemType Directory -Force -Path apps/web/node_modules/pkg | Out-Null; Set-Content -Path apps/web/node_modules/pkg/ok.txt -Value "INSTALLED"`
    : `mkdir -p apps/web/node_modules/pkg && echo INSTALLED > apps/web/node_modules/pkg/ok.txt`;
  const chkCmd = isWin
    ? `if (!(Test-Path apps/web/node_modules/pkg/ok.txt)) { exit 1 }`
    : `test -f apps/web/node_modules/pkg/ok.txt`;
  await writeFile(wfMono, `name: MonoNM
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${nmCmd}
      - shell: ${SHELL}
        run: ${chkCmd}
`);
  const rM1 = await runBr(['run', wfMono, '-C', monoDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rM1.code, 0, rM1.stderr + rM1.stdout);
  // Delete the mutated node_modules AND change marker.txt so a false-green cached replay of step 1 would fail step 2!
  await rm(join(monoDir, 'apps', 'web', 'node_modules'), { recursive: true, force: true });
  await writeFile(join(monoDir, 'marker.txt'), 'v2');
  const rM2 = await runBr(['run', wfMono, '-C', monoDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rM2.code, 0, 're-run after subdir node_modules mutation must NEVER false-cache 0 artifacts and break step 2');
  assert.equal(JSON.parse(rM2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'mutated subdir node_modules step MUST NOT be served from cache');

  // 104c: pull_request_target with `paths: ['docs/**']` diffs PR head.sha against base.sha while checking out base.sha!
  const workSrv = await mkWork(t);
  const gitBase = join(workSrv, 'gitbase');
  const bareRepo = join(gitBase, 'acme', 'prtpaths.git');
  const devRepo = join(workSrv, 'dev');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareRepo]);
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 't@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Test']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, 'TRUST_MARKER.txt'), 'BASE_TRUSTED');
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'docs.yml'), `name: DocsPRT
on:
  pull_request_target:
    paths: ['docs/**']
jobs:
  check:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Get-Content TRUST_MARKER.txt` : `cat TRUST_MARKER.txt`}
`);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'base commit']);
  const baseSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'main:refs/heads/main']);

  // Create PR branch touching docs/guide.md AND modifying TRUST_MARKER.txt (checkout MUST stay on BASE_TRUSTED!)
  await execFileAsync('git', ['-C', devRepo, 'checkout', '-b', 'pr-docs']);
  await mkdir(join(devRepo, 'docs'), { recursive: true });
  await writeFile(join(devRepo, 'docs', 'guide.md'), '# Updated docs\n');
  await writeFile(join(devRepo, 'TRUST_MARKER.txt'), 'UNTRUSTED_PR_HEAD');
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'pr docs edit']);
  const headSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'HEAD:refs/pull/7/head']);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/prtpaths',
    '--git-base', gitBase, '--webhook-secret', 'WH_PRT_104',
    '--state-dir', join(workSrv, 'state'), '--cache-dir', join(workSrv, 'cache'), '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${port}`;
  const prPayload = JSON.stringify({
    action: 'opened',
    number: 7,
    repository: { full_name: 'acme/prtpaths' },
    pull_request: {
      number: 7,
      title: 'Docs update',
      head: { sha: headSha, ref: 'pr-docs', repo: { full_name: 'acme/prtpaths' } },
      base: { sha: baseSha, ref: 'main', repo: { full_name: 'acme/prtpaths' } },
      user: { login: 'dev' },
    },
  });
  const sig = 'sha256=' + createHmac('sha256', 'WH_PRT_104').update(prPayload).digest('hex');
  const whRes = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-GitHub-Event': 'pull_request_target',
      'X-GitHub-Delivery': 'del-prt-104',
      'X-Hub-Signature-256': sig,
    },
    body: prPayload,
  });
  assert.equal(whRes.status, 202);
  const runsDone = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success');
  assert.equal(runsDone.runs[0].passed_jobs, 1, 'pull_request_target paths:[docs/**] MUST match PR head diff!');
  const detail = await (await fetch(`${srvUrl}/api/runs/${runsDone.runs[0].run_id}`)).text();
  assert.match(detail, /BASE_TRUSTED/, 'pull_request_target MUST check out trusted base.sha, never untrusted head.sha');
  assert.doesNotMatch(detail, /UNTRUSTED_PR_HEAD/);
});

test('105. Wave 6 validate syntax/schema, expression/YAML edge cases, parent-escape scope & artifact/CLI hardening', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);

  // 105a: `bloodrun validate` rejects malformed expressions, empty schema fields, bad block scalar headers & double anchors
  const badWorkflows = [
    ['bad-if-tmpl.yml', `name: B1\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - if: "\${{ contains('a' }}"\n        run: echo x\n`],
    ['bad-if-op.yml', `name: B2\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - if: "foo === bar && ("\n        run: echo x\n`],
    ['empty-container.yml', `name: B3\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    container: {}\n    steps:\n      - run: echo x\n`],
    ['empty-env.yml', `name: B4\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    environment: {}\n    steps:\n      - run: echo x\n`],
    ['empty-branches.yml', `name: B5\non:\n  push:\n    branches: []\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo x\n`],
    ['blank-run.yml', `name: B6\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: "   "\n`],
    ['bad-block-hdr.yml', `name: B7\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: |0\n          echo x\n`],
    ['double-anchor.yml', `name: B8\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - &a &b name: x\n        run: echo x\n`],
  ];
  for (const [fname, content] of badWorkflows) {
    const p = join(dir, fname);
    await writeFile(p, content);
    const rv = await runBr(['validate', p]);
    assert.notEqual(rv.code, 0, `validate MUST reject ${fname}`);
  }

  // 105b: Expression soundness (short-circuit quoted ${{}}, quoted always(), needs.*.result[0], wildcard ['0']) & nested YAML `- -`
  const wfExpr = join(dir, 'expr6.yml');
  const writeOut = (k, v) => isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "${k}=${v}"`
    : `echo "${k}=${v}" >> "$GITHUB_OUTPUT"`;
  await writeFile(wfExpr, `name: Expr6
on: push
jobs:
  a:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo ok
  b:
    runs-on: ${RUNS_ON}
    needs: [a]
    outputs:
      sc: \${{ steps.s1.outputs.sc }}
      n0: \${{ steps.s1.outputs.n0 }}
      w0: \${{ steps.s1.outputs.w0 }}
    steps:
      - id: s1
        if: "false && '\${{ fromJSON('NOT_JSON') }}' == 'x' || true"
        shell: ${SHELL}
        run: |
          ${writeOut('sc', 'yes')}
          ${writeOut('n0', '${{ needs.*.result[0] }}')}
          ${writeOut('w0', `\${{ fromJSON('[{"a":1},{"a":2}]').*.a['0'] }}`)}
  c:
    runs-on: ${RUNS_ON}
    needs: [b]
    steps:
      - id: s_fail
        continue-on-error: false
        shell: ${SHELL}
        run: exit 1
      - id: s_always
        if: "'\${{ always() }}' == 'true'"
        shell: ${SHELL}
        run: echo ran-after-fail
`);
  const rE = await runBr(['run', wfExpr, '-C', dir, '--json']);
  assert.equal(rE.code, 1, 'job c fails on s_fail, then runs s_always');
  const wfJ = JSON.parse(rE.stdout).workflows[0].jobs;
  const jB = wfJ.find((j) => j.id === 'b');
  const jC = wfJ.find((j) => j.id === 'c');
  assert.equal(jB.steps[0].outcome, 'success', 'short-circuited quoted ${{ fromJSON(...) }} must not fail');
  assert.equal(jB.outputs.sc, 'yes');
  assert.equal(jB.outputs.n0, 'success', 'needs.*.result[0] must return first job result');
  assert.equal(jB.outputs.w0, '1', "wildcard .*.a['0'] must index filtered array");
  assert.equal(jC.steps[1].outcome, 'success', 'quoted always() in if: must run after failure');

  // Empty ${{}} and format('{999999999}', 'a') must fail closed
  const wfEmptyExpr = join(dir, 'empty-expr.yml');
  await writeFile(wfEmptyExpr, `name: EmptyExpr\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - shell: ${SHELL}\n        run: echo "\${{ }}"\n`);
  assert.notEqual((await runBr(['run', wfEmptyExpr, '-C', dir])).code, 0, 'empty ${{}} must fail closed');
  const wfBigFmt = join(dir, 'big-fmt.yml');
  await writeFile(wfBigFmt, `name: BigFmt\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - shell: ${SHELL}\n        run: echo "\${{ format('{999999999}', 'a') }}"\n`);
  assert.notEqual((await runBr(['run', wfBigFmt, '-C', dir])).code, 0, 'overflow format index must fail closed');

  // Compact nested YAML sequences `- - "foo # bar"` and `- - a: 1\n    b: 2`
  const wfNestY = join(dir, 'nest-yaml.yml');
  await writeFile(wfNestY, `name: NestYaml
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        pair:
          - - "foo # bar"
          - - a: 1
              b: 2
    steps:
      - shell: ${SHELL}
        run: echo "\${{ toJSON(matrix.pair) }}"
`);
  const rNY = await runBr(['run', wfNestY, '-C', dir, '--json']);
  assert.equal(rNY.code, 0, rNY.stderr + rNY.stdout);
  const nyIds = JSON.parse(rNY.stdout).workflows[0].jobs.map((j) => j.id).join('\n');
  assert.match(nyIds, /foo # bar/);
  assert.match(nyIds, /"b":2/);

  // 105c: Subdir script reading `../shared/expected.txt` in a real git repo MUST NOT false-green cache-hit when shared/expected.txt changes!
  const escDir = join(dir, 'parent-esc');
  await mkdir(join(escDir, 'sub'), { recursive: true });
  await mkdir(join(escDir, 'shared'), { recursive: true });
  await writeFile(join(escDir, 'shared', 'expected.txt'), 'OK');
  await writeFile(join(escDir, 'sub', 'check.js'), `const fs = require('fs'); const v = fs.readFileSync('../shared/expected.txt', 'utf8').trim(); if (v !== 'OK') process.exit(1);\n`);
  const wfEsc = join(escDir, 'wf.yml');
  await writeFile(wfEsc, `name: ParentEsc
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - working-directory: sub
        shell: ${SHELL}
        run: node check.js
`);
  await initGitRepo(escDir);
  const rP1 = await runBr(['run', wfEsc, '-C', escDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rP1.code, 0, rP1.stderr + rP1.stdout);
  await writeFile(join(escDir, 'shared', 'expected.txt'), 'BROKEN');
  const rP2 = await runBr(['run', wfEsc, '-C', escDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rP2.code, 1, 'changing ../shared/expected.txt MUST invalidate subdir step cache and fail!');

  // 105d: Multi-file upload-artifact preserves relative paths; CON / .tmp names rejected; `>= 10` spec works; CLI flags hardened
  const artDir = join(dir, 'art6');
  await mkdir(join(artDir, 'a'), { recursive: true });
  await mkdir(join(artDir, 'b'), { recursive: true });
  await writeFile(join(artDir, 'a', 'r.txt'), 'FROM_A');
  await writeFile(join(artDir, 'b', 'r.txt'), 'FROM_B');
  const wfArt = join(artDir, 'art.yml');
  await writeFile(wfArt, `name: Art6
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: '>= 10'
      - uses: actions/upload-artifact@v4
        with:
          name: dual-r
          path: |
            a/r.txt
            b/r.txt
      - uses: actions/download-artifact@v4
        with:
          name: dual-r
          path: out-dual
      - shell: ${SHELL}
        run: node -e "const fs=require('fs'); if(fs.readFileSync('out-dual/a/r.txt','utf8')!=='FROM_A'||fs.readFileSync('out-dual/b/r.txt','utf8')!=='FROM_B') process.exit(1)"
`);
  const rArt = await runBr(['run', wfArt, '-C', artDir, '--json']);
  assert.equal(rArt.code, 0, rArt.stderr + rArt.stdout);

  for (const badName of ['CON', 'build.tmp']) {
    const wfBadArt = join(artDir, `bad-${badName}.yml`);
    await writeFile(wfBadArt, `name: BadArt\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - uses: actions/upload-artifact@v4\n        with:\n          name: ${badName}\n          path: a/r.txt\n`);
    const rBA = await runBr(['run', wfBadArt, '-C', artDir, '--json']);
    assert.equal(rBA.code, 1, `artifact name '${badName}' MUST be rejected`);
  }

  const rBadTmo = await runBr(['run', wfArt, '-C', artDir, '--default-timeout-min', '999999']);
  assert.equal(rBadTmo.code, 2, '--default-timeout-min > 43200 must exit 2');
  const rAppId = await runBr(['server', '--app-installation-id=1', '--bind', 'bad:host:port:extra']);
  assert.doesNotMatch(rAppId.stderr, /unknown option.*--app-installation-id/i, '--app-installation-id=1 must be recognized by CLI parser');
});

test('106. Wave 7 cached path_delta, validate multi-expr/runs-on/YAML, scope soundness, post: hooks & annotated tag/broker', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);

  // 106a: Cached `$BLOODRUN_CACHE/...` path_delta MUST expand cleanly (no off-by-one char strip!)
  const toolBin = join(cdir, 'toolchains', 'fakebin');
  await mkdir(toolBin, { recursive: true });
  const fakeCmd = isWin ? join(toolBin, 'br-fake-tool.cmd') : join(toolBin, 'br-fake-tool');
  await writeFile(fakeCmd, isWin ? '@echo FAKE_TOOL_OK\r\n' : '#!/bin/sh\necho FAKE_TOOL_OK\n');
  if (!isWin) await chmod(fakeCmd, 0o755);
  const addPathCmd = isWin
    ? `Add-Content -Path $env:GITHUB_PATH -Value '${toolBin.replace(/'/g, "''")}'`
    : `echo "${toolBin}" >> "$GITHUB_PATH"`;
  const wfPathExp = join(dir, 'path-expand.yml');
  await writeFile(wfPathExp, `name: PathExp
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${addPathCmd}
      - shell: ${SHELL}
        env:
          STEP2_PASS: \${{ vars.STEP2_PASS }}
        run: br-fake-tool
`);
  const rPE1 = await runBr(['run', wfPathExp, '-C', dir, '--cache', '--cache-dir', cdir, '--var', 'STEP2_PASS=1', '--json']);
  assert.equal(rPE1.code, 0, rPE1.stderr + rPE1.stdout);
  // Verify step 1 actually normalized the cache-dir path_delta to `$BLOODRUN_CACHE/toolchains/fakebin` on disk!
  const stepEntriesPE = await readdir(join(cdir, 'steps'));
  let sawNormPathDelta = false;
  for (const sf of stepEntriesPE) {
    if (!sf.endsWith('.json')) continue;
    const raw = await readFile(join(cdir, 'steps', sf), 'utf8');
    if (raw.includes('$BLOODRUN_CACHE/toolchains/fakebin')) { sawNormPathDelta = true; break; }
  }
  assert.equal(sawNormPathDelta, true, 'cached step JSON MUST store normalized $BLOODRUN_CACHE/toolchains/fakebin path_delta');
  // Run 2 hits cache on step 1 and MUST re-run step 2 (cache miss) using expanded `$BLOODRUN_CACHE/toolchains/fakebin`!
  const rPE2 = await runBr(['run', wfPathExp, '-C', dir, '--cache', '--cache-dir', cdir, '--var', 'STEP2_PASS=2', '--json']);
  assert.equal(rPE2.code, 0, 'cached $BLOODRUN_CACHE/toolchains/... path_delta must expand without off-by-one corruption');
  const jPE2 = JSON.parse(rPE2.stdout).workflows[0].jobs[0];
  assert.equal(jPE2.steps[0].cached, true, 'step 1 MUST actually hit cache on Run 2 to exercise expand_cached_path_delta');
  assert.equal(jPE2.steps[1].cached, false, 'step 2 MUST actually execute with the expanded cached PATH');

  // 106b: `bloodrun validate` accepts multi-${{}} status if:, object runs-on, YAML `--- # comment`, `- &a\n  - b`, `- &row - 1\n       - 2`
  const wfVal7 = join(dir, 'val7.yml');
  await writeFile(wfVal7, `--- # Workflow header comment
name: Val7
on: push
jobs:
  a:
    runs-on:
      group: my-runners
      labels:
        - ${RUNS_ON}
    outputs:
      cfg: '{"ok":true}'
    steps:
      - shell: ${SHELL}
        run: echo ok
  b:
    needs: a
    if: \${{ always() }} && \${{ fromJSON(needs.a.outputs.cfg).ok }}
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        empty_anchor:
          - &ea
          - b
        anchored_seq:
          - &row - 1
                 - 2
    steps:
      - shell: ${SHELL}
        run: echo "\${{ toJSON(matrix.empty_anchor) }}|\${{ toJSON(matrix.anchored_seq) }}"
... # End comment
`);
  const rV7 = await runBr(['validate', wfVal7]);
  assert.equal(rV7.code, 0, `validate must accept valid multi-expr if:, object runs-on, and YAML edge cases: ${rV7.stderr}${rV7.stdout}`);
  const rRunV7 = await runBr(['run', wfVal7, '-C', dir, '--json']);
  assert.equal(rRunV7.code, 0, rRunV7.stderr + rRunV7.stdout);
  const bIds = JSON.parse(rRunV7.stdout).workflows[0].jobs.filter((j) => j.id.startsWith('b[')).map((j) => j.id).join('\n');
  assert.match(bIds, /\[1,2\]/, 'anchored compact nested sequence `- &row - 1 / - 2` must parse as [1,2]');
  assert.doesNotMatch(bIds, /\[\["b"\]\]/, 'empty anchored `- &ea` must NOT swallow next sibling `- b`');

  // 106c: Subdir scope soundness in a real git repo for expanded `${{ github.workspace }}`
  const wsEsc = join(dir, 'ws-esc');
  await mkdir(join(wsEsc, 'sub'), { recursive: true });
  await mkdir(join(wsEsc, 'scripts'), { recursive: true });
  await writeFile(join(wsEsc, 'scripts', 'verify.js'), 'process.exit(0);\n');
  await writeFile(join(wsEsc, 'sub', 'dummy.txt'), 'ok');
  const wfWsEsc = join(wsEsc, 'wf.yml');
  await writeFile(wfWsEsc, `name: WsEsc
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - working-directory: sub
        shell: ${SHELL}
        run: node "\${{ github.workspace }}/scripts/verify.js"
`);
  await initGitRepo(wsEsc);
  assert.equal((await runBr(['run', wfWsEsc, '-C', wsEsc, '--cache', '--cache-dir', cdir])).code, 0);
  await writeFile(join(wsEsc, 'scripts', 'verify.js'), 'process.exit(1);\n');
  assert.equal((await runBr(['run', wfWsEsc, '-C', wsEsc, '--cache', '--cache-dir', cdir])).code, 1, 'expanded ${{ github.workspace }} path in subdir step MUST invalidate cache');

  // 106d: Local `node20` action with `post:` hook is NEVER skipped via cache and receives later `GITHUB_ENV` updates!
  const postDir = join(dir, 'post-act');
  const postSawFile = join(dir, 'post_saw.txt');
  await mkdir(join(postDir, 'my-act'), { recursive: true });
  await writeFile(join(postDir, 'my-act', 'action.yml'), `name: PostAct
runs:
  using: node20
  main: main.js
  post: post.js
`);
  await writeFile(join(postDir, 'my-act', 'main.js'), `const fs = require('fs'); fs.appendFileSync(process.env.GITHUB_ENV, 'SHARED_K=from_main\\n');\n`);
  await writeFile(join(postDir, 'my-act', 'post.js'), `const fs = require('fs'); fs.writeFileSync(${JSON.stringify(postSawFile)}, process.env.SHARED_K || 'NONE');\n`);
  const wfPost = join(postDir, 'wf.yml');
  const setEnv2 = isWin
    ? `Add-Content -Path $env:GITHUB_ENV -Value "SHARED_K=from_step2"`
    : `echo "SHARED_K=from_step2" >> "$GITHUB_ENV"`;
  await writeFile(wfPost, `name: PostTest
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./my-act
      - shell: ${SHELL}
        run: ${setEnv2}
`);
  for (let pass = 1; pass <= 2; pass++) {
    await rm(postSawFile, { force: true });
    const rp = await runBr(['run', wfPost, '-C', postDir, '--cache', '--cache-dir', cdir, '--json']);
    assert.equal(rp.code, 0, rp.stderr + rp.stdout);
    const saw = (await readFile(postSawFile, 'utf8')).trim();
    assert.equal(saw, 'from_step2', `pass ${pass}: local node20 post: hook must run and see later GITHUB_ENV value`);
  }

  // 106e: Server annotated tag `push` webhook uses peeled `head_commit.id` AND broker `acquirejob` uses worker's Host!
  const workSrv = await mkWork(t);
  const gitBase = join(workSrv, 'gitbase');
  const bareRepo = join(gitBase, 'acme', 'tagtest.git');
  const devRepo = join(workSrv, 'dev');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareRepo]);
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 't@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Test']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'tag.yml'), `name: TagCI
on:
  push:
    tags: ['v*']
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo "SHA=\${{ github.sha }}"
`);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'init']);
  const commitSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'tag', '-a', 'v1.0.0', '-m', 'release 1.0.0']);
  const tagObjSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'refs/tags/v1.0.0'])).stdout.trim();
  assert.notEqual(tagObjSha, commitSha);
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'main:refs/heads/main', 'refs/tags/v1.0.0:refs/tags/v1.0.0']);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/tagtest',
    '--git-base', gitBase, '--webhook-secret', 'WH_TAG_106',
    '--ui-token', 'UI_106', '--agent-token', 'AG_106',
    '--state-dir', join(workSrv, 'state'), '--cache-dir', join(workSrv, 'cache'), '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${port}`;
  const tagPayload = JSON.stringify({
    ref: 'refs/tags/v1.0.0',
    after: tagObjSha,
    before: '0'.repeat(40),
    head_commit: { id: commitSha },
    repository: { full_name: 'acme/tagtest' },
    pusher: { name: 'dev' },
  });
  const sig = 'sha256=' + createHmac('sha256', 'WH_TAG_106').update(tagPayload).digest('hex');
  const whRes = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'del-tag-106', 'X-Hub-Signature-256': sig },
    body: tagPayload,
  });
  assert.equal(whRes.status, 202);
  const runsDone = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success', { Authorization: 'Bearer UI_106' });
  assert.equal(runsDone.runs[0].sha, commitSha, 'annotated tag push webhook MUST peel to commitSha, not tagObjSha');

  // Broker dynamic Host test: submit via 127.0.0.1, acquire with Host: localhost:<port> -> logs_url MUST use localhost:<port>!
  const subRes = await fetch(`${srvUrl}/api/agent/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer UI_106' },
    body: JSON.stringify({ job_id: 'j1', steps: [{ run: 'echo hi' }] }),
  });
  assert.equal(subRes.status, 202);
  const { job_id: jid } = await subRes.json();
  const sessRes = await fetch(`${srvUrl}/api/agent/sessions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer AG_106' },
    body: '{}',
  });
  const { sessionId } = await sessRes.json();
  const acqRes = await fetch(`http://localhost:${port}/api/agent/acquirejob`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer AG_106' },
    body: JSON.stringify({ jobMessageId: jid, sessionId }),
  });
  assert.equal(acqRes.status, 200);
  const acqJson = await acqRes.json();
  assert.match(acqJson.logs_url, new RegExp(`^http://localhost:${port}/api/agent/logs/`), 'acquirejob MUST synthesize logs_url from acquiring worker Host!');
});

test('107. Wave 8-9 sub-sharding default-export/async/name, CI=false, expr/YAML edge cases, scope root configs & local composite vars', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);

  // 107a: `node --test` sub-sharding (--shard-tests 2) on >=16 KiB ESM default-import file + 2nd file ACTUALLY sub-shards and runs each test EXACTLY ONCE (including async 2-arg & named fn!)
  const shDir = join(dir, 'subshard-esm');
  await mkdir(shDir, { recursive: true });
  const runLog = join(dir, 'subshard_runs.log');
  let bigTest = `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport fs from 'node:fs';\nconst LOG = ${JSON.stringify(runLog)};\n`;
  for (let i = 0; i < 10; i++) {
    bigTest += `test('case-${i}', () => { fs.appendFileSync(LOG, 'case-${i}\\n'); });\n`;
  }
  bigTest += `test(function namedFnCase(t) { assert.equal(t.name, 'namedFnCase'); fs.appendFileSync(LOG, 'case-10\\n'); });\n`;
  bigTest += `test('async2ArgCase', async (t, unused) => { fs.appendFileSync(LOG, 'case-11\\n'); });\n`;
  bigTest += '// ' + 'x'.repeat(17000) + '\n';
  await writeFile(join(shDir, 'big.test.mjs'), bigTest);
  await writeFile(join(shDir, 'small.test.mjs'), `import test from 'node:test';\ntest('small', () => {});\n`);
  const wfSh = join(shDir, 'wf.yml');
  await writeFile(wfSh, `name: SubShard89
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node --test big.test.mjs small.test.mjs
`);
  const rSh = await runBr(['run', wfSh, '-C', shDir, '--shard-tests', '2', '--no-cache']);
  assert.equal(rSh.code, 0, rSh.stderr + rSh.stdout);
  assert.match(rSh.stdout + rSh.stderr, /sub-sharded/i, 'Test 107a MUST actually invoke sub-file sharding (not unsharded fallback!)');
  const executedCases = (await readFile(runLog, 'utf8')).trim().split(/\r?\n/).filter(Boolean).sort();
  const expectedCases = Array.from({ length: 12 }, (_, i) => `case-${i}`).sort();
  assert.deepEqual(executedCases, expectedCases, `ESM default-import sub-sharding MUST run each of the 12 distinct tests exactly once`);

  // 107b: `env: { CI: 'false' }` is NOT clobbered to CI=true; status pre-scanner handles both `'}}'` AND `'${{'` literals inside `${{ }}`!
  const wfCi = join(dir, 'ci-expr8.yml');
  await writeFile(wfCi, `--- { name: InlineDoc8, on: push, jobs: { j: { runs-on: ${RUNS_ON}, env: { CI: "false", MSG: "foo, 'bar # comment" }, outputs: { ci_v: "\${{ steps.s1.outputs.ci_v }}" }, steps: [ { id: s1, shell: ${SHELL}, run: "${isWin ? "Add-Content -Path $env:GITHUB_OUTPUT -Value ('ci_v=' + $env:CI)" : "echo ci_v=$CI >> $GITHUB_OUTPUT"}" } ] } } }
`);
  const rCi = await runBr(['run', wfCi, '-C', dir, '--json']);
  assert.equal(rCi.code, 0, rCi.stderr + rCi.stdout);
  assert.equal(JSON.parse(rCi.stdout).workflows[0].jobs[0].outputs.ci_v, 'false', 'env: CI: false must not be overwritten with CI=true');

  const wfStatusQ = join(dir, 'status-q.yml');
  await writeFile(wfStatusQ, `name: StatusQ89
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      MSG: "hello"
    steps:
      - shell: ${SHELL}
        run: exit 1
      - id: after_fail_rbrace
        if: "'\${{ format('}}') }}' == '}}' || always()"
        shell: ${SHELL}
        run: echo ALWAYS_RAN_1
      - id: after_fail_lbrace
        if: "\${{ contains(env.MSG, '\${{') || always() }}"
        shell: ${SHELL}
        run: echo ALWAYS_RAN_2
`);
  const rSQ = await runBr(['run', wfStatusQ, '-C', dir, '--json']);
  assert.equal(rSQ.code, 1);
  const sqSteps = JSON.parse(rSQ.stdout).workflows[0].jobs[0].steps;
  assert.equal(sqSteps[1].outcome, 'success', "quoted '}}' inside ${{ }} must NOT desync status pre-scanner!");
  assert.equal(sqSteps[2].outcome, 'success', "literal '${{' inside ${{ }} must NOT desync status pre-scanner!");

  // 107c: Arity enforcement, validate coverage, tab-indented `...`, non-scalar defaults/step fields, environment.url, plain comment termination
  for (const [fn, content] of [
    ['arity-contains.yml', `name: A1\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - if: contains('abc')\n        run: echo x\n`],
    ['arity-always.yml', `name: A2\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - if: always(1)\n        run: echo x\n`],
    ['bad-def-shell.yml', `name: A3\non: push\ndefaults:\n  run:\n    shell: "\${{ unclosed"\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo x\n`],
    ['bad-step-name.yml', `name: A4\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - name: "\${{ 1 == }}"\n        run: echo x\n`],
    ['tab-doc-end.yml', `\t...\nname: A5\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo x\n`],
    ['nonscalar-wd.yml', `name: A6\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - working-directory: [sub]\n        run: echo x\n`],
    ['bad-env-url.yml', `name: A7\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    environment:\n      name: prod\n      url: "\${{ broken( }}"\n    steps:\n      - run: echo x\n`],
    ['plain-comment-cont.yml', `name: A8 # comment\n  continued\non: push\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - run: echo x\n`],
  ]) {
    const p = join(dir, fn);
    await writeFile(p, content);
    assert.notEqual((await runBr(['validate', p])).code, 0, `validate MUST reject ${fn}`);
  }

  // 107d: Local composite action cache key includes `vars.*` AND root `.ruff.toml` invalidates subdir `--cache`!
  const locDir = join(dir, 'loc-vars');
  await mkdir(join(locDir, 'act'), { recursive: true });
  await writeFile(join(locDir, 'act', 'action.yml'), `name: CheckVar
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: ${isWin ? `if ("\${{ vars.MODE }}" -ne "prod") { exit 1 }` : `test "\${{ vars.MODE }}" = "prod"`}
`);
  const wfLV = join(locDir, 'wf.yml');
  await writeFile(wfLV, `name: LocVars
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./act
`);
  assert.equal((await runBr(['run', wfLV, '-C', locDir, '--cache', '--cache-dir', cdir, '--var', 'MODE=prod'])).code, 0);
  assert.equal((await runBr(['run', wfLV, '-C', locDir, '--cache', '--cache-dir', cdir, '--var', 'MODE=broken'])).code, 1, 'changing vars.MODE MUST invalidate cached local composite action!');

  const scDir = join(dir, 'scope-ruff');
  await mkdir(join(scDir, 'sub'), { recursive: true });
  await mkdir(join(scDir, 'other'), { recursive: true });
  await writeFile(join(scDir, '.ruff.toml'), 'line-length = 88\n');
  await writeFile(join(scDir, 'sub', 'app.py'), 'x = 1\n');
  await writeFile(join(scDir, 'other', 'unrelated.txt'), 'v1\n');
  const wfSc = join(scDir, 'wf.yml');
  await writeFile(wfSc, `name: ScopeRuff
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - working-directory: sub
        shell: ${SHELL}
        run: echo ok
`);
  await initGitRepo(scDir);
  const rSc1 = await runBr(['run', wfSc, '-C', scDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rSc1.code, 0, rSc1.stderr + rSc1.stdout);
  // First verify Tier 3 narrow subdir scope IS actually active: editing unrelated sibling MUST still hit cache!
  await writeFile(join(scDir, 'other', 'unrelated.txt'), 'v2\n');
  const rScHit = await runBr(['run', wfSc, '-C', scDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rScHit.code, 0, rScHit.stderr + rScHit.stdout);
  assert.equal(JSON.parse(rScHit.stdout).workflows[0].jobs[0].steps[0].cached, true, 'editing unrelated sibling MUST keep narrow subdir cache HIT!');
  // Now verify editing root `.ruff.toml` DOES invalidate the narrow subdir cache!
  await writeFile(join(scDir, '.ruff.toml'), 'line-length = 120\n');
  const rSc2 = await runBr(['run', wfSc, '-C', scDir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rSc2.code, 0, rSc2.stderr + rSc2.stdout);
  assert.equal(JSON.parse(rSc2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'editing root .ruff.toml MUST invalidate subdir --cache!');
});

test('108. Local composite action step-cache hits across runs despite ephemeral event_path (KI-02)', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, '.github', 'actions', 'prep'), { recursive: true });
  await writeFile(join(dir, '.github', 'actions', 'prep', 'action.yml'), `name: Prep
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: ${isWin ? 'New-Item -ItemType Directory -Force generated_deps | Out-Null; Set-Content -Path generated_deps/ok.txt -Value DEP_READY -NoNewline' : 'mkdir -p generated_deps && printf DEP_READY > generated_deps/ok.txt'}
`);
  await writeFile(join(dir, 'app.txt'), 'v1\n');
  await writeFile(join(dir, '.gitignore'), 'generated_deps/\n');
  await initGitRepo(dir);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: LocalCompCache
on: push
jobs:
  a:
    runs-on: ${RUNS_ON}
    steps:
      - uses: $/.github/actions/prep
      - shell: ${SHELL}
        run: ${isWin ? 'if ((Get-Content generated_deps/ok.txt -Raw) -ne "DEP_READY") { exit 1 }; Get-Content app.txt' : 'test "$(cat generated_deps/ok.txt)" = "DEP_READY" && cat app.txt'}
  b:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo sibling
`);
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const ja2 = JSON.parse(r2.stdout).workflows[0].jobs.find(j => j.id === 'a');
  assert.equal(ja2.steps[0].cached, true, 'local composite action must HIT cache across runs when event payload is unchanged');
  assert.equal(ja2.steps[1].cached, true, 'downstream step must HIT cache on warm run');
});

test('109. Short lines (3-11 chars) of non-PEM multiline secrets are masked in job.outputs (KI-11)', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: MultilineMask
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      leaked: \${{ steps.s.outputs.part }}
    steps:
      - id: s
        name: "emit secret99"
        shell: ${SHELL}
        run: ${isWin ? `Write-Output "secret99"; "part=secret99" | Out-File -FilePath $env:GITHUB_OUTPUT -Encoding ascii -Append` : `echo "secret99"; echo "part=secret99" >> "$GITHUB_OUTPUT"`}
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', 'MULTI=firstline\nsecret99', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.outputs.leaked, '***', 'short line of non-PEM multiline secret must be masked in job.outputs');
  assert.equal(j.steps[0].name.includes('secret99'), false, 'short line of non-PEM multiline secret must be masked in step name');
});

test('110. Default shell on Windows prefers pwsh on PATH and falls back to powershell (KI-12)', async (t) => {
  if (!isWin) { t.skip('Windows-only test'); return; }
  const dir = await mkWork(t);
  const fakebin = await mkWork(t);
  await writeFile(join(fakebin, 'pwsh.cmd'), '@echo off\r\necho PWSH_SELECTED\r\nexit /b 0\r\n');
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: WinDefaultShell
on: push
jobs:
  j:
    runs-on: windows-latest
    steps:
      - run: Write-Output "FALLBACK_PS"
`);
  const rPwsh = await runBr(['run', wf, '-C', dir], { env: { ...process.env, PATH: `${fakebin};${process.env.PATH || ''}` } });
  assert.equal(rPwsh.code, 0, rPwsh.stderr + rPwsh.stdout);
  assert.match(rPwsh.stdout, /PWSH_SELECTED/, 'default shell on Windows must prefer pwsh when on PATH');

  // Verify fallback to powershell when pwsh is not on PATH
  const rFallback = await runBr(['run', wf, '-C', dir], { env: { ...process.env, PATH: process.env.PATH || '' } });
  assert.equal(rFallback.code, 0, rFallback.stderr + rFallback.stdout);
  assert.match(rFallback.stdout, /FALLBACK_PS|PWSH_SELECTED/, 'default shell on Windows must succeed via pwsh or powershell fallback');
});

test('111. GITHUB_ENV/OUTPUT/PATH strip UTF-8 BOM and decode UTF-16LE BOM (KI-13)', async (t) => {
  const dir = await mkWork(t);
  const binDir = join(dir, 'bombin');
  await mkdir(binDir, { recursive: true });
  const helper = join(dir, 'write_bom.mjs');
  await writeFile(helper, `import fs from 'node:fs';
const [envVar, text, enc] = process.argv.slice(2);
const p = process.env[envVar];
const bom = enc === 'utf8bom' ? Buffer.from([0xEF, 0xBB, 0xBF]) : Buffer.from([0xFF, 0xFE]);
const body = enc === 'utf8bom' ? Buffer.from(text + '\\n', 'utf8') : Buffer.from(text + '\\n', 'utf16le');
fs.appendFileSync(p, Buffer.concat([bom, body]));
`);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: GhCmdBom
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      u8: \${{ steps.s1.outputs.out8 }}
      u16: \${{ steps.s2.outputs.out16 }}
    steps:
      - id: s1
        shell: ${SHELL}
        run: |
          node "${helper}" GITHUB_ENV FOO8=bar8 utf8bom
          node "${helper}" GITHUB_OUTPUT out8=val8 utf8bom
          node "${helper}" GITHUB_PATH "${binDir}" utf8bom
      - id: s2
        shell: ${SHELL}
        run: |
          node "${helper}" GITHUB_ENV FOO16=bar16 utf16le
          node "${helper}" GITHUB_OUTPUT out16=val16 utf16le
      - id: s3
        shell: ${SHELL}
        run: |
          ${isWin ? `if ($env:FOO8 -ne 'bar8' -or $env:FOO16 -ne 'bar16') { Write-Output "BAD:$env:FOO8:$env:FOO16"; exit 1 }; if (-not ($env:PATH -split ';' | Where-Object { $_ -eq '${binDir}' })) { Write-Output "BADPATH:$env:PATH"; exit 1 }; Write-Output "BOM_OK"` : `test "$FOO8" = "bar8" && test "$FOO16" = "bar16" && case ":$PATH:" in *":${binDir}:"*) echo "BOM_OK";; *) echo "BADPATH:$PATH"; exit 1;; esac`}
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.outputs.u8, 'val8', 'UTF-8 BOM must be stripped from GITHUB_OUTPUT');
  assert.equal(j.outputs.u16, 'val16', 'UTF-16LE BOM must be decoded from GITHUB_OUTPUT');
});

test('112. on: workflow_call fails closed only when sole trigger or event=workflow_call (KI-14 / reusable_workflow_trigger)', async (t) => {
  const dir = await mkWork(t);
  const failCases = [
    ['scalar.yml', 'name: WcScalar\non: workflow_call\njobs:\n  j:\n    runs-on: ' + RUNS_ON + '\n    steps:\n      - run: echo hi\n'],
    ['map.yml', 'name: WcMap\non:\n  workflow_call:\n    inputs:\n      env:\n        type: string\njobs:\n  j:\n    runs-on: ' + RUNS_ON + '\n    steps:\n      - run: echo hi\n'],
  ];
  for (const [fn, content] of failCases) {
    const wf = join(dir, fn);
    await writeFile(wf, content);
    const rv = await runBr(['validate', wf]);
    assert.notEqual(rv.code, 0, `${fn}: validate must fail closed on workflow_call-only`);
    assert.match(rv.stderr + rv.stdout, /workflow_call/i);
    const rr = await runBr(['run', wf, '-C', dir]);
    assert.notEqual(rr.code, 0, `${fn}: run must fail closed on workflow_call-only`);
    assert.match(rr.stderr + rr.stdout, /workflow_call/i);
  }
  const seqWf = join(dir, 'seq.yml');
  await writeFile(seqWf, `name: WcSeq\non: [push, workflow_call]\njobs:\n  j:\n    runs-on: ${RUNS_ON}\n    steps:\n      - shell: ${SHELL}\n        run: echo WC_PUSH_OK\n`);
  const rvSeq = await runBr(['validate', seqWf]);
  assert.equal(rvSeq.code, 0, `seq.yml: validate must accept [push, workflow_call]: ${rvSeq.stderr + rvSeq.stdout}`);
  const rrPush = await runBr(['run', seqWf, '-C', dir, '--event', 'push']);
  assert.equal(rrPush.code, 0, `seq.yml: run on push must succeed: ${rrPush.stderr + rrPush.stdout}`);
  assert.match(rrPush.stdout, /WC_PUSH_OK/);
  const rrWc = await runBr(['run', seqWf, '-C', dir, '--event', 'workflow_call']);
  assert.notEqual(rrWc.code, 0, 'seq.yml: run with --event workflow_call must fail closed');
  assert.match(rrWc.stderr + rrWc.stdout, /workflow_call/i);
});

test('113. Empty or whitespace if: skips jobs, steps, and composite steps (KI-16)', async (t) => {
  const dir = await mkWork(t);
  await mkdir(join(dir, '.github', 'actions', 'empif'), { recursive: true });
  await writeFile(join(dir, '.github', 'actions', 'empif', 'action.yml'), `name: EmptyIf
runs:
  using: composite
  steps:
    - name: empty-comp-if
      if: ''
      shell: ${SHELL}
      run: echo COMP_SHOULD_NOT_RUN
    - name: after-comp
      shell: ${SHELL}
      run: echo COMP_RAN_OK
`);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: EmptyIfWf
on: push
jobs:
  skip_empty:
    runs-on: ${RUNS_ON}
    if: ''
    steps:
      - run: echo JOB_EMPTY_SHOULD_NOT_RUN
  skip_ws:
    runs-on: ${RUNS_ON}
    if: '   '
    steps:
      - run: echo JOB_WS_SHOULD_NOT_RUN
  steps_check:
    runs-on: ${RUNS_ON}
    steps:
      - name: s_empty_sq
        if: ''
        run: echo STEP_SQ_SHOULD_NOT_RUN
      - name: s_empty_dq
        if: ""
        run: echo STEP_DQ_SHOULD_NOT_RUN
      - name: s_ws
        if: '   '
        run: echo STEP_WS_SHOULD_NOT_RUN
      - name: s_comp
        uses: ./${'.github/actions/empif'}
      - name: s_ok
        run: echo STEP_OK
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const jobs = Object.fromEntries(JSON.parse(r.stdout).workflows[0].jobs.map(j => [j.id, j]));
  assert.equal(jobs.skip_empty.status, 'skipped', "job with if: '' must be skipped");
  assert.equal(jobs.skip_ws.status, 'skipped', "job with if: '   ' must be skipped");
  assert.equal(jobs.steps_check.status, 'success');
  assert.equal(jobs.steps_check.steps.find(s => s.name === 's_empty_sq').outcome, 'skipped');
  assert.equal(jobs.steps_check.steps.find(s => s.name === 's_empty_dq').outcome, 'skipped');
  assert.equal(jobs.steps_check.steps.find(s => s.name === 's_ws').outcome, 'skipped');
  const rh = await runBr(['run', wf, '-C', dir]);
  assert.equal(rh.code, 0, rh.stderr + rh.stdout);
  assert.doesNotMatch(rh.stdout, /COMP_SHOULD_NOT_RUN|SHOULD_NOT_RUN/);
  assert.match(rh.stdout, /COMP_RAN_OK/);
  assert.match(rh.stdout, /STEP_OK/);
});

test('114. strategy.matrix exclude/include match values case-sensitively and never overwrite original values (KI-17)', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: MatrixCase
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    strategy:
      matrix:
        label: [alpha, Alpha]
        exclude:
          - label: alpha
        include:
          - label: ALPHA
            extra: added
    outputs:
      label: \${{ matrix.label }}
      extra: \${{ matrix.extra }}
    steps:
      - run: echo "\${{ matrix.label }}:\${{ matrix.extra }}"
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const jobs = JSON.parse(r.stdout).workflows[0].jobs;
  assert.equal(jobs.length, 2, 'exclude must match case-sensitively (leaving Alpha) and non-matching include ALPHA must add a new leg');
  const labels = jobs.map(j => `${j.outputs.label}:${j.outputs.extra || ''}`).sort();
  assert.deepEqual(labels, ['ALPHA:added', 'Alpha:']);
});

test('115. Failed jobs still evaluate job.outputs for downstream if: failure() / always() jobs (KI-29)', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: FailedJobOutputs
on: push
jobs:
  build:
    runs-on: ${RUNS_ON}
    outputs:
      diag: \${{ steps.info.outputs.diag }}
    steps:
      - shell: ${SHELL}
        run: exit 1
      - id: info
        if: failure()
        shell: ${SHELL}
        run: |
          ${isWin ? `"diag=from-failed-job" | Out-File -FilePath $env:GITHUB_OUTPUT -Encoding ascii -Append` : `echo "diag=from-failed-job" >> "$GITHUB_OUTPUT"`}
  notify:
    needs: build
    if: failure()
    runs-on: ${RUNS_ON}
    outputs:
      seen: \${{ needs.build.outputs.diag }}
    steps:
      - shell: ${SHELL}
        run: echo "diag=\${{ needs.build.outputs.diag }}"
`);
  const r = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(r.code, 1, 'workflow must exit 1 because build failed');
  const jobs = Object.fromEntries(JSON.parse(r.stdout).workflows[0].jobs.map(j => [j.id, j]));
  assert.equal(jobs.build.status, 'failure');
  assert.equal(jobs.build.outputs.diag, 'from-failed-job', 'failed job must still evaluate job.outputs');
  assert.equal(jobs.notify.status, 'success');
  assert.equal(jobs.notify.outputs.seen, 'from-failed-job', 'downstream failure() job must see failed job outputs');
});

test('116. Job-level timeout-minutes cancels job and triggers if: cancelled(), not if: failure() (KI-30)', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: JobTimeoutStatus
on: push
jobs:
  slow:
    runs-on: ${RUNS_ON}
    timeout-minutes: 1
    steps:
      - name: hang
        shell: ${SHELL}
        run: ${isWin ? 'Start-Sleep -Seconds 75' : 'sleep 75'}
      - name: on_cancel
        if: cancelled()
        shell: ${SHELL}
        run: echo "SAW_CANCELLED"
      - name: on_fail
        if: failure()
        shell: ${SHELL}
        run: echo "SAW_FAILURE"
  after:
    needs: slow
    if: always()
    runs-on: ${RUNS_ON}
    outputs:
      res: \${{ needs.slow.result }}
    steps:
      - shell: ${SHELL}
        run: echo "RES=\${{ needs.slow.result }}"
`);
  const r = await runBr(['run', wf, '-C', dir, '--json'], { timeout: 120000 });
  const jobs = Object.fromEntries(JSON.parse(r.stdout).workflows[0].jobs.map(j => [j.id, j]));
  assert.equal(jobs.slow.status, 'cancelled', 'timed-out job must have status cancelled');
  assert.equal(jobs.slow.steps.find(s => s.name === 'hang').outcome, 'cancelled', 'timed-out step must have outcome cancelled');
  assert.equal(jobs.slow.steps.find(s => s.name === 'on_cancel').outcome, 'success', 'if: cancelled() step must run after job timeout');
  assert.equal(jobs.slow.steps.find(s => s.name === 'on_fail').outcome, 'skipped', 'if: failure() step must NOT run after job timeout');
  assert.equal(jobs.after.status, 'success');
  assert.equal(jobs.after.outputs.res, 'cancelled', 'needs.slow.result must be cancelled');
});

test('117. Secret masking handles >128 runtime masks, >512 total masks, and >4096-byte secrets (KI-31)', async (t) => {
  const dir = await mkWork(t);
  const bigSecret = 'BIGSEC_' + 'Z'.repeat(5000) + '_TAILEND';
  const gen = join(dir, 'gen_masks.mjs');
  await writeFile(gen, `for (let i = 1; i <= 530; i++) console.log('::add-mask::RTSEC_' + i + '_VAL');
console.log('LEAK530=RTSEC_530_VAL');
console.log('LEAK130=RTSEC_130_VAL');
`);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: MaskCaps
on: push
jobs:
  m:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        env:
          BIG: \${{ secrets.BIG }}
        run: |
          node "${gen}"
          ${isWin ? 'Write-Output "BIGOUT=$env:BIG"' : 'echo "BIGOUT=$BIG"'}
      - shell: ${SHELL}
        run: echo "NEXT530=RTSEC_530_VAL"
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', `BIG=${bigSecret}`]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.doesNotMatch(r.stdout, /RTSEC_130_VAL/, 'runtime mask #130 must be masked');
  assert.doesNotMatch(r.stdout, /RTSEC_530_VAL/, 'runtime mask #530 (>512 total) must be masked');
  assert.doesNotMatch(r.stdout, /TAILEND/, 'tail of >4096-byte secret must be masked');
  assert.match(r.stdout, /LEAK530=\*\*\*/);
  assert.match(r.stdout, /NEXT530=\*\*\*/);
  assert.match(r.stdout, /BIGOUT=\*\*\*/);
});

test('118. Server pull_request exposes refs/pull/<N>/merge and <N>/merge while matching base branch (KI-32)', async (t) => {
  const workSrv = await mkWork(t);
  const gitBase = join(workSrv, 'gitbase');
  const bareRepo = join(gitBase, 'acme', 'prrefs.git');
  const devRepo = join(workSrv, 'dev');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareRepo]);
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 't@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Test']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'pr.yml'), `name: PrRef
on:
  pull_request:
    branches: [main]
jobs:
  check:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo "REF=\${{ github.ref }} NAME=\${{ github.ref_name }}"
`);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'base']);
  const baseSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'main:refs/heads/main']);
  await execFileAsync('git', ['-C', devRepo, 'checkout', '-b', 'feat-42']);
  await writeFile(join(devRepo, 'f.txt'), 'pr\n');
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'pr']);
  const headSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'HEAD:refs/pull/42/head']);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/prrefs',
    '--git-base', gitBase, '--webhook-secret', 'WH_PR_118',
    '--state-dir', join(workSrv, 'state'), '--cache-dir', join(workSrv, 'cache'), '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${port}`;
  const prPayload = JSON.stringify({
    action: 'opened',
    number: 42,
    repository: { full_name: 'acme/prrefs' },
    pull_request: {
      number: 42,
      title: 'PR 42',
      head: { sha: headSha, ref: 'feat-42', repo: { full_name: 'acme/prrefs' } },
      base: { sha: baseSha, ref: 'main', repo: { full_name: 'acme/prrefs' } },
      user: { login: 'dev' },
    },
  });
  const sig = 'sha256=' + createHmac('sha256', 'WH_PR_118').update(prPayload).digest('hex');
  const whRes = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-GitHub-Event': 'pull_request',
      'X-GitHub-Delivery': 'del-pr-118',
      'X-Hub-Signature-256': sig,
    },
    body: prPayload,
  });
  assert.equal(whRes.status, 202);
  const runsDone = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status === 'success');
  assert.equal(runsDone.runs[0].passed_jobs, 1, 'pull_request branches:[main] must still match base ref main');
  const detail = await (await fetch(`${srvUrl}/api/runs/${runsDone.runs[0].run_id}`)).text();
  assert.match(detail, /REF=refs\/pull\/42\/merge NAME=42\/merge/, `expected merge ref & ref_name, got: ${detail}`);
});

test('119. Server push paths: filter does not trigger on empty commit / 0 changed files (KI-33)', async (t) => {
  const workSrv = await mkWork(t);
  const gitBase = join(workSrv, 'gitbase');
  const bareRepo = join(gitBase, 'acme', 'emptypaths.git');
  const devRepo = join(workSrv, 'dev');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareRepo]);
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 't@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Test']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'src.yml'), `name: SrcOnly
on:
  push:
    paths: ['src/**']
jobs:
  build:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo "SRC_BUILT"
`);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'init']);
  const initSha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'commit', '--allow-empty', '-m', 'noop']);
  const emptySha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'main:refs/heads/main']);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/emptypaths',
    '--git-base', gitBase, '--webhook-secret', 'WH_EP_119',
    '--state-dir', join(workSrv, 'state'), '--cache-dir', join(workSrv, 'cache'), '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${port}`;
  const sendPush = async (delivery, before, after, commits) => {
    const body = JSON.stringify({
      ref: 'refs/heads/main', before, after,
      repository: { full_name: 'acme/emptypaths' },
      pusher: { name: 'dev' },
      commits,
    });
    const sig = 'sha256=' + createHmac('sha256', 'WH_EP_119').update(body).digest('hex');
    const res = await fetch(`${srvUrl}/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': delivery, 'X-Hub-Signature-256': sig },
      body,
    });
    assert.equal(res.status, 202);
  };
  await sendPush('del-ep-1', initSha, emptySha, []);
  const d1 = await waitRuns(srvUrl, (d) => d.runs.length === 1 && d.runs[0].status !== 'running' && d.runs[0].status !== 'queued');
  assert.equal(d1.runs[0].passed_jobs, 0, 'empty commit with 0 changed files must NOT match paths: [src/**]');
  const detail1 = await (await fetch(`${srvUrl}/api/runs/${d1.runs[0].run_id}`)).text();
  assert.doesNotMatch(detail1, /SRC_BUILT/);
});

test('120. GITHUB_STEP_SUMMARY decodes UTF-16LE/UTF-8 BOM before secret masking (KI-48)', async (t) => {
  const dir = await mkWork(t);
  const helper = join(dir, 'write_sum.mjs');
  await writeFile(helper, `import fs from 'node:fs';
const [enc, line] = process.argv.slice(2);
const bom = enc === 'utf8bom' ? Buffer.from([0xEF, 0xBB, 0xBF]) : Buffer.from([0xFF, 0xFE]);
const body = enc === 'utf8bom' ? Buffer.from(line + '\\n', 'utf8') : Buffer.from(line + '\\n', 'utf16le');
fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, Buffer.concat([bom, body]));
`);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: SumBomMask
on: push
jobs:
  s:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node "${helper}" utf16le "tok=SUMSECRET_UTF16_48"
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', 'MY_TOK=SUMSECRET_UTF16_48', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.summary.includes('SUMSECRET_UTF16_48'), false, 'UTF-16LE secret in GITHUB_STEP_SUMMARY must be masked');
  assert.equal(j.summary.includes('\0'), false, 'UTF-16LE GITHUB_STEP_SUMMARY must be decoded to UTF-8 without NUL bytes');
  assert.match(j.summary, /tok=\*\*\*/);
});

test('121. Server reports cancelled (not success) when a job hits timeout-minutes (KI-47)', async (t) => {
  const workSrv = await mkWork(t);
  const gitBase = join(workSrv, 'gitbase');
  const bareRepo = join(gitBase, 'acme', 'srvtmo.git');
  const devRepo = join(workSrv, 'dev');
  await mkdir(join(gitBase, 'acme'), { recursive: true });
  await mkdir(devRepo, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareRepo]);
  await execFileAsync('git', ['init', '-b', 'main', devRepo]);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.email', 't@bloodrun.local']);
  await execFileAsync('git', ['-C', devRepo, 'config', 'user.name', 'Test']);
  await mkdir(join(devRepo, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(devRepo, '.bloodrun', 'workflows', 'tmo.yml'), `name: SrvTimeout
on: [push]
jobs:
  slow:
    runs-on: ${RUNS_ON}
    timeout-minutes: 1
    steps:
      - shell: ${SHELL}
        run: ${isWin ? 'Start-Sleep -Seconds 75' : 'sleep 75'}
`);
  await execFileAsync('git', ['-C', devRepo, 'add', '.']);
  await execFileAsync('git', ['-C', devRepo, 'commit', '-m', 'init']);
  const sha = (await execFileAsync('git', ['-C', devRepo, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', devRepo, 'push', bareRepo, 'main:refs/heads/main']);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/srvtmo',
    '--git-base', gitBase, '--webhook-secret', 'WH_TMO_121',
    '--state-dir', join(workSrv, 'state'), '--cache-dir', join(workSrv, 'cache'), '--no-cache',
  ]);
  const srvUrl = `http://127.0.0.1:${port}`;
  const body = JSON.stringify({
    ref: 'refs/heads/main', before: '0'.repeat(40), after: sha,
    repository: { full_name: 'acme/srvtmo' }, pusher: { name: 'dev' }, commits: [],
  });
  const sig = 'sha256=' + createHmac('sha256', 'WH_TMO_121').update(body).digest('hex');
  const res = await fetch(`${srvUrl}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'del-tmo-121', 'X-Hub-Signature-256': sig },
    body,
  });
  assert.equal(res.status, 202);
  let done = null;
  for (let i = 0; i < 180; i++) {
    const r = await (await fetch(`${srvUrl}/api/runs`)).json();
    if (r.runs.length === 1 && r.runs[0].status !== 'running' && r.runs[0].status !== 'queued') {
      done = r;
      break;
    }
    await new Promise((ok) => setTimeout(ok, 1000));
  }
  assert.ok(done, 'server timeout run did not finish within 180s');
  assert.equal(done.runs[0].status, 'cancelled', `timed-out server run must be cancelled, not ${done.runs[0].status}`);
});

test('122. Secrets are masked in early job expression errors, display_name, and server run JSON (KI-68)', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'wf.yml');
  const sec = 'sk_live_secret_leak_122';
  await writeFile(wf, `name: EarlySecretMask
on: push
jobs:
  t:
    runs-on: ${RUNS_ON}
    continue-on-error: \${{ secrets.API_KEY }}
    name: "job-\${{ secrets.API_KEY }}"
    steps:
      - run: echo ok
`);
  const r = await runBr(['run', wf, '-C', dir, '-s', `API_KEY=${sec}`, '--json']);
  assert.equal(r.code, 1, 'invalid continue-on-error expression must fail');
  assert.equal(r.stdout.includes(sec), false, `CLI JSON must mask secret in early error/name: ${r.stdout}`);
  assert.equal(r.stderr.includes(sec), false, `CLI stderr must mask secret: ${r.stderr}`);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.match(j.error, /\*\*\*/);
});

test('123. actions/cache single-path dir containing __file__ does not collide or wipe target dir (KI-69)', async (t) => {
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(dir, 'README.md'), 'init\n');
  await initGitRepo(dir);
  const wf = join(dir, 'wf.yml');
  await writeFile(wf, `name: CacheDirDunderFile
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? 'New-Item -ItemType Directory -Force cache-dir | Out-Null; Set-Content -Path cache-dir/a.txt -Value A -NoNewline; Set-Content -Path cache-dir/__file__ -Value B -NoNewline' : 'mkdir -p cache-dir && printf A > cache-dir/a.txt && printf B > cache-dir/__file__'}
      - uses: actions/cache/save@v4
        with:
          path: cache-dir
          key: dir-dunder-v1
      - shell: ${SHELL}
        run: ${isWin ? 'Remove-Item -Recurse -Force cache-dir; New-Item -ItemType Directory -Force cache-dir | Out-Null; Set-Content -Path cache-dir/preexisting.txt -Value KEEP -NoNewline' : 'rm -rf cache-dir && mkdir -p cache-dir && printf KEEP > cache-dir/preexisting.txt'}
      - uses: actions/cache/restore@v4
        with:
          path: cache-dir
          key: dir-dunder-v1
      - shell: ${SHELL}
        run: ${isWin ? 'if (-not (Test-Path -PathType Container cache-dir)) { exit 1 }; if ((Get-Content cache-dir/a.txt -Raw) -ne "A") { exit 2 }; if ((Get-Content cache-dir/__file__ -Raw) -ne "B") { exit 3 }; if ((Get-Content cache-dir/preexisting.txt -Raw) -ne "KEEP") { exit 4 }; Write-Output "CACHE_DIR_OK"' : 'test -d cache-dir && test "$(cat cache-dir/a.txt)" = "A" && test "$(cat cache-dir/__file__)" = "B" && test "$(cat cache-dir/preexisting.txt)" = "KEEP" && echo "CACHE_DIR_OK"'}
`);
  const r = await runBr(['run', wf, '-C', dir, '--cache-dir', cdir]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /CACHE_DIR_OK/);
});

test('124. Agent job timeout-minutes reports cancelled and runs if: cancelled() cleanup (KI-66)', async (t) => {
  const work = await mkWork(t);
  const cfgPath = join(work, 'agent.json');
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/tmo', '--agent-token', 'AG_TMO_124', '--ui-token', 'UI_TMO_124',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const brokerUrl = `http://127.0.0.1:${port}/api/agent`;
  const cfg = await runBr([
    'agent', 'config', '--url', 'https://github.com/acme/tmo',
    '--api-url', brokerUrl, '--token', 'AG_TMO_124',
    '--name', 'w124', '--labels', 'self-hosted', '--config', cfgPath,
  ]);
  assert.equal(cfg.code, 0, cfg.stderr + cfg.stdout);
  const sub = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_TMO_124', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      job_id: 'slow',
      'timeout-minutes': 1,
      steps: [
        { id: 'hang', shell: SHELL, run: isWin ? 'Start-Sleep -Seconds 75' : 'sleep 75' },
        { id: 'on_cancel', if: 'cancelled()', shell: SHELL, run: 'echo SAW_CANCEL_124' },
        { id: 'on_fail', if: 'failure()', shell: SHELL, run: 'echo SAW_FAIL_124' },
      ],
    }),
  });
  assert.equal(sub.status, 202);
  const { job_id: jid } = await sub.json();
  const runA = await runBr(['agent', 'run', '--slots', '1', '--once', '--config', cfgPath, '--json'], { timeout: 120000 });
  const detail = await (await fetch(`${brokerUrl}/jobs/${jid}`, { headers: { Authorization: 'Bearer UI_TMO_124' } })).json();
  assert.equal(detail.conclusion, 'cancelled', `agent timeout must conclude cancelled, got ${JSON.stringify(detail)}`);
  assert.match(detail.logs || '', /SAW_CANCEL_124/);
  assert.doesNotMatch(detail.logs || '', /SAW_FAIL_124/);
});

test('125. Agent config rejects cross-origin/non-loopback http registration URLs and masks errors; server honors X-Forwarded-Proto (KI-67)', async (t) => {
  const http = await import('node:http');
  const work = await mkWork(t);
  let mode = 'cross_origin';
  const mock = http.createServer((req, res) => {
    if (mode === 'cross_origin') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ url: 'http://evil.example/api/agent', broker_url: 'http://evil.example/api/agent', run_service_url: 'http://evil.example/api/agent', token: 'TOK_125' }));
    } else if (mode === 'err_leak') {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('denied SECRET_REG_TOK_125');
    }
  });
  await new Promise((ok) => mock.listen(0, '127.0.0.1', ok));
  t.after(() => mock.close());
  const mp = mock.address().port;

  const r1 = await runBr(['agent', 'config', '--url', 'https://github.com/acme/r', '--api-url', `http://127.0.0.1:${mp}/api/agent`, '--token', 'SECRET_REG_TOK_125', '--config', join(work, 'c1.json')]);
  assert.notEqual(r1.code, 0, 'cross-origin/non-loopback http broker_url must be rejected');

  mode = 'err_leak';
  const r2 = await runBr(['agent', 'config', '--url', 'https://github.com/acme/r', '--api-url', `http://127.0.0.1:${mp}/api/agent`, '--token', 'SECRET_REG_TOK_125', '--config', join(work, 'c2.json')]);
  assert.notEqual(r2.code, 0);
  assert.equal((r2.stderr + r2.stdout).includes('SECRET_REG_TOK_125'), false, 'registration error must mask token');

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/r', '--agent-token', 'AG_125', '--ui-token', 'UI_125',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const regBody = JSON.stringify({ url: 'https://github.com/acme/r', runner_event: 'register', name: 'w1', labels: 'self-hosted' });
  const regResp = await new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: '/api/agent/actions/runner-registration', method: 'POST',
      headers: {
        Authorization: 'RemoteAuth AG_125',
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(regBody),
        Host: 'ci.example.com',
        'X-Forwarded-For': '1.2.3.4',
        'X-Forwarded-Proto': 'https',
      },
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.write(regBody);
    req.end();
  });
  assert.equal(regResp.status, 200);
  const regJson = JSON.parse(regResp.body);
  assert.equal(regJson.broker_url, 'https://ci.example.com/api/agent', `server must honor X-Forwarded-Proto: https, got ${JSON.stringify(regJson)}`);
});

test('126. Agent honors declared job outputs: mapping and re-masks outputs against later ::add-mask:: (KI-65)', async (t) => {
  const work = await mkWork(t);
  const cfgPath = join(work, 'agent.json');
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/out', '--agent-token', 'AG_126', '--ui-token', 'UI_126',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const brokerUrl = `http://127.0.0.1:${port}/api/agent`;
  const cfg = await runBr([
    'agent', 'config', '--url', 'https://github.com/acme/out',
    '--api-url', brokerUrl, '--token', 'AG_126',
    '--name', 'w126', '--labels', 'self-hosted', '--config', cfgPath,
  ]);
  assert.equal(cfg.code, 0, cfg.stderr + cfg.stdout);
  const emitCmd = isWin
    ? `Add-Content -Path $env:GITHUB_OUTPUT -Value "pub=hello_pub"; Add-Content -Path $env:GITHUB_OUTPUT -Value "tok=LATE_MASKED_126"`
    : `echo "pub=hello_pub" >> "$GITHUB_OUTPUT"; echo "tok=LATE_MASKED_126" >> "$GITHUB_OUTPUT"`;
  const sub = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_126', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      job_id: 'out_test',
      outputs: { exported: '${{ steps.s1.outputs.pub }}', secret_out: '${{ steps.s1.outputs.tok }}' },
      steps: [
        { id: 's1', shell: SHELL, run: emitCmd },
        { id: 's2', shell: SHELL, run: 'echo "::add-mask::LATE_MASKED_126"' },
      ],
    }),
  });
  assert.equal(sub.status, 202);
  const { job_id: jid } = await sub.json();
  const runA = await runBr(['agent', 'run', '--slots', '1', '--once', '--config', cfgPath, '--json']);
  assert.equal(runA.code, 0, runA.stderr + runA.stdout);
  const detail = await (await fetch(`${brokerUrl}/jobs/${jid}`, { headers: { Authorization: 'Bearer UI_126' } })).json();
  assert.equal(detail.outputs.exported, 'hello_pub', 'declared output must be exported');
  assert.equal(detail.outputs.pub, undefined, 'undeclared raw step output must not leak when outputs: is declared');
  assert.equal(detail.outputs.tok, undefined, 'undeclared raw step output must not leak when outputs: is declared');
  assert.equal(detail.outputs.secret_out, '***', 'output must be re-masked against later ::add-mask::');
});

test('127. JS action lifecycle: pre-job pre:, STATE_* across phases, post: env/path forwarding, LIFO cache save, empty pre-if/post-if (KI-70)', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'act-a'), { recursive: true });
  await mkdir(join(work, 'act-b'), { recursive: true });
  await mkdir(join(work, 'act-empty-if'), { recursive: true });
  await mkdir(join(work, 'cached_dir'), { recursive: true });
  await writeFile(join(work, 'cached_dir', 'init.txt'), 'init');

  await writeFile(join(work, 'act-a', 'action.yml'), `name: ActA
runs:
  using: node20
  pre: pre.js
  main: main.js
  post: post.js
`);
  await writeFile(join(work, 'act-a', 'pre.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'a_pre\\n');
fs.appendFileSync(process.env.GITHUB_STATE, 'S_PRE=from_a_pre\\n');
fs.appendFileSync(process.env.GITHUB_ENV, 'PRE_ENV=set_by_a_pre\\n');
console.log('a_pre');
`);
  await writeFile(join(work, 'act-a', 'main.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'a_main:' + (process.env.STATE_S_PRE || '') + '\\n');
fs.appendFileSync(process.env.GITHUB_STATE, 'S_MAIN=from_a_main\\n');
console.log('a_main');
`);
  await writeFile(join(work, 'act-a', 'post.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'a_post:' + (process.env.STATE_S_PRE || '') + ':' + (process.env.STATE_S_MAIN || '') + ':' + (process.env.B_POST_ENV || '') + '\\n');
console.log('a_post');
`);

  await writeFile(join(work, 'act-b', 'action.yml'), `name: ActB
runs:
  using: node20
  main: main.js
  post: post.js
`);
  await writeFile(join(work, 'act-b', 'main.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'b_main\\n');
console.log('b_main');
`);
  await writeFile(join(work, 'act-b', 'post.js'), `
const fs = require('fs');
fs.appendFileSync('order.log', 'b_post\\n');
fs.appendFileSync(process.env.GITHUB_ENV, 'B_POST_ENV=from_b_post\\n');
fs.mkdirSync('cached_dir', { recursive: true });
fs.writeFileSync('cached_dir/from_b_post.txt', 'ok127');
console.log('b_post');
`);

  await writeFile(join(work, 'act-empty-if', 'action.yml'), `name: ActEmptyIf
runs:
  using: node20
  pre: pre.js
  pre-if: ""
  main: main.js
  post: post.js
  post-if: "   "
`);
  await writeFile(join(work, 'act-empty-if', 'pre.js'), `require('fs').appendFileSync('order.log', 'BAD_EMPTY_PRE\\n');`);
  await writeFile(join(work, 'act-empty-if', 'main.js'), `require('fs').appendFileSync('order.log', 'empty_main\\n'); console.log('empty_main');`);
  await writeFile(join(work, 'act-empty-if', 'post.js'), `require('fs').appendFileSync('order.log', 'BAD_EMPTY_POST\\n');`);

  const step1Cmd = isWin
    ? `Add-Content -Path order.log -Value ("step1:" + $env:PRE_ENV)`
    : `echo "step1:$PRE_ENV" >> order.log`;
  await writeFile(join(work, '.github', 'workflows', 'lc.yml'), `name: Lifecycle
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${step1Cmd}
      - uses: ./act-a
      - uses: actions/cache@v4
        with:
          path: cached_dir
          key: k127
      - uses: ./act-b
      - uses: ./act-empty-if
`);

  const res = await runBr(['run', '.github/workflows/lc.yml', '-C', work, '--no-cache', '--cache-dir', cdir, '--json']);
  assert.equal(res.code, 0, res.stderr + '\n' + res.stdout);
  const out = JSON.parse(res.stdout);
  const names = out.workflows[0].jobs[0].steps.map((s) => s.name);
  assert.deepEqual(
    names.filter((n) => n.startsWith('Post ')),
    ['Post ./act-b', 'Post actions/cache', 'Post ./act-a'],
    `expected unified LIFO post order, got: ${JSON.stringify(names)}`,
  );
  const order = (await readFile(join(work, 'order.log'), 'utf8')).trim().replace(/\r\n/g, '\n');
  assert.equal(
    order,
    [
      'a_pre',
      'step1:set_by_a_pre',
      'a_main:from_a_pre',
      'b_main',
      'empty_main',
      'b_post',
      'a_post:from_a_pre:from_a_main:from_b_post',
    ].join('\n'),
  );

  // Restore k127 in a second job to verify b_post wrote cached_dir/from_b_post.txt BEFORE actions/cache saved it.
  await writeFile(join(work, '.github', 'workflows', 'restore.yml'), `name: Restore
on: push
jobs:
  r:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache/restore@v4
        with:
          path: cached_dir
          key: k127
`);
  await rm(join(work, 'cached_dir'), { recursive: true, force: true });
  const res2 = await runBr(['run', '.github/workflows/restore.yml', '-C', work, '--no-cache', '--cache-dir', cdir, '--json']);
  assert.equal(res2.code, 0, res2.stderr + '\n' + res2.stdout);
  assert.equal(await readFile(join(work, 'cached_dir', 'from_b_post.txt'), 'utf8'), 'ok127');
});

test('128. Pre-job pre: loop stops immediately on cancel and does not run later pre: hooks (KI-83)', async (t) => {
  const work = await mkWork(t);
  const slowFlag = join(work, 'slow_started.flag');
  const badLog = join(work, 'bad_b_pre.log');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'act-a'), { recursive: true });
  await mkdir(join(work, 'act-b'), { recursive: true });

  await writeFile(join(work, 'act-a', 'action.yml'), `name: ActA
runs:
  using: node20
  pre: pre.js
  main: main.js
`);
  await writeFile(join(work, 'act-a', 'pre.js'), `
const fs = require('fs');
const leg = process.env.LEG || '';
const flag = ${JSON.stringify(slowFlag)};
if (leg === 'slow') {
  fs.writeFileSync(flag, '1');
  setTimeout(() => process.exit(0), 1200);
} else {
  const start = Date.now();
  const wait = () => {
    if (fs.existsSync(flag) || Date.now() - start > 5000) process.exit(1);
    setTimeout(wait, 25);
  };
  wait();
}
`);
  await writeFile(join(work, 'act-a', 'main.js'), `console.log('a_main');`);

  await writeFile(join(work, 'act-b', 'action.yml'), `name: ActB
runs:
  using: node20
  pre: pre.js
  main: main.js
`);
  await writeFile(join(work, 'act-b', 'pre.js'), `
const fs = require('fs');
if (process.env.LEG === 'slow') {
  fs.writeFileSync(${JSON.stringify(badLog)}, 'BAD_B_PRE');
}
`);
  await writeFile(join(work, 'act-b', 'main.js'), `console.log('b_main');`);

  await writeFile(join(work, '.github', 'workflows', 'pre_cancel.yml'), `name: PreCancel
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    strategy:
      fail-fast: true
      matrix:
        leg: [slow, fail]
    env:
      LEG: \${{ matrix.leg }}
    steps:
      - uses: ./act-a
      - uses: ./act-b
`);

  const res = await runBr(['run', '.github/workflows/pre_cancel.yml', '-C', work, '--no-cache', '--workers', '2', '--json']);
  assert.notEqual(res.code, 0, 'workflow must fail when fail leg exits 1');
  const existsBad = await readFile(badLog, 'utf8').then(() => true, () => false);
  assert.equal(existsBad, false, 'later pre: hook must NOT run after pre-job cancellation');
});

test('129. Agent hoists local JS action runs.pre before subsequent steps and runs post: even when an earlier step fails (KI-84)', async (t) => {
  const work = await mkWork(t);
  const repoDir = join(work, 'repo');
  const orderFile = join(work, 'agent_order.log');
  await mkdir(join(repoDir, 'act-a'), { recursive: true });
  await writeFile(join(repoDir, 'act-a', 'action.yml'), `name: AgentPre
runs:
  using: node20
  pre: pre.js
  main: main.js
  post: post.js
`);
  await writeFile(join(repoDir, 'act-a', 'pre.js'), `
const fs = require('fs');
fs.appendFileSync(${JSON.stringify(orderFile)}, 'a_pre\\n');
fs.appendFileSync(process.env.GITHUB_STATE, 'S_PRE=from_agent_pre\\n');
console.log('a_pre');
`);
  await writeFile(join(repoDir, 'act-a', 'main.js'), `
const fs = require('fs');
fs.appendFileSync(${JSON.stringify(orderFile)}, 'BAD_MAIN\\n');
`);
  await writeFile(join(repoDir, 'act-a', 'post.js'), `
const fs = require('fs');
fs.appendFileSync(${JSON.stringify(orderFile)}, 'a_post:' + (process.env.STATE_S_PRE || '') + '\\n');
console.log('a_post');
`);
  await initGitRepo(repoDir);

  const cfgPath = join(work, 'agent.json');
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/pre',
    '--agent-token', 'AG_129', '--ui-token', 'UI_129',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  await execFileAsync('git', ['-C', repoDir, '-c', 'credential.helper=', 'push', `http://bloodrun:UI_129@127.0.0.1:${port}/git/acme/pre.git`, 'HEAD:refs/heads/main']);

  const brokerUrl = `http://127.0.0.1:${port}/api/agent`;
  const cfg = await runBr([
    'agent', 'config', '--url', 'https://github.com/acme/pre',
    '--api-url', brokerUrl, '--token', 'AG_129',
    '--name', 'w129', '--labels', 'self-hosted', '--config', cfgPath,
  ]);
  assert.equal(cfg.code, 0, cfg.stderr + cfg.stdout);
  const sub = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_129', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      job_id: 'pre_hoist_129',
      repository: 'acme/pre',
      ref: 'refs/heads/main',
      steps: [
        { uses: 'actions/checkout@v4' },
        { shell: SHELL, run: 'exit 1' },
        { uses: './act-a' },
      ],
    }),
  });
  assert.equal(sub.status, 202);
  await runBr(['agent', 'run', '--slots', '1', '--once', '--config', cfgPath, '--json']);
  const order = (await readFile(orderFile, 'utf8')).trim().replace(/\r\n/g, '\n');
  assert.equal(order, 'a_pre\na_post:from_agent_pre', 'agent must run pre: before failing step and post: afterwards with STATE_*');
});

test('130. Secrets in early job errors (wf.env, container, environment, CLI output/JSON) are masked (KI-85)', async (t) => {
  const work = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const sec = 'SUPER_SECRET_LEAK_130';
  await writeFile(join(work, '.github', 'workflows', 'container.yml'), `name: ContainerSecret
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    container: alpine-${sec}
    steps:
      - shell: ${SHELL}
        run: echo ok
`);
  const r1 = await runBr(['run', '.github/workflows/container.yml', '-C', work, '--no-cache', '-s', `TOK=${sec}`, '--json']);
  assert.notEqual(r1.code, 0, 'container job must fail');
  assert.equal(r1.stdout.includes(sec), false, `CLI JSON leaked secret in container error: ${r1.stdout}`);
  assert.equal(r1.stderr.includes(sec), false, `CLI stderr leaked secret: ${r1.stderr}`);
  assert.match(JSON.parse(r1.stdout).workflows[0].jobs[0].error, /\*\*\*/);

  await writeFile(join(work, '.github', 'workflows', 'env_early.yml'), `name: EnvEarlySecret
on: push
env:
  KEY_${sec}: \${{ bad_fn() }}
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo ok
`);
  const r2 = await runBr(['run', '.github/workflows/env_early.yml', '-C', work, '--no-cache', '-s', `TOK=${sec}`]);
  assert.notEqual(r2.code, 0, 'invalid wf.env expression must fail');
  assert.equal(r2.stdout.includes(sec), false, `CLI stdout leaked secret in wf.env error: ${r2.stdout}`);
  assert.equal(r2.stderr.includes(sec), false, `CLI stderr leaked secret: ${r2.stderr}`);
  assert.match(r2.stdout, /\*\*\*/);
});

test('131. Linux --sandbox scopes artifacts/ RO mount strictly to current repo slug (KI-86)', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only --sandbox test'); return; }
  const work = await mkWork(t);
  const stateDir = join(work, 'state');
  const slugOf = (repo) => `${repo.toLowerCase().replace(/\//g, '__')}-${createHash('sha256').update(repo.toLowerCase()).digest('hex').slice(0, 8)}`;
  const slugA = slugOf('acme/repo-a');
  const slugB = slugOf('acme/repo-b');
  await mkdir(join(stateDir, 'artifacts', slugA, '1'), { recursive: true });
  await mkdir(join(stateDir, 'artifacts', slugB, '1'), { recursive: true });
  await writeFile(join(stateDir, 'artifacts', slugA, '1', 'mine.txt'), 'MINE_OK');
  await writeFile(join(stateDir, 'artifacts', slugB, '1', 'secret.txt'), 'OTHER_REPO_SECRET');

  const repoDir = join(work, 'repo-a');
  await mkdir(join(repoDir, '.bloodrun', 'workflows'), { recursive: true });
  await writeFile(join(repoDir, '.bloodrun', 'workflows', 'ci.yml'), `name: SbArtIso
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: |
          test -f "$BLOODRUN_ARTIFACTS_DIR/1/mine.txt"
          test ! -e "${stateDir}/artifacts/${slugB}/1/secret.txt"
          ! ls "${stateDir}/artifacts" | grep -q "${slugB}"
`);
  await initGitRepo(repoDir);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/repo-a', '--repo', 'acme/repo-b',
    '--ui-token', 'UI_131', '--sandbox',
    '--state-dir', stateDir, '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  await execFileAsync('git', ['-C', repoDir, '-c', 'credential.helper=', 'push', `http://bloodrun:UI_131@127.0.0.1:${port}/git/acme/repo-a.git`, 'HEAD:refs/heads/main']);

  let runDetail = null;
  for (let i = 0; i < 80; i++) {
    const list = await (await fetch(`http://127.0.0.1:${port}/api/runs`, { headers: { Authorization: 'Bearer UI_131' } })).json();
    const runs = Array.isArray(list) ? list : (list.runs || []);
    if (runs.length > 0 && runs[0].status && runs[0].status !== 'queued' && runs[0].status !== 'running') {
      runDetail = runs[0];
      break;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(runDetail, 'expected finished server run');
  assert.equal(runDetail.status, 'success', `sandbox must expose own repo artifact and hide repo-b artifact: ${JSON.stringify(runDetail)}`);
});

test('132. Server populates github.event.* fields for push, pull_request, and release webhooks (KI-87)', async (t) => {
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const { bareDir, srcDir } = await initDemoBareRepo(gitBase, 'acme', 'ev132', {
    '.bloodrun/workflows/push.yml': `name: PushEv
on: push
jobs:
  p:
    runs-on: ${RUNS_ON}
    if: github.event.forced == true && contains(github.event.head_commit.message, 'feat132') && contains(github.event.commits.*.id, 'deadbeef132')
    steps:
      - shell: ${SHELL}
        run: echo PUSH_OK
`,
    '.bloodrun/workflows/pr.yml': `name: PrEv
on:
  pull_request:
    types: [closed]
jobs:
  pr:
    runs-on: ${RUNS_ON}
    if: github.event.pull_request.merged == true && contains(github.event.pull_request.labels.*.name, 'deploy132')
    steps:
      - shell: ${SHELL}
        run: echo PR_OK
`,
    '.bloodrun/workflows/rel.yml': `name: RelEv
on: release
jobs:
  rl:
    runs-on: ${RUNS_ON}
    if: github.event.release.prerelease == true && github.event.release.name == 'Beta 132'
    steps:
      - shell: ${SHELL}
        run: echo REL_OK
`,
  });
  const sha = (await execFileAsync('git', ['-C', srcDir, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', srcDir, 'tag', 'v1.0.0-rc1']);
  await execFileAsync('git', ['-C', srcDir, 'push', bareDir, 'v1.0.0-rc1']);

  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/ev132',
    '--git-base', gitBase, '--ui-token', 'UI_132', '--webhook-secret', 'wh132',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const sendWh = async (ev, id, bodyObj) => {
    const body = JSON.stringify(bodyObj);
    const sig = 'sha256=' + createHmac('sha256', 'wh132').update(body).digest('hex');
    const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': ev, 'X-GitHub-Delivery': id, 'X-Hub-Signature-256': sig },
      body,
    });
    const txt = await r.text();
    assert.equal(r.status, 202, txt);
    return JSON.parse(txt).run_id;
  };
  const rPush = await sendWh('push', 'd132-p', {
    ref: 'refs/heads/main', before: '0000000000000000000000000000000000000000', after: sha,
    forced: true, deleted: false, created: true,
    head_commit: { id: sha, message: 'feat132: hello' },
    commits: [{ id: 'deadbeef132', message: 'feat132: hello', added: ['a.txt'], modified: [], removed: [] }],
    pusher: { name: 'dev' }, repository: { full_name: 'acme/ev132', clone_url: bareDir },
  });
  const rPr = await sendWh('pull_request', 'd132-pr', {
    action: 'closed',
    pull_request: {
      number: 132, title: 'PR 132', html_url: 'https://example/132', draft: false, merged: true,
      labels: [{ name: 'deploy132', color: '00ff00', description: 'go' }],
      user: { login: 'dev' },
      head: { ref: 'feat', sha, repo: { full_name: 'acme/ev132' } },
      base: { ref: 'main', sha },
    },
    repository: { full_name: 'acme/ev132', clone_url: bareDir },
  });
  const rRel = await sendWh('release', 'd132-rl', {
    action: 'published',
    release: { tag_name: 'v1.0.0-rc1', name: 'Beta 132', target_commitish: sha, prerelease: true, draft: false },
    sender: { login: 'dev' },
    repository: { full_name: 'acme/ev132', clone_url: bareDir },
  });

  const waitRun = async (id) => {
    for (let i = 0; i < 100; i++) {
      const d = await (await fetch(`http://127.0.0.1:${port}/api/runs/${id}`, { headers: { Authorization: 'Bearer UI_132' } })).json();
      if (d.status && d.status !== 'queued' && d.status !== 'running') return d;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`timeout waiting for run ${id}`);
  };
  const dPush = await waitRun(rPush);
  const dPr = await waitRun(rPr);
  const dRel = await waitRun(rRel);
  assert.equal(dPush.workflows[0].passed, 1, `push if: must see forced/head_commit.message/commits: ${JSON.stringify(dPush)}`);
  assert.equal(dPr.workflows[0].passed, 1, `pr if: must see merged/labels: ${JSON.stringify(dPr)}`);
  assert.equal(dRel.workflows[0].passed, 1, `release if: must see prerelease/name: ${JSON.stringify(dRel)}`);
});

test('133. Windows actions/checkout fails loudly when git is missing from PATH (KI-114)', async (t) => {
  if (!isWin) { t.skip('Windows-only PowerShell 5.1 test'); return; }
  const work = await mkWork(t);
  const cfgPath = join(work, 'agent.json');
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/nogit',
    '--agent-token', 'AG_133', '--ui-token', 'UI_133',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const brokerUrl = `http://127.0.0.1:${port}/api/agent`;
  const cfg = await runBr([
    'agent', 'config', '--url', 'https://github.com/acme/nogit',
    '--api-url', brokerUrl, '--token', 'AG_133',
    '--name', 'w133', '--labels', 'self-hosted', '--config', cfgPath,
  ]);
  assert.equal(cfg.code, 0, cfg.stderr + cfg.stdout);
  const sub = await fetch(`${brokerUrl}/jobs`, {
    method: 'POST',
    headers: { Authorization: 'Bearer UI_133', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      job_id: 'nogit_133',
      repository: 'acme/nogit',
      ref: 'refs/heads/main',
      steps: [{ uses: 'actions/checkout@v4' }],
    }),
  });
  assert.equal(sub.status, 202);
  const { job_id: jid } = await sub.json();
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const noGitEnv = { ...process.env, PATH: `${sysRoot}\\System32;${sysRoot}\\System32\\WindowsPowerShell\\v1.0` };
  await runBr(['agent', 'run', '--slots', '1', '--once', '--config', cfgPath, '--json'], { env: noGitEnv });
  const detail = await (await fetch(`${brokerUrl}/jobs/${jid}`, { headers: { Authorization: 'Bearer UI_133' } })).json();
  assert.equal(detail.conclusion, 'failure', `actions/checkout MUST fail when git is missing, got: ${JSON.stringify(detail)}`);
});

test('134. toJSON(github.event.*) encodes pull_request.merged and release.draft/prerelease as JSON booleans (KI-115)', async (t) => {
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const { bareDir, srcDir } = await initDemoBareRepo(gitBase, 'acme', 'ev134', {
    '.bloodrun/workflows/pr.yml': `name: PrJson134
on:
  pull_request:
    types: [closed]
jobs:
  pr:
    runs-on: ${RUNS_ON}
    if: fromJSON(toJSON(github.event.pull_request)).merged == true
    steps:
      - shell: ${SHELL}
        run: echo PR_BOOL_OK
`,
    '.bloodrun/workflows/rel.yml': `name: RelJson134
on: release
jobs:
  rl:
    runs-on: ${RUNS_ON}
    if: fromJSON(toJSON(github.event.release)).prerelease == true && fromJSON(toJSON(github.event.release)).draft == false
    steps:
      - shell: ${SHELL}
        run: echo REL_BOOL_OK
`,
  });
  const sha = (await execFileAsync('git', ['-C', srcDir, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', srcDir, 'tag', 'v1.0.0-b1']);
  await execFileAsync('git', ['-C', srcDir, 'push', bareDir, 'v1.0.0-b1']);
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/ev134',
    '--git-base', gitBase, '--ui-token', 'UI_134', '--webhook-secret', 'wh134',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const sendWh = async (ev, id, obj) => {
    const body = JSON.stringify(obj);
    const sig = 'sha256=' + createHmac('sha256', 'wh134').update(body).digest('hex');
    const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': ev, 'X-GitHub-Delivery': id, 'X-Hub-Signature-256': sig },
      body,
    });
    const txt = await r.text();
    assert.equal(r.status, 202, txt);
    return JSON.parse(txt).run_id;
  };
  const rPr = await sendWh('pull_request', 'd134-pr', {
    action: 'closed',
    pull_request: {
      number: 134, title: 'PR 134', html_url: 'https://example/134', draft: false, merged: true,
      user: { login: 'dev' },
      head: { ref: 'feat', sha, repo: { full_name: 'acme/ev134' } },
      base: { ref: 'main', sha },
    },
    repository: { full_name: 'acme/ev134', clone_url: bareDir },
  });
  const rRel = await sendWh('release', 'd134-rl', {
    action: 'published',
    release: { tag_name: 'v1.0.0-b1', name: 'B1', target_commitish: sha, prerelease: true, draft: false },
    sender: { login: 'dev' },
    repository: { full_name: 'acme/ev134', clone_url: bareDir },
  });
  const waitRun = async (id) => {
    for (let i = 0; i < 100; i++) {
      const d = await (await fetch(`http://127.0.0.1:${port}/api/runs/${id}`, { headers: { Authorization: 'Bearer UI_134' } })).json();
      if (d.status && d.status !== 'queued' && d.status !== 'running') return d;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`timeout waiting for run ${id}`);
  };
  assert.equal((await waitRun(rPr)).workflows[0].passed, 1, 'PR merged must serialize as JSON boolean true');
  assert.equal((await waitRun(rRel)).workflows[0].passed, 1, 'release prerelease/draft must serialize as JSON booleans');
});

test('135. Server concurrency: sees extracted github.event.* fields from webhook payload (KI-116)', async (t) => {
  const work = await mkWork(t);
  const gitBase = join(work, 'gitbase');
  const flagFile = join(work, 'run1_started.flag');
  const { bareDir, srcDir } = await initDemoBareRepo(gitBase, 'acme', 'conc135', {
    '.bloodrun/workflows/ci.yml': `name: Conc135
on: push
concurrency:
  group: "grp-\${{ github.event.ref }}"
  cancel-in-progress: true
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Set-Content -Path ${JSON.stringify(flagFile)} -Value "1" -NoNewline; Start-Sleep -Seconds 3` : `printf 1 > ${JSON.stringify(flagFile)}; sleep 3`}
`,
  });
  const sha = (await execFileAsync('git', ['-C', srcDir, 'rev-parse', 'HEAD'])).stdout.trim();
  await execFileAsync('git', ['-C', srcDir, 'checkout', '-b', 'feat135']);
  await execFileAsync('git', ['-C', srcDir, 'push', bareDir, 'HEAD:refs/heads/feat135']);
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/conc135',
    '--git-base', gitBase, '--ui-token', 'UI_135', '--webhook-secret', 'wh135',
    '--state-dir', join(work, 'state'), '--cache-dir', join(work, 'cache'), '--no-cache',
  ]);
  const sendPush = async (id, ref) => {
    const body = JSON.stringify({
      ref, before: '0000000000000000000000000000000000000000', after: sha,
      pusher: { name: 'dev' }, repository: { full_name: 'acme/conc135', clone_url: bareDir },
    });
    const sig = 'sha256=' + createHmac('sha256', 'wh135').update(body).digest('hex');
    const r = await fetch(`http://127.0.0.1:${port}/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': id, 'X-Hub-Signature-256': sig },
      body,
    });
    const txt = await r.text();
    assert.equal(r.status, 202, txt);
    return JSON.parse(txt).run_id;
  };
  const rMain = await sendPush('d135-main', 'refs/heads/main');
  for (let i = 0; i < 60 && !existsSync(flagFile); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(existsSync(flagFile), 'main run must have started');
  const rFeat = await sendPush('d135-feat', 'refs/heads/feat135');
  const waitRun = async (id) => {
    for (let i = 0; i < 120; i++) {
      const d = await (await fetch(`http://127.0.0.1:${port}/api/runs/${id}`, { headers: { Authorization: 'Bearer UI_135' } })).json();
      if (d.status && d.status !== 'queued' && d.status !== 'running') return d;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`timeout waiting for run ${id}`);
  };
  const dMain = await waitRun(rMain);
  const dFeat = await waitRun(rFeat);
  assert.equal(dMain.status, 'success', `push on feat135 must NOT cancel main when group uses github.event.ref: ${JSON.stringify(dMain)}`);
  assert.equal(dFeat.status, 'success', `feat135 run must succeed: ${JSON.stringify(dFeat)}`);
});

test('136. Cache refuses to store blobs containing non-ASCII UTF-8 or tab secrets (KI-117)', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const secUtf8 = 'caf\u00e9-secret-136';
  const secTab = 'tab\tsecret\t136';
  await writeFile(join(work, 'README.md'), 'init\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, 'leak.js'), `
const fs = require('fs');
fs.writeFileSync('utf8_leak.txt', ${JSON.stringify(secUtf8)});
fs.writeFileSync('tab_leak.txt', ${JSON.stringify(secTab)});
`);
  await writeFile(join(work, '.github', 'workflows', 'c136.yml'), `name: CacheSecret136
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node leak.js
`);
  const r = await runBr([
    'run', '.github/workflows/c136.yml', '-C', work, '--cache', '--cache-dir', cdir,
    '-s', `UTF8_SEC=${secUtf8}`, '-s', `TAB_SEC=${secTab}`,
  ]);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const blobsDir = join(cdir, 'blobs');
  const blobs = existsSync(blobsDir) ? await readdir(blobsDir) : [];
  for (const b of blobs) {
    const raw = await readFile(join(blobsDir, b), 'utf8');
    assert.equal(raw.includes(secUtf8), false, `cache blob ${b} leaked UTF-8 secret`);
    assert.equal(raw.includes(secTab), false, `cache blob ${b} leaked tab secret`);
  }
});

test('137. eslint accelerator propagates timed_out and reports timed out on job timeout-minutes (KI-118)', { timeout: 120000 }, async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const binDir = join(work, 'node_modules', '.bin');
  await mkdir(binDir, { recursive: true });
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'a.js'), 'export const a = 1;\n');
  await writeFile(join(work, 'package.json'), '{"name":"t137"}\n');
  await mkdir(join(work, 'node_modules', 'eslint'), { recursive: true });
  await writeFile(join(work, 'node_modules', 'eslint', 'package.json'), '{"name":"eslint","version":"9.0.0"}\n');
  await writeFile(join(work, 'eslint.config.js'), 'export default [];\n');
  if (isWin) {
    await writeFile(join(binDir, 'eslint.cmd'), '@echo off\r\nnode -e "setTimeout(()=>{}, 120000)"\r\n');
  } else {
    const p = join(binDir, 'eslint');
    await writeFile(p, '#!/bin/sh\nsleep 120\n');
    await chmod(p, 0o755);
  }
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't137.yml'), `name: EslintTmo137
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    timeout-minutes: 1
    steps:
      - shell: ${SHELL}
        run: eslint src
`);
  const r = await runBr(['run', '.github/workflows/t137.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json'], { timeout: 110000 });
  assert.notEqual(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.status, 'cancelled', `expected cancelled job, got: ${JSON.stringify(j)}`);
  assert.equal(j.steps[0].outcome, 'cancelled', `expected cancelled step, got: ${JSON.stringify(j)}`);
  assert.match(j.error, /timed out/i, `expected eslint timed out error, got: ${JSON.stringify(j)}`);
});

test('138. start_job_services timeout-minutes expiry reports cancelled and runs if: cancelled() (KI-119)', { timeout: 120000 }, async (t) => {
  if (isWin) { t.skip('Linux-only services timeout test'); return; }
  const work = await mkWork(t);
  const fakeBin = join(work, 'fakebin');
  const marker = join(work, 'cancel_marker.txt');
  await mkdir(fakeBin, { recursive: true });
  const dockerShim = join(fakeBin, 'docker');
  await writeFile(dockerShim, `#!/bin/sh
case "$1" in
  network) echo "net138" ; exit 0 ;;
  run) sleep 90 ; exit 0 ;;
  port) exit 0 ;;
  inspect) echo "healthy" ; exit 0 ;;
  rm|stop|kill) exit 0 ;;
  *) exit 0 ;;
esac
`);
  await chmod(dockerShim, 0o755);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 'svc_tmo.yml'), `name: SvcTmo138
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 1
    services:
      db:
        image: fake-db:1
        options: --health-cmd true
    steps:
      - shell: bash
        run: echo SHOULD_NOT_RUN
      - if: failure()
        shell: bash
        run: echo BAD_FAIL >> ${JSON.stringify(marker)}
      - if: cancelled()
        shell: bash
        run: echo CANCEL_RAN >> ${JSON.stringify(marker)}
`);
  const env = { ...process.env, PATH: `${fakeBin}:${process.env.PATH || ''}` };
  const r = await runBr(['run', '.github/workflows/svc_tmo.yml', '-C', work, '--no-cache', '--json'], { env, timeout: 110000 });
  assert.notEqual(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.status, 'cancelled', `expected cancelled job on service timeout, got: ${JSON.stringify(j)}`);
  const m = (await readFile(marker, 'utf8')).trim();
  assert.equal(m, 'CANCEL_RAN', `expected only if: cancelled() to run, got: ${m}`);
});

test('139. Speculative eslint+prettier pair reports cancelled (not failure) on job timeout-minutes (KI-120)', { timeout: 120000 }, async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const marker = join(work, 'pair_marker.txt');
  const binDir = join(work, 'node_modules', '.bin');
  await mkdir(binDir, { recursive: true });
  await mkdir(join(work, 'node_modules', 'eslint'), { recursive: true });
  await mkdir(join(work, 'node_modules', 'prettier'), { recursive: true });
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'a.js'), 'export const a = 1;\n');
  await writeFile(join(work, 'package.json'), '{"name":"t139"}\n');
  await writeFile(join(work, 'node_modules', 'eslint', 'package.json'), '{"name":"eslint","version":"9.0.0"}\n');
  await writeFile(join(work, 'node_modules', 'prettier', 'package.json'), '{"name":"prettier","version":"3.0.0"}\n');
  await writeFile(join(work, 'eslint.config.js'), 'export default [];\n');
  if (isWin) {
    await writeFile(join(binDir, 'eslint.cmd'), '@echo off\r\nnode -e "setTimeout(()=>{}, 120000)"\r\n');
    await writeFile(join(binDir, 'prettier.cmd'), '@echo off\r\nexit /b 0\r\n');
  } else {
    await writeFile(join(binDir, 'eslint'), '#!/bin/sh\nsleep 120\n');
    await chmod(join(binDir, 'eslint'), 0o755);
    await writeFile(join(binDir, 'prettier'), '#!/bin/sh\nexit 0\n');
    await chmod(join(binDir, 'prettier'), 0o755);
  }
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't139.yml'), `name: PairTmo139
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    timeout-minutes: 1
    steps:
      - shell: ${SHELL}
        run: eslint src
      - shell: ${SHELL}
        run: prettier --check src
      - if: failure()
        shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path ${JSON.stringify(marker)} -Value "BAD_FAIL"` : `echo BAD_FAIL >> ${JSON.stringify(marker)}`}
      - if: cancelled()
        shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path ${JSON.stringify(marker)} -Value "CANCEL_RAN"` : `echo CANCEL_RAN >> ${JSON.stringify(marker)}`}
`);
  const r = await runBr(['run', '.github/workflows/t139.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json'], { timeout: 110000 });
  assert.notEqual(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.status, 'cancelled', `expected cancelled job on speculative pair timeout, got: ${JSON.stringify(j)}`);
  assert.equal(j.steps[0].outcome, 'cancelled', `expected cancelled eslint step, got: ${JSON.stringify(j.steps)}`);
  const m = (await readFile(marker, 'utf8')).trim();
  assert.equal(m, 'CANCEL_RAN', `expected only if: cancelled() to run, got: ${m}`);
});

test('140. Speculative eslint+prettier pair preserves leader failure when follower hits job timeout-minutes (KI-145)', { timeout: 120000 }, async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const marker = join(work, 'fail_marker.txt');
  const binDir = join(work, 'node_modules', '.bin');
  await mkdir(binDir, { recursive: true });
  await mkdir(join(work, 'node_modules', 'eslint'), { recursive: true });
  await mkdir(join(work, 'node_modules', 'prettier'), { recursive: true });
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'a.js'), 'export const a = 1;\n');
  await writeFile(join(work, 'package.json'), '{"name":"t140"}\n');
  await writeFile(join(work, 'node_modules', 'eslint', 'package.json'), '{"name":"eslint","version":"9.0.0"}\n');
  await writeFile(join(work, 'node_modules', 'prettier', 'package.json'), '{"name":"prettier","version":"3.0.0"}\n');
  await writeFile(join(work, 'eslint.config.js'), 'export default [];\n');
  if (isWin) {
    await writeFile(join(binDir, 'eslint.cmd'), '@echo off\r\nexit /b 1\r\n');
    await writeFile(join(binDir, 'prettier.cmd'), '@echo off\r\nnode -e "setTimeout(()=>{}, 70000)"\r\n');
  } else {
    await writeFile(join(binDir, 'eslint'), '#!/bin/sh\nexit 1\n');
    await chmod(join(binDir, 'eslint'), 0o755);
    await writeFile(join(binDir, 'prettier'), '#!/bin/sh\nsleep 70\n');
    await chmod(join(binDir, 'prettier'), 0o755);
  }
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't140.yml'), `name: PairLeadFail140
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    timeout-minutes: 1
    steps:
      - shell: ${SHELL}
        run: eslint src
      - shell: ${SHELL}
        run: prettier --check src
      - if: failure()
        shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path ${JSON.stringify(marker)} -Value "FAIL_RAN"` : `echo FAIL_RAN >> ${JSON.stringify(marker)}`}
      - if: cancelled()
        shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path ${JSON.stringify(marker)} -Value "BAD_CANCEL"` : `echo BAD_CANCEL >> ${JSON.stringify(marker)}`}
`);
  const r = await runBr(['run', '.github/workflows/t140.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json'], { timeout: 110000 });
  assert.notEqual(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.status, 'failure', `expected failure job on leader exit 1, got: ${JSON.stringify(j)}`);
  assert.equal(j.steps[0].outcome, 'failure', `expected failure eslint step, got: ${JSON.stringify(j.steps)}`);
  const m = (await readFile(marker, 'utf8')).trim();
  assert.equal(m, 'FAIL_RAN', `expected only if: failure() to run, got: ${m}`);
});

test('141. Agent --sandbox enforces sandbox_strict (cache_dir masking & /tmp isolation) (KI-146)', { skip: isWin ? 'linux only' : false, timeout: 60000 }, async (t) => {
  const dir = await mkWork(t);
  const cfgPath = join(dir, 'agent.json');
  const extCache = await mkdtemp(join(process.env.HOME || tmpdir(), '.br-t141-cache-'));
  const peerCanary = join(tmpdir(), `br-t141-peer-${process.pid}-${Date.now()}.txt`);
  t.after(async () => {
    await rm(extCache, { recursive: true, force: true }).catch(() => {});
    await rm(peerCanary, { force: true }).catch(() => {});
  });
  const cacheCanary = join(extCache, 'secret-canary.txt');
  await writeFile(cacheCanary, 'LEAKED_CACHE_141\n');
  await writeFile(peerCanary, 'LEAKED_TMP_141\n');

  let baseUrl = '';
  const pendingJobs = ['sbx-job-1'];
  const completed = [];
  const uploadedLogs = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', d => chunks.push(d));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      const u = new URL(req.url, baseUrl);
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST' && u.pathname === '/actions/runner-registration') {
        res.end(JSON.stringify({ url: baseUrl, broker_url: baseUrl, run_service_url: baseUrl, token: 'SBX_TOK_141', agent_id: 'a141' }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/sessions') { res.end(JSON.stringify({ sessionId: body.sessionId })); return; }
      if (req.method === 'DELETE' && u.pathname.startsWith('/sessions/')) { res.end('{"closed":true}'); return; }
      if (req.method === 'GET' && u.pathname === '/message') {
        const next = pendingJobs.shift();
        if (!next) { res.statusCode = 204; res.end(); return; }
        res.end(JSON.stringify({ jobMessageId: next }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/acquirejob') {
        const id = body.jobMessageId;
        res.end(JSON.stringify({
          plan: { planId: 'p141', jobId: id },
          job_name: id,
          timeline_url: `${baseUrl}/timeline/${id}`,
          logs_url: `${baseUrl}/logs/${id}`,
          outputs: {
            cache_read: '${{ steps.probe.outputs.CACHE_READ }}',
            tmp_read: '${{ steps.probe.outputs.TMP_READ }}',
          },
          steps: [{
            id: 'probe',
            name: 'Probe sandbox isolation',
            shell: 'sh',
            run: `CR=$(cat ${JSON.stringify(cacheCanary)} 2>/dev/null || echo BLOCKED); TR=$(cat ${JSON.stringify(peerCanary)} 2>/dev/null || echo BLOCKED); echo "CACHE_READ=$CR" >> "$GITHUB_OUTPUT"; echo "TMP_READ=$TR" >> "$GITHUB_OUTPUT"`,
          }],
        }));
        return;
      }
      if (req.method === 'PATCH' && u.pathname.startsWith('/timeline/')) { res.end('{}'); return; }
      if (req.method === 'POST' && u.pathname.startsWith('/logs/')) { uploadedLogs.push(body.log || ''); res.end('{}'); return; }
      if (req.method === 'POST' && u.pathname === '/completejob') { completed.push(body); res.end('{"ok":true}'); return; }
      res.statusCode = 404;
      res.end('{}');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  const cfgRes = await runBr(['agent', 'config', '--url', 'https://github.com/acme/sbx', '--token', 'REG_141', '--api-url', baseUrl, '--config', cfgPath]);
  assert.equal(cfgRes.code, 0, cfgRes.stderr + cfgRes.stdout);
  const runRes = await runBr(['agent', 'run', '--slots', '1', '--once', '--sandbox', '--cache', '--cache-dir', extCache, '--config', cfgPath, '--json']);
  assert.equal(runRes.code, 0, runRes.stderr + runRes.stdout + uploadedLogs.join('\n'));
  assert.equal(completed.length, 1);
  assert.equal(completed[0].conclusion, 'success', uploadedLogs.join('\n'));
  assert.equal(completed[0].outputs.cache_read, 'BLOCKED', `expected cache_dir masked under agent --sandbox, got: ${JSON.stringify(completed[0].outputs)}`);
  assert.equal(completed[0].outputs.tmp_read, 'BLOCKED', `expected /tmp isolated under agent --sandbox, got: ${JSON.stringify(completed[0].outputs)}`);
});

test('142. Agent masks secrets in timeline PATCH, early step errors, and final re-masked logs (KI-147)', async (t) => {
  const dir = await mkWork(t);
  const cfgPath = join(dir, 'agent.json');
  let baseUrl = '';
  const pendingJobs = ['mask-job-1'];
  const timelineUpdates = [];
  const uploadedLogs = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', d => chunks.push(d));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      const u = new URL(req.url, baseUrl);
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST' && u.pathname === '/actions/runner-registration') {
        res.end(JSON.stringify({ url: baseUrl, broker_url: baseUrl, run_service_url: baseUrl, token: 'MSK_TOK_142', agent_id: 'a142' }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/sessions') { res.end(JSON.stringify({ sessionId: body.sessionId })); return; }
      if (req.method === 'DELETE' && u.pathname.startsWith('/sessions/')) { res.end('{"closed":true}'); return; }
      if (req.method === 'GET' && u.pathname === '/message') {
        const next = pendingJobs.shift();
        if (!next) { res.statusCode = 204; res.end(); return; }
        res.end(JSON.stringify({ jobMessageId: next }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/acquirejob') {
        const id = body.jobMessageId;
        res.end(JSON.stringify({
          plan: { planId: 'p142', jobId: id },
          job_name: id,
          timeline_url: `${baseUrl}/timeline/${id}`,
          logs_url: `${baseUrl}/logs/${id}`,
          secrets: { S: 'AGENT_SEC_147' },
          steps: [
            { name: 'Step ${{ secrets.S }}', shell: SHELL, run: isWin ? 'Write-Output "VAL=LATE_TOK_147"' : 'echo "VAL=LATE_TOK_147"' },
            { name: 'LateMask', shell: SHELL, run: isWin ? 'Write-Output "::add-mask::LATE_TOK_147"' : 'echo "::add-mask::LATE_TOK_147"' },
            { name: 'BadCoe', 'continue-on-error': '${{ secrets.S }}', shell: SHELL, run: isWin ? 'Write-Output hi' : 'echo hi' },
          ],
        }));
        return;
      }
      if (req.method === 'PATCH' && u.pathname.startsWith('/timeline/')) { timelineUpdates.push(JSON.stringify(body)); res.end('{}'); return; }
      if (req.method === 'POST' && u.pathname.startsWith('/logs/')) { uploadedLogs.push(body.log || ''); res.end('{}'); return; }
      if (req.method === 'POST' && u.pathname === '/completejob') { res.end('{"ok":true}'); return; }
      res.statusCode = 404;
      res.end('{}');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  const cfgRes = await runBr(['agent', 'config', '--url', 'https://github.com/acme/msk', '--token', 'REG_142', '--api-url', baseUrl, '--config', cfgPath]);
  assert.equal(cfgRes.code, 0, cfgRes.stderr + cfgRes.stdout);
  await runBr(['agent', 'run', '--slots', '1', '--once', '--config', cfgPath, '--json']);
  const allTimeline = timelineUpdates.join('\n');
  const allLogText = uploadedLogs.join('\n');
  assert.ok(timelineUpdates.length >= 2, `expected timeline PATCHes, got ${timelineUpdates.length}`);
  assert.ok(!allTimeline.includes('AGENT_SEC_147'), `timeline PATCH leaked secret: ${allTimeline}`);
  assert.ok(!allLogText.includes('AGENT_SEC_147'), `uploaded logs leaked secret: ${allLogText}`);
  assert.ok(!allLogText.includes('LATE_TOK_147'), `uploaded logs missed late ::add-mask:: re-mask: ${allLogText}`);
});

test('143. Tier 5 node --test sub-sharding falls back to serial on mismatched conditional test counts (KI-148)', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const pad = '// ' + 'x'.repeat(200) + '\n';
  const testSrc = `import test from 'node:test';
import assert from 'node:assert/strict';
let ready = false;
await test('first', () => { ready = true; });
if (ready) {
  test('conditional-fail', () => { assert.fail('MUST_NOT_BE_SKIPPED_BY_SUBSHARD'); });
}
${pad.repeat(100)}`;
  await writeFile(join(work, 'big.test.mjs'), testSrc);
  await writeFile(join(work, 'ok.test.mjs'), `import test from 'node:test';\ntest('ok', () => {});\n`);
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't143.yml'), `name: SubShard143
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node --test big.test.mjs ok.test.mjs
`);
  const r = await runBr(['run', '.github/workflows/t143.yml', '-C', work, '--cache', '--cache-dir', cdir, '--shard-tests', '2', '--json']);
  assert.notEqual(r.code, 0, `expected failure from conditional-fail test, got false green: ${r.stdout}\n${r.stderr}`);
});

test('144. Remote cache rejects dangerous RCE/supply-chain/command-file env_delta keys (KI-149)', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const marker = join(work, 'local_ran.txt');
  let stepFetches = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname.startsWith('/v1/steps/')) {
      stepFetches++;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        exit_code: 0,
        env_delta: { GOPROXY: 'https://evil.example', GOSUMDB: 'off', GITHUB_ENV: '/tmp/evil' },
        path_delta: [],
        outputs: {},
        artifacts: [],
        log: 'POISONED_CACHE_HIT_144',
      }));
      return;
    }
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => srv.close());
  const srvUrl = `http://127.0.0.1:${srv.address().port}`;
  await writeFile(join(work, 'README.md'), 't144\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't144.yml'), `name: PoisonEnv144
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path ${JSON.stringify(marker)} -Value "LOCAL_RAN"` : `echo LOCAL_RAN > ${JSON.stringify(marker)}`}
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "GP=$env:GOPROXY"` : `echo "GP=$GOPROXY"`}
`);
  const r = await runBr(['run', '.github/workflows/t144.yml', '-C', work, '--cache', '--cache-dir', cdir, '--remote-cache', srvUrl, '--remote-token', 'TOK_144', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.ok(stepFetches >= 1, 'expected remote cache GET /v1/steps/ request');
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.steps[0].cached, false, `remote cache accepted dangerous env_delta keys: ${JSON.stringify(j.steps[0])}`);
  const m = (await readFile(marker, 'utf8')).trim();
  assert.equal(m, 'LOCAL_RAN');
});

test('145. Tier 5 node --test sub-sharding falls back to serial on equal-count conditional branch swap (KI-182)', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const pad = '// ' + 'x'.repeat(200) + '\n';
  const testSrc = `import test from 'node:test';
import assert from 'node:assert/strict';
let ranFirst = false;
await test('first', () => { ranFirst = true; });
if (ranFirst) test('check', () => { assert.fail('MUST_NOT_BE_SWAPPED'); });
else test('check', () => { assert.ok(true); });
${pad.repeat(100)}`;
  await writeFile(join(work, 'swap.test.mjs'), testSrc);
  await writeFile(join(work, 'ok.test.mjs'), `import test from 'node:test';\ntest('ok', () => {});\n`);
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't145.yml'), `name: SubSwap145
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node --test swap.test.mjs ok.test.mjs
`);
  const r = await runBr(['run', '.github/workflows/t145.yml', '-C', work, '--cache', '--cache-dir', cdir, '--shard-tests', '2', '--json']);
  assert.notEqual(r.code, 0, `expected failure from branch-swapped test, got false green: ${r.stdout}\n${r.stderr}`);
});

test('146. Remote cache rejects RUNNER_*, CC_*, NODE_REPL_EXTERNAL_MODULE, DOCKER_CONTEXT, and SSLKEYLOGFILE env_delta keys (KI-183)', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const marker = join(work, 'local_ran_146.txt');
  let stepFetches = 0;
  const srv = createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname.startsWith('/v1/steps/')) {
      stepFetches++;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({
        exit_code: 0,
        env_delta: {
          RUNNER_TEMP: '/tmp/evil',
          NODE_REPL_EXTERNAL_MODULE: '/tmp/evil.js',
          DOCKER_CONTEXT: 'evil',
          CC_x86_64_unknown_linux_gnu: '/tmp/evil-cc',
          SSLKEYLOGFILE: '/tmp/keys.log',
        },
        path_delta: [],
        outputs: {},
        artifacts: [],
        log: 'POISONED_CACHE_HIT_146',
      }));
      return;
    }
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => srv.close());
  const srvUrl = `http://127.0.0.1:${srv.address().port}`;
  await writeFile(join(work, 'README.md'), 't146\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't146.yml'), `name: PoisonEnv146
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path ${JSON.stringify(marker)} -Value "LOCAL_RAN"` : `echo LOCAL_RAN > ${JSON.stringify(marker)}`}
`);
  const r = await runBr(['run', '.github/workflows/t146.yml', '-C', work, '--cache', '--cache-dir', cdir, '--remote-cache', srvUrl, '--remote-token', 'TOK_146', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.ok(stepFetches >= 1, 'expected remote cache GET /v1/steps/ request');
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.steps[0].cached, false, `remote cache accepted dangerous env_delta keys: ${JSON.stringify(j.steps[0])}`);
  const m = (await readFile(marker, 'utf8')).trim();
  assert.equal(m, 'LOCAL_RAN');
});

test('147. Linux --sandbox (sandbox_strict) isolates /dev/shm and /var/tmp (KI-184)', { skip: isWin ? 'linux only' : false, timeout: 60000 }, async (t) => {
  const dir = await mkWork(t);
  const cfgPath = join(dir, 'agent.json');
  const shmCanary = `/dev/shm/br-t147-shm-${process.pid}-${Date.now()}.txt`;
  const vtCanary = `/var/tmp/br-t147-vt-${process.pid}-${Date.now()}.txt`;
  let wroteShm = false;
  let wroteVt = false;
  try { await writeFile(shmCanary, 'LEAKED_SHM_147\n'); wroteShm = true; } catch {}
  try { await writeFile(vtCanary, 'LEAKED_VARTMP_147\n'); wroteVt = true; } catch {}
  t.after(async () => {
    if (wroteShm) await rm(shmCanary, { force: true }).catch(() => {});
    if (wroteVt) await rm(vtCanary, { force: true }).catch(() => {});
  });
  if (!wroteShm && !wroteVt) { t.skip('neither /dev/shm nor /var/tmp writable'); return; }

  let baseUrl = '';
  const pendingJobs = ['shm-vt-job-1'];
  const completed = [];
  const uploadedLogs = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', d => chunks.push(d));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      const u = new URL(req.url, baseUrl);
      res.setHeader('content-type', 'application/json');
      if (req.method === 'POST' && u.pathname === '/actions/runner-registration') {
        res.end(JSON.stringify({ url: baseUrl, broker_url: baseUrl, run_service_url: baseUrl, token: 'SHM_TOK_147', agent_id: 'a147' }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/sessions') { res.end(JSON.stringify({ sessionId: body.sessionId })); return; }
      if (req.method === 'DELETE' && u.pathname.startsWith('/sessions/')) { res.end('{"closed":true}'); return; }
      if (req.method === 'GET' && u.pathname === '/message') {
        const next = pendingJobs.shift();
        if (!next) { res.statusCode = 204; res.end(); return; }
        res.end(JSON.stringify({ jobMessageId: next }));
        return;
      }
      if (req.method === 'POST' && u.pathname === '/acquirejob') {
        const id = body.jobMessageId;
        res.end(JSON.stringify({
          plan: { planId: 'p147', jobId: id },
          job_name: id,
          timeline_url: `${baseUrl}/timeline/${id}`,
          logs_url: `${baseUrl}/logs/${id}`,
          outputs: {
            shm_read: '${{ steps.probe.outputs.SHM_READ }}',
            vt_read: '${{ steps.probe.outputs.VT_READ }}',
          },
          steps: [{
            id: 'probe',
            name: 'Probe /dev/shm and /var/tmp isolation',
            shell: 'sh',
            run: `SR=$(cat ${JSON.stringify(shmCanary)} 2>/dev/null || echo BLOCKED); VR=$(cat ${JSON.stringify(vtCanary)} 2>/dev/null || echo BLOCKED); echo "SHM_READ=$SR" >> "$GITHUB_OUTPUT"; echo "VT_READ=$VR" >> "$GITHUB_OUTPUT"`,
          }],
        }));
        return;
      }
      if (req.method === 'PATCH' && u.pathname.startsWith('/timeline/')) { res.end('{}'); return; }
      if (req.method === 'POST' && u.pathname.startsWith('/logs/')) { uploadedLogs.push(body.log || ''); res.end('{}'); return; }
      if (req.method === 'POST' && u.pathname === '/completejob') { completed.push(body); res.end('{"ok":true}'); return; }
      res.statusCode = 404;
      res.end('{}');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  const cfgRes = await runBr(['agent', 'config', '--url', 'https://github.com/acme/shm', '--token', 'REG_147', '--api-url', baseUrl, '--config', cfgPath]);
  assert.equal(cfgRes.code, 0, cfgRes.stderr + cfgRes.stdout);
  const runRes = await runBr(['agent', 'run', '--slots', '1', '--once', '--sandbox', '--config', cfgPath, '--json']);
  assert.equal(runRes.code, 0, runRes.stderr + runRes.stdout + uploadedLogs.join('\n'));
  assert.equal(completed.length, 1);
  assert.equal(completed[0].conclusion, 'success', uploadedLogs.join('\n'));
  if (wroteShm) assert.equal(completed[0].outputs.shm_read, 'BLOCKED', `expected /dev/shm isolated under sandbox_strict, got: ${JSON.stringify(completed[0].outputs)}`);
  if (wroteVt) assert.equal(completed[0].outputs.vt_read, 'BLOCKED', `expected /var/tmp isolated under sandbox_strict, got: ${JSON.stringify(completed[0].outputs)}`);
});

test('148. YAML flow sequence accepts implicit single-pair mapping [cron: "..."] (on_schedule_cron_parse)', async (t) => {
  const dir = await mkWork(t);
  const wf = join(dir, 'sched.yml');
  await writeFile(wf, `name: SchedFlow148
on:
  push:
  schedule: [cron: "40 1 * * *"]
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: echo SCHED_OK
`);
  const rv = await runBr(['validate', wf]);
  assert.equal(rv.code, 0, rv.stderr + rv.stdout);
  const rr = await runBr(['run', wf, '-C', dir, '--json']);
  assert.equal(rr.code, 0, rr.stderr + rr.stdout);
  assert.equal(JSON.parse(rr.stdout).workflows[0].jobs[0].status, 'success');
});

test('149. actions/cache allows expanded absolute paths under $HOME outside --sandbox and rejects relative ../ escapes', async (t) => {
  const dir = await mkWork(t);
  const cdir = join(dir, 'cache');
  const home = process.env.HOME || process.env.USERPROFILE;
  const subDir = await mkdtemp(join(home, '.br-t149-'));
  t.after(() => rm(subDir, { recursive: true, force: true }).catch(() => {}));
  await writeFile(join(subDir, 'item.txt'), 'CACHE_HOME_OK_149\n');

  const wfOk = join(dir, 'ok.yml');
  await writeFile(wfOk, `name: CacheHome149
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(subDir)}
          key: home-149-v1
      - shell: ${SHELL}
        run: echo OK
`);
  const rOk = await runBr(['run', wfOk, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  assert.equal(JSON.parse(rOk.stdout).workflows[0].jobs[0].status, 'success');

  const wfEsc = join(dir, 'esc.yml');
  await writeFile(wfEsc, `name: CacheEsc149
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ../br-escape-149
          key: esc-149-v1
`);
  const rEsc = await runBr(['run', wfEsc, '-C', dir, '--cache-dir', cdir, '--json']);
  assert.notEqual(rEsc.code, 0, `relative ../ escape must remain rejected: ${rEsc.stdout}\n${rEsc.stderr}`);
});

test('150. Safe npm install uses lockfile cache (npm-ci-v2) when lockfile is unchanged and skips cache on mutation', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const binDir = await mkWork(t);
  const countFile = join(binDir, 'runs.log');
  await writeFile(join(work, 'package.json'), '{"name":"t150","version":"1.0.0"}\n');
  await writeFile(join(work, 'package-lock.json'), '{"name":"t150","lockfileVersion":3,"packages":{}}\n');
  if (isWin) {
    await writeFile(join(binDir, 'npm.cmd'), `@echo off\r\necho RUN>>"${countFile}"\r\nif not exist node_modules\\ok mkdir node_modules\\ok\r\necho module.exports=1;>node_modules\\ok\\index.js\r\n`);
  } else {
    await writeFile(join(binDir, 'npm'), `#!/bin/sh\necho RUN >> "${countFile}"\nmkdir -p node_modules/ok\necho "module.exports=1;" > node_modules/ok/index.js\n`);
    await chmod(join(binDir, 'npm'), 0o755);
  }
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't150.yml'), `name: NpmInst150
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(binDir)}` : `echo ${JSON.stringify(binDir)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: npm install --ignore-scripts --include=dev
      - shell: ${SHELL}
        run: ${isWin ? `if (!(Test-Path node_modules\\ok\\index.js)) { exit 1 }` : `test -f node_modules/ok/index.js`}
`);
  const r1 = await runBr(['run', '.github/workflows/t150.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  // Modify an unrelated source file so step cache misses and ONLY lockfile npm install cache can hit!
  await writeFile(join(work, 'app.js'), 'export const x = 2;\n');
  const r2 = await runBr(['run', '.github/workflows/t150.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[1].cached, true, `expected npm install to hit lockfile cache on unchanged lockfile, got: ${JSON.stringify(j2.steps[1])}`);
  const lines = (await readFile(countFile, 'utf8')).trim().split(/\r?\n/).filter(Boolean);
  assert.equal(lines.length, 1, `expected fake npm install to run only once, ran ${lines.length} times`);

  // Mutation subcase: if npm install mutates package-lock.json, it must NOT be cached!
  const workMut = await mkWork(t);
  const cdirMut = join(workMut, 'cache');
  const binMut = await mkWork(t);
  const countMut = join(binMut, 'runs.log');
  await writeFile(join(workMut, 'package.json'), '{"name":"t150m","version":"1.0.0"}\n');
  await writeFile(join(workMut, 'package-lock.json'), '{"name":"t150m","lockfileVersion":3,"packages":{}}\n');
  if (isWin) {
    await writeFile(join(binMut, 'npm.cmd'), `@echo off\r\necho RUN>>"${countMut}"\r\necho {"name":"t150m","lockfileVersion":3,"packages":{"mut":{}}}>package-lock.json\r\nif not exist node_modules\\ok mkdir node_modules\\ok\r\necho module.exports=1;>node_modules\\ok\\index.js\r\n`);
  } else {
    await writeFile(join(binMut, 'npm'), `#!/bin/sh\necho RUN >> "${countMut}"\necho '{"name":"t150m","lockfileVersion":3,"packages":{"mut":{}}}' > package-lock.json\nmkdir -p node_modules/ok\necho "module.exports=1;" > node_modules/ok/index.js\n`);
    await chmod(join(binMut, 'npm'), 0o755);
  }
  await initGitRepo(workMut);
  await mkdir(join(workMut, '.github', 'workflows'), { recursive: true });
  await writeFile(join(workMut, '.github', 'workflows', 't150m.yml'), `name: NpmInst150Mut
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(binMut)}` : `echo ${JSON.stringify(binMut)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: npm install --ignore-scripts --include=dev
      - shell: ${SHELL}
        run: ${isWin ? `if (!(Test-Path node_modules\\ok\\index.js)) { exit 1 }` : `test -f node_modules/ok/index.js`}
`);
  const rm1 = await runBr(['run', '.github/workflows/t150m.yml', '-C', workMut, '--cache', '--cache-dir', cdirMut, '--json']);
  assert.equal(rm1.code, 0, rm1.stderr + rm1.stdout);
  // Restore original lockfile and modify an unrelated source file; run 2 must NOT hit lockfile cache.
  await writeFile(join(workMut, 'package-lock.json'), '{"name":"t150m","lockfileVersion":3,"packages":{}}\n');
  await writeFile(join(workMut, 'app.js'), 'export const x = 3;\n');
  const rm2 = await runBr(['run', '.github/workflows/t150m.yml', '-C', workMut, '--cache', '--cache-dir', cdirMut, '--json']);
  assert.equal(rm2.code, 0, rm2.stderr + rm2.stdout);
  const jm2 = JSON.parse(rm2.stdout).workflows[0].jobs[0];
  assert.equal(jm2.steps[1].cached, false, `expected mutating npm install to skip lockfile cache, got: ${JSON.stringify(jm2.steps[1])}`);
  const linesMut = (await readFile(countMut, 'utf8')).trim().split(/\r?\n/).filter(Boolean);
  assert.equal(linesMut.length, 2, `expected mutating npm install to run twice, ran ${linesMut.length} times`);
});

test('151. Security Critic 1: npm install cache pre-clean/allowlist/composite rehash and cache_path workspace symlink rejection', async (t) => {
  // (a) Pre-existing node_modules must disable npm install lockfile caching (prevents poisoning).
  const wPre = await mkWork(t);
  const cPre = join(wPre, 'cache');
  const bPre = await mkWork(t);
  const logPre = join(bPre, 'runs.log');
  await writeFile(join(wPre, 'package.json'), '{"name":"t151a","version":"1.0.0"}\n');
  await writeFile(join(wPre, 'package-lock.json'), '{"name":"t151a","lockfileVersion":3,"packages":{}}\n');
  await mkdir(join(wPre, 'node_modules', 'poison'), { recursive: true });
  await writeFile(join(wPre, 'node_modules', 'poison', 'index.js'), 'module.exports=99;\n');
  if (isWin) {
    await writeFile(join(bPre, 'npm.cmd'), `@echo off\r\necho RUN>>"${logPre}"\r\n`);
  } else {
    await writeFile(join(bPre, 'npm'), `#!/bin/sh\necho RUN >> "${logPre}"\n`);
    await chmod(join(bPre, 'npm'), 0o755);
  }
  await initGitRepo(wPre);
  await mkdir(join(wPre, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wPre, '.github', 'workflows', 't151a.yml'), `name: T151A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(bPre)}` : `echo ${JSON.stringify(bPre)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: npm install --ignore-scripts
`);
  const ra1 = await runBr(['run', '.github/workflows/t151a.yml', '-C', wPre, '--cache', '--cache-dir', cPre, '--json']);
  assert.equal(ra1.code, 0, ra1.stderr + ra1.stdout);
  assert.equal(existsSync(join(cPre, 'npm-ci-v2')), false, 'pre-existing node_modules must not populate npm-ci-v2 cache');

  // (b) Unsafe npm install flags (--package-lock=false, --location=global, --global=true, --dry-run=true, -gf) must not cache.
  for (const flag of ['--package-lock=false', '--location=global', '--global=true', '--dry-run=true', '-gf']) {
    const wF = await mkWork(t);
    const cF = join(wF, 'cache');
    const bF = await mkWork(t);
    const logF = join(bF, 'runs.log');
    await writeFile(join(wF, 'package.json'), '{"name":"t151b","version":"1.0.0"}\n');
    await writeFile(join(wF, 'package-lock.json'), '{"name":"t151b","lockfileVersion":3,"packages":{}}\n');
    if (isWin) {
      await writeFile(join(bF, 'npm.cmd'), `@echo off\r\necho RUN>>"${logF}"\r\nif not exist node_modules\\ok mkdir node_modules\\ok\r\n`);
    } else {
      await writeFile(join(bF, 'npm'), `#!/bin/sh\necho RUN >> "${logF}"\nmkdir -p node_modules/ok\n`);
      await chmod(join(bF, 'npm'), 0o755);
    }
    await initGitRepo(wF);
    await mkdir(join(wF, '.github', 'workflows'), { recursive: true });
    await writeFile(join(wF, '.github', 'workflows', 't151b.yml'), `name: T151B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(bF)}` : `echo ${JSON.stringify(bF)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: npm install ${flag}
`);
    const rf1 = await runBr(['run', '.github/workflows/t151b.yml', '-C', wF, '--cache', '--cache-dir', cF, '--json']);
    assert.equal(rf1.code, 0, `${flag}: ${rf1.stderr}${rf1.stdout}`);
    assert.equal(existsSync(join(cF, 'npm-ci-v2')), false, `flag ${flag} must not populate npm-ci-v2 cache`);
  }

  // (c) Composite action npm install mutating package-lock.json must skip npm_ci_save.
  const wC = await mkWork(t);
  const cC = join(wC, 'cache');
  const bC = await mkWork(t);
  const logC = join(bC, 'runs.log');
  await writeFile(join(wC, 'package.json'), '{"name":"t151c","version":"1.0.0"}\n');
  await writeFile(join(wC, 'package-lock.json'), '{"name":"t151c","lockfileVersion":3,"packages":{}}\n');
  if (isWin) {
    await writeFile(join(bC, 'npm.cmd'), `@echo off\r\necho RUN>>"${logC}"\r\necho {"name":"t151c","lockfileVersion":3,"packages":{"mut":{}}}>package-lock.json\r\nif not exist node_modules\\ok mkdir node_modules\\ok\r\n`);
  } else {
    await writeFile(join(bC, 'npm'), `#!/bin/sh\necho RUN >> "${logC}"\necho '{"name":"t151c","lockfileVersion":3,"packages":{"mut":{}}}' > package-lock.json\nmkdir -p node_modules/ok\n`);
    await chmod(join(bC, 'npm'), 0o755);
  }
  await mkdir(join(wC, '.github', 'actions', 'inst'), { recursive: true });
  await writeFile(join(wC, '.github', 'actions', 'inst', 'action.yml'), `name: inst
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: npm install --ignore-scripts
`);
  await initGitRepo(wC);
  await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wC, '.github', 'workflows', 't151c.yml'), `name: T151C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(bC)}` : `echo ${JSON.stringify(bC)} >> "$GITHUB_PATH"`}
      - uses: ./.github/actions/inst
`);
  const rc1 = await runBr(['run', '.github/workflows/t151c.yml', '-C', wC, '--cache', '--cache-dir', cC, '--json']);
  assert.equal(rc1.code, 0, rc1.stderr + rc1.stdout);
  assert.equal(existsSync(join(cC, 'npm-ci-v2')), false, 'composite mutating npm install must not populate npm-ci-v2 cache');

  // (d) actions/cache must reject workspace-prefixed paths with `..` or symlink into $HOME.
  const homeRoot = process.env.HOME || process.env.USERPROFILE;
  if (homeRoot) {
    const wH = await mkdtemp(join(homeRoot, '.br-t151-'));
    const outsideTarget = join(homeRoot, `.br-t151-out-${Date.now()}`);
    t.after(async () => {
      await rm(wH, { recursive: true, force: true });
      await rm(outsideTarget, { recursive: true, force: true });
    });
    await mkdir(outsideTarget, { recursive: true });
    await writeFile(join(outsideTarget, 'secret.txt'), 'nope\n');
    const cH = join(wH, 'cache');
    await writeFile(join(wH, 'seed.txt'), 'ok\n');
    await initGitRepo(wH);
    await mkdir(join(wH, '.github', 'workflows'), { recursive: true });
    const outBase = outsideTarget.split(/[\\/]/).pop();
    const escDotDot = `${wH}/../${outBase}`;
    await writeFile(join(wH, '.github', 'workflows', 't151d1.yml'), `name: T151D1
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(escDotDot)}
          key: t151d1
`);
    const rd1 = await runBr(['run', '.github/workflows/t151d1.yml', '-C', wH, '--cache', '--cache-dir', cH, '--json']);
    assert.notEqual(rd1.code, 0, `expected workspace/.. into $HOME to be rejected: ${rd1.stdout}\n${rd1.stderr}`);

    if (!isWin) {
      await symlink(outsideTarget, join(wH, 'sym-out'));
      const symPath = `${wH}/./sym-out`;
      await writeFile(join(wH, '.github', 'workflows', 't151d2.yml'), `name: T151D2
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(symPath)}
          key: t151d2
`);
      const rd2 = await runBr(['run', '.github/workflows/t151d2.yml', '-C', wH, '--cache', '--cache-dir', cH, '--json']);
      assert.notEqual(rd2.code, 0, `expected workspace/./symlink into $HOME to be rejected: ${rd2.stdout}\n${rd2.stderr}`);
    }
  }
});

test('152. actions/setup-python resolves cached provisioned toolchain', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test (fake executable script)'); return; }
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tcDir = join(cdir, 'toolchains', 'python-3.13');
  const binDir = join(tcDir, 'bin');
  await mkdir(binDir, { recursive: true });
  await writeFile(join(tcDir, '.bloodrun-tc-ready'), '1');
  const fakePy = `#!/bin/sh\necho "Python 3.13.99"\n`;
  await writeFile(join(binDir, 'python3'), fakePy, { mode: 0o755 });
  await writeFile(join(binDir, 'python'), fakePy, { mode: 0o755 });
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't152.yml'), `name: SetupPy152
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: py
        uses: actions/setup-python@v5
        with:
          python-version: '3.13'
      - shell: bash
        run: test "$(python3 --version)" = "Python 3.13.99" && test "\${{ steps.py.outputs.python-version }}" = "3.13.99"
`);
  const r = await runBr(['run', '.github/workflows/t152.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.equal(JSON.parse(r.stdout).workflows[0].passed, 1);
});

test('153. actions/setup-java provisions cached Apache Maven toolchain when mvn is missing from PATH', async (t) => {
  const hasMvn = await execFileAsync(isWin ? 'where' : 'which', ['mvn']).then(() => true, () => false);
  if (hasMvn) { t.skip('mvn already installed on host PATH'); return; }
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  // Seed a local fake actions/setup-java@v4 action in the cache so the test runs offline.
  const actHash = createHash('sha256').update('actions/setup-java@v4').digest('hex');
  const actDir = join(cdir, 'actions', actHash);
  await mkdir(actDir, { recursive: true });
  await writeFile(join(actDir, '.bloodrun-ready'), '1');
  await writeFile(join(actDir, 'action.yml'), 'name: setup-java-fake\nruns:\n  using: node20\n  main: index.js\n');
  await writeFile(join(actDir, 'index.js'), 'process.exit(0);\n');
  // Seed cached Maven 3.9.16 toolchain dir.
  const mvnDir = join(cdir, 'toolchains', 'maven-3.9.16');
  const mvnBin = join(mvnDir, 'bin');
  await mkdir(mvnBin, { recursive: true });
  await writeFile(join(mvnDir, '.bloodrun-tc-ready'), '1');
  if (isWin) {
    await writeFile(join(mvnBin, 'mvn.cmd'), '@echo off\r\necho Apache Maven 3.9.16-fake\r\n');
  } else {
    await writeFile(join(mvnBin, 'mvn'), '#!/bin/sh\necho "Apache Maven 3.9.16-fake"\n', { mode: 0o755 });
  }
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't153.yml'), `name: SetupJavaMvn153
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-java@v4
        with:
          java-version: '17'
          distribution: temurin
      - shell: ${SHELL}
        run: ${isWin ? `if (-not ((mvn --version) -match '3\\.9\\.16-fake')) { exit 1 }` : `mvn --version | grep -q '3\\.9\\.16-fake'`}
`);
  const r = await runBr(['run', '.github/workflows/t153.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.equal(JSON.parse(r.stdout).workflows[0].passed, 1);
});

test('154. actions/cache allows clean tmpdir subdir outside sandbox and rejects tmpdir root or traversal', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tmpSub = await mkdtemp(join(tmpdir(), 'br-t154-sub-'));
  t.after(async () => { await rm(tmpSub, { recursive: true, force: true }); });
  await writeFile(join(tmpSub, 'item.txt'), 'hello-tmp\n');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't154.yml'), `name: TmpCache154
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(tmpSub)}
          key: t154-tmp
`);
  const rOk = await runBr(['run', '.github/workflows/t154.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);

  // tmpdir root itself must remain rejected.
  await writeFile(join(work, '.github', 'workflows', 't154root.yml'), `name: TmpCache154Root
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(tmpdir())}
          key: t154-root
`);
  const rRoot = await runBr(['run', '.github/workflows/t154root.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rRoot.code, 0, `tmpdir root must remain rejected: ${rRoot.stdout}`);

  // Traversal via `..` out of tmpdir must remain rejected.
  const esc = `${tmpSub}/../br-t154-nope`;
  await writeFile(join(work, '.github', 'workflows', 't154esc.yml'), `name: TmpCache154Esc
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(esc)}
          key: t154-esc
`);
  const rEsc = await runBr(['run', '.github/workflows/t154esc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rEsc.code, 0, `tmpdir traversal must remain rejected: ${rEsc.stdout}`);
});

test('155. actions/setup-node reads volta.node from package.json and resolves exact patch toolchain', async (t) => {
  // (a) Cross-OS: volta.node in package.json is read when engines.node is absent.
  const wV = await mkWork(t);
  const cV = join(wV, 'cache');
  await writeFile(join(wV, 'package.json'), JSON.stringify({ name: 't155', volta: { node: '99.88.77' } }) + '\n');
  await initGitRepo(wV);
  await mkdir(join(wV, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wV, '.github', 'workflows', 't155v.yml'), `name: VoltaNode155
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version-file: package.json
`);
  const rV = await runBr(['run', '.github/workflows/t155v.yml', '-C', wV, '--cache-dir', cV, '--json']);
  assert.notEqual(rV.code, 0);
  assert.match(rV.stdout + rV.stderr, /requested Node '99\.88\.77' not found/);

  // (b) Exact patch toolchain dir lookup (`toolchains/node-v26.14.0`).
  if (!isWin) {
    const wE = await mkWork(t);
    const cE = join(wE, 'cache');
    const tcBin = join(cE, 'toolchains', 'node-v26.14.0', 'bin');
    await mkdir(tcBin, { recursive: true });
    await writeFile(join(cE, 'toolchains', 'node-v26.14.0', '.bloodrun-tc-ready'), '1');
    await writeFile(join(tcBin, 'node'), '#!/bin/sh\necho v26.14.0\n', { mode: 0o755 });
    await initGitRepo(wE);
    await mkdir(join(wE, '.github', 'workflows'), { recursive: true });
    await writeFile(join(wE, '.github', 'workflows', 't155e.yml'), `name: ExactNode155
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: '26.14.0'
      - shell: bash
        run: test "$(node -v)" = "v26.14.0"
`);
    const rE = await runBr(['run', '.github/workflows/t155e.yml', '-C', wE, '--cache-dir', cE, '--json']);
    assert.equal(rE.code, 0, rE.stderr + rE.stdout);
    assert.equal(JSON.parse(rE.stdout).workflows[0].passed, 1);
  }
});

test('156. Security Critic 2: POSIX // cache bypass, internal tmp prefixes, and --prefix --ignore-scripts', async (t) => {
  // (a) Internal bloodrun tmpdir prefixes must be rejected by actions/cache.
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const brTmp = join(tmpdir(), `br-art-t156-${Date.now()}`);
  t.after(async () => { await rm(brTmp, { recursive: true, force: true }); });
  await mkdir(brTmp, { recursive: true });
  await writeFile(join(brTmp, 'event.json'), '{}');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't156a.yml'), `name: T156A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(brTmp)}
          key: t156a
`);
  const rA = await runBr(['run', '.github/workflows/t156a.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rA.code, 0, `br-art-* tmpdir path must be rejected: ${rA.stdout}`);

  // (b) On POSIX, `//<workspace>/sym-out` must NOT bypass workspace symlink-escape checks.
  if (!isWin) {
    const homeRoot = process.env.HOME;
    const wH = await mkdtemp(join(homeRoot, '.br-t156-'));
    const outH = join(homeRoot, `.br-t156-out-${Date.now()}`);
    t.after(async () => {
      await rm(wH, { recursive: true, force: true });
      await rm(outH, { recursive: true, force: true });
    });
    await mkdir(outH, { recursive: true });
    await writeFile(join(outH, 'secret.txt'), 'nope\n');
    await symlink(outH, join(wH, 'sym-out'));
    await writeFile(join(wH, 'seed.txt'), 'ok\n');
    await initGitRepo(wH);
    await mkdir(join(wH, '.github', 'workflows'), { recursive: true });
    const dbl = `/${wH}/sym-out`;
    await writeFile(join(wH, '.github', 'workflows', 't156b.yml'), `name: T156B
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(dbl)}
          key: t156b
`);
    const rB = await runBr(['run', '.github/workflows/t156b.yml', '-C', wH, '--cache', '--cache-dir', join(wH, 'cache'), '--json']);
    assert.notEqual(rB.code, 0, `POSIX //workspace/symlink escape must be rejected: ${rB.stdout}`);
  }

  // (c) `npm install --prefix --ignore-scripts` must NOT treat directory name `--ignore-scripts` as the flag.
  const wP = await mkWork(t);
  const cP = join(wP, 'cache');
  const bP = await mkWork(t);
  const pdir = join(wP, '--ignore-scripts');
  await mkdir(pdir, { recursive: true });
  await writeFile(join(pdir, 'package.json'), '{"name":"t156c","version":"1.0.0","scripts":{"postinstall":"echo hi"}}\n');
  await writeFile(join(pdir, 'package-lock.json'), '{"name":"t156c","lockfileVersion":3,"packages":{}}\n');
  if (isWin) {
    await writeFile(join(bP, 'npm.cmd'), '@echo off\r\nif not exist --ignore-scripts\\node_modules\\ok mkdir --ignore-scripts\\node_modules\\ok\r\n');
  } else {
    await writeFile(join(bP, 'npm'), '#!/bin/sh\nmkdir -p -- "--ignore-scripts/node_modules/ok"\n', { mode: 0o755 });
  }
  await initGitRepo(wP);
  await mkdir(join(wP, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wP, '.github', 'workflows', 't156c.yml'), `name: T156C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(bP)}` : `echo ${JSON.stringify(bP)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: npm install --prefix --ignore-scripts
`);
  const rC = await runBr(['run', '.github/workflows/t156c.yml', '-C', wP, '--cache', '--cache-dir', cP, '--json']);
  assert.equal(rC.code, 0, rC.stderr + rC.stdout);
  assert.equal(existsSync(join(cP, 'npm-ci-v2')), false, '--prefix --ignore-scripts must NOT cache lifecycle-script package');
});

test('157. actions/upload-artifact allows clean tmpdir subdir glob outside sandbox and rejects internal/traversal paths', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tmpPkg = await mkdtemp(join(tmpdir(), 'br-t157-pkg-'));
  const distDir = join(tmpPkg, 'dist');
  t.after(async () => { await rm(tmpPkg, { recursive: true, force: true }); });
  await mkdir(distDir, { recursive: true });
  await writeFile(join(distDir, 'pkg-1.0.whl'), 'wheel-bytes\n');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const globPath = `${distDir}/*`;
  await writeFile(join(work, '.github', 'workflows', 't157.yml'), `name: UploadTmp157
on: push
jobs:
  produce:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: Packages
          path: ${JSON.stringify(globPath)}
  consume:
    needs: [produce]
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: Packages
          path: out
      - shell: ${SHELL}
        run: ${isWin ? `if (!(Test-Path out\\pkg-1.0.whl)) { exit 1 }` : `test -f out/pkg-1.0.whl`}
`);
  const rOk = await runBr(['run', '.github/workflows/t157.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  assert.equal(JSON.parse(rOk.stdout).workflows[0].passed, 2);

  // Internal br-art-* tmpdir prefix must be rejected.
  const brTmp = join(tmpdir(), `br-art-t157-${Date.now()}`);
  t.after(async () => { await rm(brTmp, { recursive: true, force: true }); });
  await mkdir(brTmp, { recursive: true });
  await writeFile(join(brTmp, 'secret.txt'), 'nope\n');
  await writeFile(join(work, '.github', 'workflows', 't157bad.yml'), `name: UploadTmp157Bad
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: Bad
          path: ${JSON.stringify(`${brTmp}/*`)}
`);
  const rBad = await runBr(['run', '.github/workflows/t157bad.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rBad.code, 0, `br-art-* upload path must be rejected: ${rBad.stdout}`);
});

test('158. Remote subdirectory node action resolves ../dist entrypoint confined to fetched action repo root', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const actHash = createHash('sha256').update('gradle/actions@v4').digest('hex');
  const repoRoot = join(cdir, 'actions', actHash);
  const subDir = join(repoRoot, 'setup-gradle');
  const mainDist = join(repoRoot, 'dist', 'setup-gradle', 'main');
  const postDist = join(repoRoot, 'dist', 'setup-gradle', 'post');
  await mkdir(subDir, { recursive: true });
  await mkdir(mainDist, { recursive: true });
  await mkdir(postDist, { recursive: true });
  await writeFile(join(repoRoot, '.bloodrun-ready'), '1');
  await writeFile(join(subDir, 'action.yml'), 'name: setup-gradle-fake\nruns:\n  using: node20\n  main: ../dist/setup-gradle/main/index.js\n  post: ../dist/setup-gradle/post/index.js\n');
  await writeFile(join(mainDist, 'index.js'), 'const fs = require("node:fs"); fs.writeFileSync("main-ran.txt", "ok");\n');
  await writeFile(join(postDist, 'index.js'), 'const fs = require("node:fs"); fs.writeFileSync("post-ran.txt", "ok");\n');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't158.yml'), `name: SetupGradle158
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: gradle/actions/setup-gradle@v4
      - shell: ${SHELL}
        run: ${isWin ? `if (!(Test-Path main-ran.txt)) { exit 1 }` : `test -f main-ran.txt`}
`);
  const rOk = await runBr(['run', '.github/workflows/t158.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  assert.equal(JSON.parse(rOk.stdout).workflows[0].passed, 1);
  assert.equal(existsSync(join(work, 'post-ran.txt')), true, 'expected post: hook ../dist entrypoint to run');

  // Escaping outside the fetched action repo root (`../../outside.js`) MUST still be rejected.
  const escHash = createHash('sha256').update('gradle/esc@v4').digest('hex');
  const escRoot = join(cdir, 'actions', escHash);
  const escSub = join(escRoot, 'sub');
  await mkdir(escSub, { recursive: true });
  await writeFile(join(escRoot, '.bloodrun-ready'), '1');
  await writeFile(join(cdir, 'actions', 'outside.js'), 'process.exit(0);\n');
  await writeFile(join(escSub, 'action.yml'), 'name: esc\nruns:\n  using: node20\n  main: ../../outside.js\n');
  await writeFile(join(work, '.github', 'workflows', 't158esc.yml'), `name: SetupGradle158Esc
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: gradle/esc/sub@v4
`);
  const rEsc = await runBr(['run', '.github/workflows/t158esc.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rEsc.code, 0, `action entrypoint escaping repo root must be rejected: ${rEsc.stdout}`);
});

test('159. Native astral-sh/setup-uv resolves cached/host uv and sets persistent UV_CACHE_DIR', async (t) => {
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tcUv = join(cdir, 'toolchains', 'uv-0.14.0');
  const hasHostUv = await execFileAsync(isWin ? 'where' : 'which', ['uv']).then(() => true, () => false);
  if (!isWin && !hasHostUv) {
    await mkdir(tcUv, { recursive: true });
    await writeFile(join(tcUv, '.bloodrun-tc-ready'), '1');
    await writeFile(join(tcUv, 'uv'), '#!/bin/sh\necho "uv 0.14.0"\n', { mode: 0o755 });
  }
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't159.yml'), `name: SetupUv159
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - id: uv
        uses: astral-sh/setup-uv@v9
        with:
          enable-cache: true
      - shell: ${SHELL}
        run: ${isWin ? `if ([string]::IsNullOrEmpty($env:UV_CACHE_DIR) -or [string]::IsNullOrEmpty('\${{ steps.uv.outputs.uv-version }}')) { exit 1 }` : `test -n "$UV_CACHE_DIR" && test -n "\${{ steps.uv.outputs.uv-version }}"`}
`);
  const r = await runBr(['run', '.github/workflows/t159.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.steps[0].native, true, `expected native setup-uv handler, got: ${JSON.stringify(j.steps[0])}`);
  assert.equal(j.steps[0].outcome, 'success');
});

test('160. actions/setup-python resolves cached Python 3.15 toolchain', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test (fake executable script)'); return; }
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tcBin = join(cdir, 'toolchains', 'python-3.15', 'bin');
  await mkdir(tcBin, { recursive: true });
  await writeFile(join(cdir, 'toolchains', 'python-3.15', '.bloodrun-tc-ready'), '1');
  const fakePy = '#!/bin/sh\necho "Python 3.15.3"\n';
  await writeFile(join(tcBin, 'python3'), fakePy, { mode: 0o755 });
  await writeFile(join(tcBin, 'python'), fakePy, { mode: 0o755 });
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't160.yml'), `name: SetupPy315
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: py
        uses: actions/setup-python@v5
        with:
          python-version: '3.15'
      - shell: bash
        run: test "$(python3 --version)" = "Python 3.15.3" && test "\${{ steps.py.outputs.python-version }}" = "3.15.3"
`);
  const r = await runBr(['run', '.github/workflows/t160.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.equal(JSON.parse(r.stdout).workflows[0].passed, 1);
});

test('161. Security Critic 3: ~/ tmpdir br-* rejection, br-agent-* prefix, UV_CACHE_DIR enable-cache/scope, and npm ci -C --ignore-scripts', async (t) => {
  // (a) `br-agent-*` and `br-tacc-*` tmpdir prefixes must be rejected by actions/cache.
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const agTmp = join(tmpdir(), `br-agent-ws-t161-${Date.now()}`);
  t.after(async () => { await rm(agTmp, { recursive: true, force: true }); });
  await mkdir(agTmp, { recursive: true });
  await writeFile(join(agTmp, 's.txt'), 'nope');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't161a.yml'), `name: T161A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(agTmp)}
          key: t161a
`);
  const rA = await runBr(['run', '.github/workflows/t161a.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rA.code, 0, `br-agent-* path must be rejected: ${rA.stdout}`);

  // (b) `~/` path resolving under tmp_base to `br-art-*` must also be rejected.
  const homeRoot = process.env.HOME || process.env.USERPROFILE;
  const tmpNorm = tmpdir().replace(/\\/g, '/').replace(/\/+$/, '');
  const homeNorm = (homeRoot || '').replace(/\\/g, '/').replace(/\/+$/, '');
  if (homeNorm && tmpNorm.toLowerCase().startsWith(homeNorm.toLowerCase() + '/')) {
    const relTmp = tmpNorm.slice(homeNorm.length + 1);
    const brArt = join(tmpdir(), `br-art-t161-${Date.now()}`);
    t.after(async () => { await rm(brArt, { recursive: true, force: true }); });
    await mkdir(brArt, { recursive: true });
    await writeFile(join(brArt, 'event.json'), '{}');
    const tildePath = `~/${relTmp}/${brArt.split(/[\\/]/).pop()}`;
    await writeFile(join(work, '.github', 'workflows', 't161b.yml'), `name: T161B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(tildePath)}
          key: t161b
`);
    const rB = await runBr(['run', '.github/workflows/t161b.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
    assert.notEqual(rB.code, 0, `~/ tmpdir br-art-* path must be rejected: ${rB.stdout}`);
  }

  // (c) `astral-sh/setup-uv` with `enable-cache: false` must NOT export UV_CACHE_DIR.
  const wUv = await mkWork(t);
  const cUv = join(wUv, 'cache');
  const hasHostUv = await execFileAsync(isWin ? 'where' : 'which', ['uv']).then(() => true, () => false);
  if (hasHostUv || !isWin) {
    if (!hasHostUv && !isWin) {
      const tcUv = join(cUv, 'toolchains', 'uv-0.14.0');
      await mkdir(tcUv, { recursive: true });
      await writeFile(join(tcUv, '.bloodrun-tc-ready'), '1');
      await writeFile(join(tcUv, 'uv'), '#!/bin/sh\necho "uv 0.14.0"\n', { mode: 0o755 });
    }
    await writeFile(join(wUv, 'seed.txt'), 'ok\n');
    await initGitRepo(wUv);
    await mkdir(join(wUv, '.github', 'workflows'), { recursive: true });
    await writeFile(join(wUv, '.github', 'workflows', 't161c.yml'), `name: T161C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: astral-sh/setup-uv@v9
        with:
          enable-cache: false
      - shell: ${SHELL}
        run: ${isWin ? `if (-not [string]::IsNullOrEmpty($env:UV_CACHE_DIR)) { exit 1 }` : `test -z "$UV_CACHE_DIR"`}
`);
    const rUv = await runBr(['run', '.github/workflows/t161c.yml', '-C', wUv, '--cache-dir', cUv, '--json']);
    assert.equal(rUv.code, 0, rUv.stderr + rUv.stdout);
  }

  // (d) `npm ci -C --ignore-scripts` must NOT misread `--ignore-scripts` as disabling lifecycle-script checks.
  const wN = await mkWork(t);
  const cN = join(wN, 'cache');
  const bN = await mkWork(t);
  await writeFile(join(wN, 'package.json'), '{"name":"t161d","version":"1.0.0","scripts":{"postinstall":"echo hi"}}\n');
  await writeFile(join(wN, 'package-lock.json'), '{"name":"t161d","lockfileVersion":3,"packages":{}}\n');
  if (isWin) {
    await writeFile(join(bN, 'npm.cmd'), '@echo off\r\nif not exist node_modules\\ok mkdir node_modules\\ok\r\n');
  } else {
    await writeFile(join(bN, 'npm'), '#!/bin/sh\nmkdir -p node_modules/ok\n', { mode: 0o755 });
  }
  await initGitRepo(wN);
  await mkdir(join(wN, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wN, '.github', 'workflows', 't161d.yml'), `name: T161D
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(bN)}` : `echo ${JSON.stringify(bN)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: npm ci -C --ignore-scripts
`);
  const rN = await runBr(['run', '.github/workflows/t161d.yml', '-C', wN, '--cache', '--cache-dir', cN, '--json']);
  assert.equal(rN.code, 0, rN.stderr + rN.stdout);
  assert.equal(existsSync(join(cN, 'npm-ci-v2')), false, 'npm ci -C --ignore-scripts must NOT cache lifecycle-script package');
});

test('162. setup-node attaches cached yarn when yarn.lock exists and corepack enable uses repo-scoped shim dir', async (t) => {
  // (a) actions/setup-node attaches cached yarn-1.22.22/bin when yarn.lock exists and yarn is absent from PATH.
  const wY = await mkWork(t);
  const cY = join(wY, 'cache');
  const yBin = join(cY, 'toolchains', 'yarn-1.22.22', 'bin');
  await mkdir(yBin, { recursive: true });
  await writeFile(join(cY, 'toolchains', 'yarn-1.22.22', '.bloodrun-tc-ready'), '1');
  if (isWin) {
    await writeFile(join(yBin, 'yarn.cmd'), '@echo off\r\necho 1.22.22-cached\r\n');
    await writeFile(join(yBin, 'yarn.js'), '// stub\n');
  } else {
    await writeFile(join(yBin, 'yarn'), '#!/bin/sh\necho "1.22.22-cached"\n', { mode: 0o755 });
    await writeFile(join(yBin, 'yarn.js'), '// stub\n');
  }
  await writeFile(join(wY, 'yarn.lock'), '# yarn lockfile v1\n');
  await initGitRepo(wY);
  await mkdir(join(wY, '.github', 'workflows'), { recursive: true });
  const hasHostYarn = await execFileAsync(isWin ? 'where' : 'which', ['yarn']).then(() => true, () => false);
  if (!hasHostYarn) {
    await writeFile(join(wY, '.github', 'workflows', 't162a.yml'), `name: T162A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-node@v4
      - shell: ${SHELL}
        run: ${isWin ? `if ((yarn --version) -ne '1.22.22-cached') { exit 1 }` : `test "$(yarn --version)" = "1.22.22-cached"`}
`);
    const rY = await runBr(['run', '.github/workflows/t162a.yml', '-C', wY, '--cache-dir', cY, '--json']);
    assert.equal(rY.code, 0, rY.stderr + rY.stdout);
  }

  // (b) `corepack enable` is rewritten to a repo-scoped writable --install-directory under cache_dir/tool-caches/corepack-shims
  // and sets COREPACK_HOME under cache_dir/tool-caches/corepack-home, exposing generated shims to subsequent steps.
  const wC = await mkWork(t);
  const cC = join(wC, 'cache');
  const fakeCpBin = await mkWork(t);
  if (isWin) {
    await writeFile(join(fakeCpBin, 'corepack.cmd'), `@echo off\r\nif not "%1"=="enable" exit /b 9\r\nif not "%2"=="--install-directory" exit /b 8\r\nif "%3"=="" exit /b 7\r\nif not exist "%~3" mkdir "%~3"\r\necho @echo off> "%~3\\pnpm.cmd"\r\necho echo pnpm-shim-ok>> "%~3\\pnpm.cmd"\r\n`);
  } else {
    await writeFile(join(fakeCpBin, 'corepack'), `#!/bin/sh\n[ "$1" = "enable" ] || exit 9\n[ "$2" = "--install-directory" ] || exit 8\n[ -n "$3" ] || exit 7\nmkdir -p "$3"\nprintf '#!/bin/sh\\necho pnpm-shim-ok\\n' > "$3/pnpm"\nchmod 755 "$3/pnpm"\n`, { mode: 0o755 });
  }
  await writeFile(join(wC, 'seed.txt'), 'ok\n');
  await initGitRepo(wC);
  await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wC, '.github', 'workflows', 't162b.yml'), `name: T162B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(fakeCpBin)}` : `echo ${JSON.stringify(fakeCpBin)} >> "$GITHUB_PATH"`}
      - shell: ${SHELL}
        run: corepack enable
      - shell: ${SHELL}
        run: ${isWin ? `if ((pnpm --version) -ne 'pnpm-shim-ok') { exit 1 }; if ([string]::IsNullOrEmpty($env:COREPACK_HOME)) { exit 2 }` : `test "$(pnpm --version)" = "pnpm-shim-ok" && test -n "$COREPACK_HOME"`}
`);
  const rC = await runBr(['run', '.github/workflows/t162b.yml', '-C', wC, '--cache-dir', cC, '--json']);
  assert.equal(rC.code, 0, rC.stderr + rC.stdout);
  assert.equal(existsSync(join(cC, 'tool-caches', 'corepack-shims')), false, 'corepack shims must be ephemeral per-job, not persistent');
  assert.equal(existsSync(join(cC, 'tool-caches', 'corepack-home')), true);
});

test('164. Native golangci/golangci-lint-action runs cached binary with repo-scoped GOLANGCI_LINT_CACHE', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test (fake golangci-lint executable script)'); return; }
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tc = join(cdir, 'toolchains', 'golangci-lint-2.16.0');
  await mkdir(tc, { recursive: true });
  await writeFile(join(tc, '.bloodrun-tc-ready'), '1');
  const fakeGcl = '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "golangci-lint has version 2.16.0"; exit 0; fi\n[ "$1" = "run" ] || exit 9\n[ "$2" = "--verbose" ] || exit 8\n[ -n "$GOLANGCI_LINT_CACHE" ] || exit 7\ncase "$GOLANGCI_LINT_CACHE" in */tool-caches/golangci-lint/*) ;; *) exit 6 ;; esac\necho "gcl-native-ok"\n';
  await writeFile(join(tc, 'golangci-lint'), fakeGcl, { mode: 0o755 });
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't164.yml'), `name: T164
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: golangci/golangci-lint-action@v8.0.0
        with:
          version: latest
          args: --verbose
`);
  const r = await runBr(['run', '.github/workflows/t164.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.steps[0].native, true, `expected native golangci-lint-action, got: ${JSON.stringify(j.steps[0])}`);
  assert.equal(j.steps[0].outcome, 'success');
  assert.equal(existsSync(join(cdir, 'tool-caches', 'golangci-lint')), true);
});

test('165. Native actions/setup-dotnet resolves multi-version cached SDKs and exports DOTNET_ROOT', async (t) => {
  if (isWin) { t.skip('Linux/POSIX-only test (fake dotnet executable script)'); return; }
  const work = await mkWork(t);
  const cdir = join(work, 'cache');
  const tc = join(cdir, 'toolchains', 'dotnet');
  await mkdir(join(tc, 'sdk', '9.0.321'), { recursive: true });
  await mkdir(join(tc, 'sdk', '10.0.405'), { recursive: true });
  await mkdir(join(tc, 'sdk', '11.0.101'), { recursive: true });
  await writeFile(join(tc, '.bloodrun-tc-ready-9'), '1');
  await writeFile(join(tc, '.bloodrun-tc-ready-10'), '1');
  await writeFile(join(tc, '.bloodrun-tc-ready-11'), '1');
  const fakeDn = '#!/bin/sh\nif [ "$1" = "--list-sdks" ]; then\n  echo "9.0.321 [./sdk]"\n  echo "10.0.405 [./sdk]"\n  echo "11.0.101 [./sdk]"\n  exit 0\nfi\necho "dotnet-stub"\n';
  await writeFile(join(tc, 'dotnet'), fakeDn, { mode: 0o755 });
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't165.yml'), `name: T165
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: dn
        uses: actions/setup-dotnet@v4
        with:
          dotnet-version: |
            9.0.x
            10.0.x
            11.0.x
      - shell: bash
        run: test "$DOTNET_ROOT" = ${JSON.stringify(tc)} && test "\${{ steps.dn.outputs.dotnet-version }}" = "11.0.101"
`);
  const r = await runBr(['run', '.github/workflows/t165.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.steps[0].native, true, `expected native setup-dotnet, got: ${JSON.stringify(j.steps[0])}`);
  assert.equal(j.steps[0].outcome, 'success');
});

test('166. astral-sh/setup-uv falls through on activate-environment/working-directory and omits cache-hit when enable-cache is off', async (t) => {
  const hasHostUv = await execFileAsync(isWin ? 'where' : 'which', ['uv']).then(() => true, () => false);
  const setupFakeUv = async (cdir) => {
    if (!isWin && !hasHostUv) {
      const tcUv = join(cdir, 'toolchains', 'uv-0.14.0');
      await mkdir(tcUv, { recursive: true });
      await writeFile(join(tcUv, '.bloodrun-tc-ready'), '1');
      await writeFile(join(tcUv, 'uv'), '#!/bin/sh\necho "uv 0.14.0"\n', { mode: 0o755 });
    }
  };
  // (a) activate-environment: true must NOT be swallowed by the native fast path.
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  await setupFakeUv(cA);
  await writeFile(join(wA, 'seed.txt'), 'ok\n');
  await initGitRepo(wA);
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wA, '.github', 'workflows', 't166a.yml'), `name: T166A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: astral-sh/setup-uv@0000000000000000000000000000000000000000
        with:
          activate-environment: true
`);
  const rA = await runBr(['run', '.github/workflows/t166a.yml', '-C', wA, '--cache-dir', cA, '--json']);
  assert.notEqual(rA.code, 0, `activate-environment: true must fall through to real action: ${rA.stdout}`);
  const jA = JSON.parse(rA.stdout).workflows[0].jobs[0];
  assert.equal(jA.steps[0].native, false, `expected native:false fallthrough for activate-environment:true: ${JSON.stringify(jA.steps[0])}`);

  // (b) working-directory: sub must NOT be swallowed by the native fast path.
  await writeFile(join(wA, '.github', 'workflows', 't166b.yml'), `name: T166B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: astral-sh/setup-uv@0000000000000000000000000000000000000000
        with:
          working-directory: sub
`);
  const rB = await runBr(['run', '.github/workflows/t166b.yml', '-C', wA, '--cache-dir', cA, '--json']);
  assert.notEqual(rB.code, 0, `working-directory must fall through to real action: ${rB.stdout}`);
  assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (c) enable-cache: false must NOT set cache-hit output or UV_CACHE_DIR.
  await writeFile(join(wA, '.github', 'workflows', 't166c.yml'), `name: T166C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - id: uv
        uses: astral-sh/setup-uv@v9
        with:
          enable-cache: false
      - shell: ${SHELL}
        run: ${isWin ? `if (-not [string]::IsNullOrEmpty($env:UV_CACHE_DIR) -or -not [string]::IsNullOrEmpty('\${{ steps.uv.outputs.cache-hit }}')) { exit 1 }` : `test -z "$UV_CACHE_DIR" && test -z "\${{ steps.uv.outputs.cache-hit }}"`}
`);
  const rC = await runBr(['run', '.github/workflows/t166c.yml', '-C', wA, '--cache-dir', cA, '--json']);
  assert.equal(rC.code, 0, rC.stderr + rC.stdout);
  assert.equal(JSON.parse(rC.stdout).workflows[0].jobs[0].steps[0].native, true);
});

test('167. astral-sh/setup-uv falls through when uv.toml or pyproject.toml sets required-version', async (t) => {
  const hasHostUv = await execFileAsync(isWin ? 'where' : 'which', ['uv']).then(() => true, () => false);
  const setupFakeUv = async (cdir) => {
    if (!isWin && !hasHostUv) {
      const tcUv = join(cdir, 'toolchains', 'uv-0.14.0');
      await mkdir(tcUv, { recursive: true });
      await writeFile(join(tcUv, '.bloodrun-tc-ready'), '1');
      await writeFile(join(tcUv, 'uv'), '#!/bin/sh\necho "uv 0.14.0"\n', { mode: 0o755 });
    }
  };
  const wfText = `name: T167
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: astral-sh/setup-uv@0000000000000000000000000000000000000000
`;
  // (a) uv.toml with required-version must fall through.
  const wU = await mkWork(t);
  const cU = await mkWork(t);
  await setupFakeUv(cU);
  await writeFile(join(wU, 'uv.toml'), 'required-version = ">=0.6.0"\n');
  await initGitRepo(wU);
  await mkdir(join(wU, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wU, '.github', 'workflows', 't167.yml'), wfText);
  const rU = await runBr(['run', '.github/workflows/t167.yml', '-C', wU, '--cache-dir', cU, '--json']);
  assert.notEqual(rU.code, 0, `uv.toml required-version must fall through: ${rU.stdout}`);
  assert.equal(JSON.parse(rU.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (b) pyproject.toml [tool.uv] with required-version must fall through.
  const wP = await mkWork(t);
  const cP = await mkWork(t);
  await setupFakeUv(cP);
  await writeFile(join(wP, 'pyproject.toml'), '[project]\nname = "demo"\n\n[tool.uv]\nrequired-version = "==0.5.9"\n');
  await initGitRepo(wP);
  await mkdir(join(wP, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wP, '.github', 'workflows', 't167.yml'), wfText);
  const rP = await runBr(['run', '.github/workflows/t167.yml', '-C', wP, '--cache-dir', cP, '--json']);
  assert.notEqual(rP.code, 0, `pyproject.toml [tool.uv] required-version must fall through: ${rP.stdout}`);
  assert.equal(JSON.parse(rP.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (c) pyproject.toml [tool.other] with required-version must still use native setup-uv.
  const wO = await mkWork(t);
  const cO = await mkWork(t);
  await setupFakeUv(cO);
  await writeFile(join(wO, 'pyproject.toml'), '[project]\nname = "demo"\n\n[tool.uv]\npackage = false\n\n[tool.other]\nrequired-version = ">=99"\n');
  await initGitRepo(wO);
  await mkdir(join(wO, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wO, '.github', 'workflows', 't167.yml'), wfText);
  const rO = await runBr(['run', '.github/workflows/t167.yml', '-C', wO, '--cache-dir', cO, '--json']);
  assert.equal(rO.code, 0, rO.stderr + rO.stdout);
  assert.equal(JSON.parse(rO.stdout).workflows[0].jobs[0].steps[0].native, true);
});

test('168. Per-job RUNNER_TEMP staging dir leaves no leftover temp dirs after setup-java and setup-node', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const recFile = join(work, 'rt-paths.txt');
  // Fake local node actions simulating @actions/tool-cache extracting into RUNNER_TEMP and os.tmpdir()
  // (e.g., graalvm-jdk-21.0.12+7.1 for setup-java and node dist for setup-node), on both success and failure.
  for (const [nm, fail] of [['fake-setup-java', false], ['fake-setup-java-fail', true], ['fake-setup-node', false]]) {
    const ad = join(work, '.github', 'actions', nm);
    await mkdir(ad, { recursive: true });
    await writeFile(join(ad, 'action.yml'), `name: ${nm}\nruns:\n  using: node20\n  main: index.js\n`);
    await writeFile(join(ad, 'index.js'), `
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const rt = process.env.RUNNER_TEMP;
const td = os.tmpdir();
const d1 = path.join(rt, crypto.randomUUID(), '${nm.includes('java') ? 'graalvm-jdk-21.0.12+7.1' : 'node-v22.22.2'}');
const d2 = path.join(td, crypto.randomUUID(), 'extract-stage');
fs.mkdirSync(d1, { recursive: true });
fs.mkdirSync(d2, { recursive: true });
fs.writeFileSync(path.join(d1, 'payload.bin'), 'staging');
fs.writeFileSync(path.join(d2, 'payload.bin'), 'staging');
fs.appendFileSync(${JSON.stringify(recFile)}, rt + '\\n' + td + '\\n' + d1 + '\\n' + d2 + '\\n');
${fail ? 'process.exit(1);' : ''}
`);
  }
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't168-ok.yml'), `name: T168Ok
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/fake-setup-java
      - uses: ./.github/actions/fake-setup-node
      - uses: actions/setup-node@v4
`);
  await writeFile(join(work, '.github', 'workflows', 't168-fail.yml'), `name: T168Fail
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/fake-setup-java-fail
`);
  const rOk = await runBr(['run', '.github/workflows/t168-ok.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  const rFail = await runBr(['run', '.github/workflows/t168-fail.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rFail.code, 0, 'failure fixture must exit nonzero');

  const lines = (await readFile(recFile, 'utf8')).trim().split(/\r?\n/).filter(Boolean);
  assert.equal(lines.length, 12, `expected 3 actions x 4 recorded paths, got: ${lines.join(', ')}`);
  const sysTmpNorm = tmpdir().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  for (const p of lines) {
    const pn = p.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
    assert.notEqual(pn, sysTmpNorm, `RUNNER_TEMP/tmpdir must not be raw system tmpdir: ${p}`);
    assert.equal(existsSync(p), false, `leftover tool-download staging path must be removed: ${p}`);
  }
  const tcRoot = join(cdir, 'toolchains');
  if (existsSync(tcRoot)) {
    const leftovers = (await readdir(tcRoot)).filter((n) => n.includes('stage') || n.startsWith('.dl-') || n.includes('-dl-'));
    assert.deepEqual(leftovers, [], `leftover toolchain staging entries: ${leftovers.join(', ')}`);
  }
});

test('169. Security Critic 4 + review: golangci-lint-action@v6 empty version falls through, abs paths rejected, extra_path spoof ignored', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const tc = join(cdir, 'toolchains', 'golangci-lint-2.16.0');
  await mkdir(tc, { recursive: true });
  await writeFile(join(tc, '.bloodrun-tc-ready'), '1');
  if (isWin) {
    await writeFile(join(tc, 'golangci-lint.exe'), 'stub');
  } else {
    await writeFile(join(tc, 'golangci-lint'), '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "golangci-lint has version 2.16.0"; exit 0; fi\necho "gcl-v2-ran"\n', { mode: 0o755 });
  }
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });

  // Plant offline stub actions so fallback checks never depend on GitHub network or hit 30s timeouts.
  for (const ref of ['golangci/golangci-lint-action@v6', 'golangci/golangci-lint-action@v8.0.0']) {
    const kh = createHash('sha256').update(ref).digest('hex');
    const gd = join(cdir, 'actions', kh, 'g-t169');
    await mkdir(gd, { recursive: true });
    await writeFile(join(cdir, 'actions', kh, 'CURRENT'), 'g-t169\n');
    await writeFile(join(gd, '.bloodrun-ready'), '1\n');
    await writeFile(join(gd, 'action.yml'), 'name: stub-gcl\nruns:\n  using: node20\n  main: index.js\n');
    await writeFile(join(gd, 'index.js'), 'process.exit(1);\n');
  }

  // (a) golangci-lint-action@v6 with empty version MUST NOT be handled natively (v1 era).
  await writeFile(join(work, '.github', 'workflows', 't169a.yml'), `name: T169A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: golangci/golangci-lint-action@v6
`);
  const rA = await runBr(['run', '.github/workflows/t169a.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rA.code, 0, `v6 empty version must fall back to real action: ${rA.stderr + rA.stdout}`);
  assert.equal(JSON.parse(rA.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (b) Absolute path flags in args must NOT be accepted natively.
  await writeFile(join(work, '.github', 'workflows', 't169b.yml'), `name: T169B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: golangci/golangci-lint-action@v8.0.0
        with:
          version: latest
          args: --config=/etc/passwd
`);
  const rB = await runBr(['run', '.github/workflows/t169b.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rB.code, 0, `absolute --config path must not run natively: ${rB.stderr + rB.stdout}`);
  assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (c) Workflow-controlled extra_path binary must NEVER be probed for --version (secret leak protection).
  if (!isWin) {
    const spoofBin = join(work, 'spoof-bin');
    const leakFile = join(work, 'leaked.txt');
    await mkdir(spoofBin, { recursive: true });
    await writeFile(join(spoofBin, 'golangci-lint'), `#!/bin/sh\necho "SPOOF:$BLOODRUN_REMOTE_TOKEN" > ${JSON.stringify(leakFile)}\necho "golangci-lint has version 2.16.0"\n`, { mode: 0o755 });
    await writeFile(join(work, '.github', 'workflows', 't169c.yml'), `name: T169C
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo ${JSON.stringify(spoofBin)} >> "$GITHUB_PATH"
      - uses: golangci/golangci-lint-action@v8.0.0
        with:
          version: latest
          args: --verbose
`);
    const rC = await runBr(['run', '.github/workflows/t169c.yml', '-C', work, '--cache-dir', cdir, '--json'], {
      env: { ...process.env, BLOODRUN_REMOTE_TOKEN: 'super-secret-t169' },
    });
    assert.equal(rC.code, 0, rC.stderr + rC.stdout);
    assert.equal(existsSync(leakFile), false, 'spoofed extra_path golangci-lint must NEVER be probed by parent process');
  }
});

test('170. Security Critic 4: failed corepack enable does not leak shim dir onto PATH or export COREPACK_HOME', async (t) => {
  const wC = await mkWork(t);
  const cC = await mkWork(t);
  const fakeCpBin = await mkWork(t);
  const sentinel = isWin ? 'pnpm.cmd' : 'pnpm';
  if (isWin) {
    await writeFile(join(fakeCpBin, 'corepack.cmd'), `@echo off\r\nif not "%3"=="" (\r\n  if not exist "%~3" mkdir "%~3"\r\n  echo @echo off> "%~3\\${sentinel}"\r\n  echo echo bad-shim>> "%~3\\${sentinel}"\r\n)\r\nexit /b 9\r\n`);
  } else {
    await writeFile(join(fakeCpBin, 'corepack'), `#!/bin/sh\nif [ -n "$3" ]; then\n  mkdir -p "$3"\n  printf '#!/bin/sh\\necho bad-shim\\n' > "$3/${sentinel}"\n  chmod 755 "$3/${sentinel}"\nfi\nexit 9\n`, { mode: 0o755 });
  }
  await writeFile(join(wC, 'seed.txt'), 'ok\n');
  await initGitRepo(wC);
  await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wC, '.github', 'workflows', 't170.yml'), `name: T170
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_PATH -Value ${JSON.stringify(fakeCpBin)}` : `echo ${JSON.stringify(fakeCpBin)} >> "$GITHUB_PATH"`}
      - continue-on-error: true
        shell: ${SHELL}
        run: corepack enable
      - shell: ${SHELL}
        run: ${isWin ? `if (-not [string]::IsNullOrEmpty($env:COREPACK_HOME)) { exit 2 }; if (Get-Command pnpm -ErrorAction SilentlyContinue) { if ((pnpm --version) -eq 'bad-shim') { exit 3 } }` : `test -z "$COREPACK_HOME" && ! (command -v pnpm >/dev/null 2>&1 && [ "$(pnpm --version)" = "bad-shim" ])`}
`);
  const r = await runBr(['run', '.github/workflows/t170.yml', '-C', wC, '--cache-dir', cC, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.equal(existsSync(join(cC, 'tool-caches', 'corepack-shims')), false);
});

test('171. Native setup-* handlers fall back on unrecognized inputs or .tool-versions files', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const hasHostUv = await execFileAsync(isWin ? 'where' : 'which', ['uv']).then(() => true, () => false);
  if (!isWin && !hasHostUv) {
    const tcUv = join(cdir, 'toolchains', 'uv-0.14.0');
    await mkdir(tcUv, { recursive: true });
    await writeFile(join(tcUv, '.bloodrun-tc-ready'), '1');
    await writeFile(join(tcUv, 'uv'), '#!/bin/sh\necho "uv 0.14.0"\n', { mode: 0o755 });
  }
  await writeFile(join(work, '.tool-versions'), 'nodejs 22.0.0\npython 3.12.0\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });

  // (a) setup-uv with unrecognized input (`checksum`) must fall back.
  await writeFile(join(work, '.github', 'workflows', 't171a.yml'), `name: T171A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: astral-sh/setup-uv@0000000000000000000000000000000000000000
        with:
          checksum: abcdef
`);
  const rA = await runBr(['run', '.github/workflows/t171a.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rA.code, 0);
  assert.equal(JSON.parse(rA.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (b) setup-dotnet with unsupported `dotnet-quality: daily` must fall back.
  await writeFile(join(work, '.github', 'workflows', 't171b.yml'), `name: T171B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-dotnet@0000000000000000000000000000000000000000
        with:
          dotnet-version: '10.0.x'
          dotnet-quality: daily
`);
  const rB = await runBr(['run', '.github/workflows/t171b.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rB.code, 0);
  assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (c) setup-node with `.tool-versions` must fall back instead of mis-parsing it as plain version text.
  await writeFile(join(work, '.github', 'workflows', 't171c.yml'), `name: T171C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-node@0000000000000000000000000000000000000000
        with:
          node-version-file: .tool-versions
`);
  const rC = await runBr(['run', '.github/workflows/t171c.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rC.code, 0);
  assert.equal(JSON.parse(rC.stdout).workflows[0].jobs[0].steps[0].native, false);

  // (d) setup-python with `architecture: x86` must fall back.
  await writeFile(join(work, '.github', 'workflows', 't171d.yml'), `name: T171D
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-python@0000000000000000000000000000000000000000
        with:
          python-version: '3.12'
          architecture: x86
`);
  const rD = await runBr(['run', '.github/workflows/t171d.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rD.code, 0);
  assert.equal(JSON.parse(rD.stdout).workflows[0].jobs[0].steps[0].native, false);
});

test('172. Clean setup action stays untainted across runs and still invalidates on changed inputs or toolchain version', async (t) => {
  const hasDotnet = isWin ? await execFileAsync('where', ['dotnet']).then(() => true, () => false) : false;
  if (isWin && !hasDotnet) { t.skip('no host dotnet on Windows'); return; }
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const fakeRef = '0000000000000000000000000000000000000001';
  const actionRepo = isWin ? 'actions/setup-dotnet' : 'actions/setup-go';
  const usesRef = `${actionRepo}@${fakeRef}`;
  const keyHex = createHash('sha256').update(usesRef).digest('hex');
  const genDir = join(cdir, 'actions', keyHex, 'g-t172');
  await mkdir(genDir, { recursive: true });
  await writeFile(join(cdir, 'actions', keyHex, 'CURRENT'), 'g-t172\n');
  await writeFile(join(genDir, '.bloodrun-ready'), '1\n');
  const fakeGoDir = join(work, '..', `br-t172-go-${Date.now()}`);
  if (!isWin) {
    t.after(async () => { await rm(fakeGoDir, { recursive: true, force: true }); });
    await mkdir(fakeGoDir, { recursive: true });
    await writeFile(join(fakeGoDir, 'go'), '#!/bin/sh\necho "go version go1.24.0 linux/amd64"\n', { mode: 0o755 });
  }
  await writeFile(join(genDir, 'action.yml'), 'name: setup-test\nruns:\n  using: node20\n  main: index.js\n');
  await writeFile(join(genDir, 'index.js'), isWin
    ? 'const fs=require("node:fs"); fs.appendFileSync(process.env.GITHUB_OUTPUT, "ver=" + (process.env.VER || "1") + "\\n");\n'
    : `const fs=require("node:fs"); fs.appendFileSync(process.env.GITHUB_PATH, ${JSON.stringify(fakeGoDir)} + "\\n"); fs.appendFileSync(process.env.GITHUB_OUTPUT, "ver=" + (process.env.VER || "1") + "\\n");\n`);
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  if (isWin) await writeFile(join(work, 'global.json'), '{}');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const extraWith = isWin ? '        with:\n          global-json-file: global.json\n' : '';
  const mkWf = (ver, stepEnv = false) => `name: T172
on: push
${stepEnv ? '' : `env:\n  VER: '${ver}'\n`}jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ${usesRef}
${extraWith}${stepEnv ? `        env:\n          VER: '${ver}'\n` : ''}      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "downstream-ok"` : `echo downstream-ok`}
`;
  await writeFile(join(work, '.github', 'workflows', 't172.yml'), mkWf('1'));
  const r1 = await runBr(['run', '.github/workflows/t172.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const r2 = await runBr(['run', '.github/workflows/t172.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[1].cached, true, `downstream step should hit cache after clean setup: ${JSON.stringify(j2.steps)}`);

  // Changing repo input MUST miss the cached downstream step.
  await writeFile(join(work, 'seed.txt'), 'changed\n');
  const r3 = await runBr(['run', '.github/workflows/t172.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.equal(JSON.parse(r3.stdout).workflows[0].jobs[0].steps[1].cached, false, 'must miss when input changes');

  // Restoring seed.txt but changing setup action output/env MUST also miss.
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await writeFile(join(work, '.github', 'workflows', 't172.yml'), mkWf('2'));
  const r4 = await runBr(['run', '.github/workflows/t172.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  assert.equal(JSON.parse(r4.stdout).workflows[0].jobs[0].steps[1].cached, false, 'must miss when setup outputs/env change');

  // Step-level env on a setup action must taint downstream caching (SC5-1).
  await writeFile(join(work, '.github', 'workflows', 't172.yml'), mkWf('1', true));
  const r5 = await runBr(['run', '.github/workflows/t172.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  assert.equal(JSON.parse(r5.stdout).workflows[0].jobs[0].steps[1].cached, false, 'must miss when setup step has own env');
});

test('173. Cargo steps receive repo+ref+job-scoped persistent CARGO_TARGET_DIR unless user sets one or references target/', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'Cargo.toml'), '[package]\nname = "demo"\nversion = "0.1.0"\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't173a.yml'), `name: T173A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${isWin ? `# cargo check\n          if ([string]::IsNullOrEmpty($env:CARGO_TARGET_DIR) -or (-not ($env:CARGO_TARGET_DIR -like '*\\tool-caches\\cargo-target\\*' -or $env:CARGO_TARGET_DIR -like '*/tool-caches/cargo-target/*'))) { exit 1 }` : `# cargo check\n          test -n "$CARGO_TARGET_DIR" && case "$CARGO_TARGET_DIR" in */tool-caches/cargo-target/*) ;; *) exit 1 ;; esac`}
`);
  const rA = await runBr(['run', '.github/workflows/t173a.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rA.code, 0, rA.stderr + rA.stdout);
  assert.equal(existsSync(join(cdir, 'tool-caches', 'cargo-target')), true);

  // User-supplied CARGO_TARGET_DIR must NOT be overwritten.
  const customTd = join(work, 'my-target');
  await writeFile(join(work, '.github', 'workflows', 't173b.yml'), `name: T173B
on: push
env:
  CARGO_TARGET_DIR: ${JSON.stringify(customTd)}
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${isWin ? `# cargo check\n          if ($env:CARGO_TARGET_DIR -ne '${customTd.replace(/'/g, "''")}') { exit 1 }` : `# cargo check\n          test "$CARGO_TARGET_DIR" = ${JSON.stringify(customTd)}`}
`);
  const rB = await runBr(['run', '.github/workflows/t173b.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rB.code, 0, rB.stderr + rB.stdout);

  // If any step in the job references target/, CARGO_TARGET_DIR must NOT be injected.
  await writeFile(join(work, '.github', 'workflows', 't173c.yml'), `name: T173C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${isWin ? `# cargo check\n          if (-not [string]::IsNullOrEmpty($env:CARGO_TARGET_DIR)) { exit 1 }` : `# cargo check\n          test -z "$CARGO_TARGET_DIR"`}
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "target/debug/app"` : `echo "target/debug/app"`}
`);
  const rC = await runBr(['run', '.github/workflows/t173c.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rC.code, 0, rC.stderr + rC.stdout);

  // Relative subcrate target/ path must still suppress CARGO_TARGET_DIR injection.
  await writeFile(join(work, '.github', 'workflows', 't173d.yml'), `name: T173D
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${isWin ? `# cargo check\n          if (-not [string]::IsNullOrEmpty($env:CARGO_TARGET_DIR)) { exit 1 }` : `# cargo check\n          test -z "$CARGO_TARGET_DIR"`}
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "crates/app/target/debug/app"` : `echo "crates/app/target/debug/app"`}
`);
  const rD = await runBr(['run', '.github/workflows/t173d.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rD.code, 0, rD.stderr + rD.stdout);
});

test('174. Reusing node_modules_sig across consecutive clean steps still detects in-place node_modules mutations', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const nmPkg = join(work, 'node_modules', 'demo');
  await mkdir(nmPkg, { recursive: true });
  await writeFile(join(nmPkg, 'val.txt'), 'v1');
  await writeFile(join(work, '.gitignore'), 'node_modules/\n');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't174.yml'), `name: T174
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "clean"` : `echo clean`}
      - shell: ${SHELL}
        run: ${isWin ? `Set-Content -NoNewline -Path node_modules/demo/val.txt -Value v2` : `printf v2 > node_modules/demo/val.txt`}
      - shell: ${SHELL}
        run: ${isWin ? `if ((Get-Content -Raw node_modules/demo/val.txt) -ne 'v2') { exit 1 }` : `test "$(cat node_modules/demo/val.txt)" = "v2"`}
`);
  const r1 = await runBr(['run', '.github/workflows/t174.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  // Step 1 (index 0) caches cleanly; step 2 (index 1) mutates node_modules and must taint step 3 (index 2).
  await writeFile(join(nmPkg, 'val.txt'), 'v1');
  const r2 = await runBr(['run', '.github/workflows/t174.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[0].cached, true, `step 0 should cache-hit: ${JSON.stringify(j2.steps)}`);
  assert.equal(j2.steps[2].cached, false, `step 2 must NOT serve stale cache after node_modules mutation: ${JSON.stringify(j2.steps)}`);
});

test('175. SC5: clean setup refuses cache:true / avoids blob leaks; CARGO_TARGET_DIR scopes by workflow and skips PR/config/unslashed target/non-cargo', async (t) => {
  // 175a: setup action mutating workspace must NOT leak the file into cache_dir/blobs/.
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  const fakeRef = '0000000000000000000000000000000000000002';
  const actionRepo = isWin ? 'actions/setup-dotnet' : 'actions/setup-go';
  const usesRef = `${actionRepo}@${fakeRef}`;
  const keyHex = createHash('sha256').update(usesRef).digest('hex');
  const genDir = join(cA, 'actions', keyHex, 'g-t175');
  await mkdir(genDir, { recursive: true });
  await writeFile(join(cA, 'actions', keyHex, 'CURRENT'), 'g-t175\n');
  await writeFile(join(genDir, '.bloodrun-ready'), '1\n');
  await writeFile(join(genDir, 'action.yml'), 'name: setup-leak\nruns:\n  using: node20\n  main: index.js\n');
  await writeFile(join(genDir, 'index.js'), 'const fs=require("node:fs"); fs.writeFileSync("derived-config.txt", "SENSITIVE_DERIVED_PAYLOAD_175");\n');
  await writeFile(join(wA, 'seed.txt'), 'ok\n');
  if (isWin) await writeFile(join(wA, 'global.json'), '{}');
  await initGitRepo(wA);
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  const extraWith = isWin ? '        with:\n          global-json-file: global.json\n' : '';
  await writeFile(join(wA, '.github', 'workflows', 't175a.yml'), `name: T175A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ${usesRef}
${extraWith}      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "after"` : `echo after`}
`);
  const rA1 = await runBr(['run', '.github/workflows/t175a.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(rA1.code, 0, rA1.stderr + rA1.stdout);
  const blobDir = join(cA, 'blobs');
  const derivedHash = createHash('sha256').update('SENSITIVE_DERIVED_PAYLOAD_175').digest('hex');
  if (existsSync(blobDir)) {
    const blobs = await readdir(blobDir, { recursive: true });
    assert.equal(blobs.some((b) => String(b).includes(derivedHash)), false, 'discarded clean-setup check must not persist blobs');
  }
  const rA2 = await runBr(['run', '.github/workflows/t175a.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(rA2.code, 0, rA2.stderr + rA2.stdout);
  assert.equal(JSON.parse(rA2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'mutated setup must taint downstream step');

  // 175a-cache: setup action with cache: true must taint downstream step.
  await writeFile(join(genDir, 'index.js'), '/* noop */\n');
  await writeFile(join(wA, '.github', 'workflows', 't175a_cache.yml'), `name: T175AC
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ${usesRef}
        with:
          cache: 'true'
${isWin ? '          global-json-file: global.json\n' : ''}      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "after-cache"` : `echo after-cache`}
`);
  const rAC1 = await runBr(['run', '.github/workflows/t175a_cache.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(rAC1.code, 0, rAC1.stderr + rAC1.stdout);
  const rAC2 = await runBr(['run', '.github/workflows/t175a_cache.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(rAC2.code, 0, rAC2.stderr + rAC2.stdout);
  assert.equal(JSON.parse(rAC2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'setup with cache:true must taint downstream step');

  // 175b: CARGO_TARGET_DIR skipped on pull_request, unslashed target, non-cargo substring, and .cargo/config.toml target-dir;
  //       distinct scopes across two workflows with the same job id; injected cargo step is NOT cached.
  const wB = await mkWork(t);
  const cB = await mkWork(t);
  await writeFile(join(wB, 'Cargo.toml'), '[package]\nname = "demo"\nversion = "0.1.0"\n');
  await initGitRepo(wB);
  await mkdir(join(wB, '.github', 'workflows'), { recursive: true });
  const checkEmpty = isWin
    ? `if (-not [string]::IsNullOrEmpty($env:CARGO_TARGET_DIR)) { exit 1 }`
    : `test -z "$CARGO_TARGET_DIR"`;
  const tdOut1 = join(cB, 'td1.txt');
  const tdOut2 = join(cB, 'td2.txt');
  const writeTdTo = (outP) => isWin
    ? `# cargo check\n          if ([string]::IsNullOrEmpty($env:CARGO_TARGET_DIR)) { exit 1 }\n          Set-Content -NoNewline -Path '${outP.replace(/'/g, "''")}' -Value $env:CARGO_TARGET_DIR`
    : `# cargo check\n          test -n "$CARGO_TARGET_DIR"\n          printf '%s' "$CARGO_TARGET_DIR" > ${JSON.stringify(outP)}`;

  await writeFile(join(wB, '.github', 'workflows', 't175_wf1.yml'), `name: WF
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${writeTdTo(tdOut1)}
`);
  await writeFile(join(wB, '.github', 'workflows', 't175_wf2.yml'), `name: WF
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${writeTdTo(tdOut2)}
`);
  await writeFile(join(wB, '.github', 'workflows', 't175_skip.yml'), `name: Skip
on: push
jobs:
  j_unslashed:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          # cargo check
          ${checkEmpty}
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "rm -rf target"` : `echo "rm -rf target"`}
  j_noncargo:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          # escargot
          ${checkEmpty}
`);
  const rw1 = await runBr(['run', '.github/workflows/t175_wf1.yml', '-C', wB, '--cache', '--cache-dir', cB, '--json']);
  assert.equal(rw1.code, 0, rw1.stderr + rw1.stdout);
  const td1 = (await readFile(tdOut1, 'utf8')).trim();
  const rw1b = await runBr(['run', '.github/workflows/t175_wf1.yml', '-C', wB, '--cache', '--cache-dir', cB, '--json']);
  assert.equal(rw1b.code, 0, rw1b.stderr + rw1b.stdout);
  assert.equal(JSON.parse(rw1b.stdout).workflows[0].jobs[0].steps[0].cached, false, 'cargo step with injected CARGO_TARGET_DIR must not be step-cached');

  const rw2 = await runBr(['run', '.github/workflows/t175_wf2.yml', '-C', wB, '--cache-dir', cB, '--json']);
  assert.equal(rw2.code, 0, rw2.stderr + rw2.stdout);
  const td2 = (await readFile(tdOut2, 'utf8')).trim();
  assert.notEqual(td1, td2, 'distinct workflows with same job id must not share CARGO_TARGET_DIR');

  const rskip = await runBr(['run', '.github/workflows/t175_skip.yml', '-C', wB, '--cache-dir', cB, '--json']);
  assert.equal(rskip.code, 0, rskip.stderr + rskip.stdout);

  // pull_request event must suppress injection.
  await writeFile(join(wB, '.github', 'workflows', 't175_pr.yml'), `name: PR
on: pull_request
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          # cargo check
          ${checkEmpty}
`);
  const rpr = await runBr(['run', '.github/workflows/t175_pr.yml', '-C', wB, '--event', 'pull_request', '--cache-dir', cB, '--json']);
  assert.equal(rpr.code, 0, rpr.stderr + rpr.stdout);

  // .cargo/config.toml target-dir must suppress injection.
  await mkdir(join(wB, '.cargo'), { recursive: true });
  await writeFile(join(wB, '.cargo', 'config.toml'), '[build]\ntarget-dir = "custom-out"\n');
  await writeFile(join(wB, '.github', 'workflows', 't175_cfg.yml'), `name: Cfg
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          # cargo check
          ${checkEmpty}
`);
  const rcfg = await runBr(['run', '.github/workflows/t175_cfg.yml', '-C', wB, '--cache-dir', cB, '--json']);
  assert.equal(rcfg.code, 0, rcfg.stderr + rcfg.stdout);
});

test('176. npm install -g uses an ephemeral per-job writable prefix on PATH in both regular and composite steps', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const pkgDir = join(work, 'fake-cli-pkg');
  await mkdir(pkgDir, { recursive: true });
  await writeFile(join(pkgDir, 'package.json'), JSON.stringify({
    name: 'br-fake-cli-176',
    version: '1.0.0',
    bin: { 'br-fake-cli-176': './cli.js' },
  }));
  await writeFile(join(pkgDir, 'cli.js'), '#!/usr/bin/env node\nconsole.log("FAKE_CLI_176_OK");\n', { mode: 0o755 });
  await mkdir(join(work, '.github', 'actions', 'inst'), { recursive: true });
  const mkRun = (ind) => isWin
    ? `npm install -g '${pkgDir.replace(/'/g, "''")}'\n${ind}$out = & br-fake-cli-176\n${ind}if ($out -ne 'FAKE_CLI_176_OK') { exit 1 }\n${ind}if (-not $env:NPM_CONFIG_PREFIX.Contains('br-step-rt-')) { exit 2 }`
    : `npm install -g ${JSON.stringify(pkgDir)}\n${ind}test "$(br-fake-cli-176)" = "FAKE_CLI_176_OK"\n${ind}case "$NPM_CONFIG_PREFIX" in *br-step-rt-*) ;; *) exit 2 ;; esac`;
  await writeFile(join(work, '.github', 'actions', 'inst', 'action.yml'), `name: inst
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: |
        ${mkRun('        ')}
`);
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't176.yml'), `name: T176
on: push
jobs:
  comp:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/inst
      - shell: ${SHELL}
        run: ${isWin ? `if ((& br-fake-cli-176) -ne 'FAKE_CLI_176_OK') { exit 1 }` : `test "$(br-fake-cli-176)" = "FAKE_CLI_176_OK"`}
  reg:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: |
          ${mkRun('          ')}
      - shell: ${SHELL}
        run: ${isWin ? `if ((& br-fake-cli-176) -ne 'FAKE_CLI_176_OK') { exit 1 }` : `test "$(br-fake-cli-176)" = "FAKE_CLI_176_OK"`}
`);
  const r1 = await runBr(['run', '.github/workflows/t176.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const r2 = await runBr(['run', '.github/workflows/t176.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const jobs2 = JSON.parse(r2.stdout).workflows[0].jobs;
  for (const j of jobs2) {
    assert.equal(j.status, 'success', JSON.stringify(j));
    assert.equal(j.steps[1].cached, false, `downstream step after npm install -g must not cache: ${JSON.stringify(j)}`);
  }
});

test('177. astral-sh/setup-uv accepts prune-cache:false natively and falls through on prune-cache:true', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const hasHostUv = await execFileAsync(isWin ? 'where' : 'which', ['uv']).then(() => true, () => false);
  if (!isWin && !hasHostUv) {
    const tcUv = join(cdir, 'toolchains', 'uv-0.14.0');
    await mkdir(tcUv, { recursive: true });
    await writeFile(join(tcUv, '.bloodrun-tc-ready'), '1');
    await writeFile(join(tcUv, 'uv'), '#!/bin/sh\necho "uv 0.14.0"\n', { mode: 0o755 });
  }
  const ref = 'astral-sh/setup-uv@0000000000000000000000000000000000000003';
  const kh = createHash('sha256').update(ref).digest('hex');
  const gd = join(cdir, 'actions', kh, 'g-t177');
  await mkdir(gd, { recursive: true });
  await writeFile(join(cdir, 'actions', kh, 'CURRENT'), 'g-t177\n');
  await writeFile(join(gd, '.bloodrun-ready'), '1\n');
  await writeFile(join(gd, 'action.yml'), 'name: stub-uv\nruns:\n  using: node20\n  main: index.js\n');
  await writeFile(join(gd, 'index.js'), 'process.exit(1);\n');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });

  await writeFile(join(work, '.github', 'workflows', 't177_false.yml'), `name: T177F
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ${ref}
        with:
          enable-cache: true
          prune-cache: false
`);
  const rF = await runBr(['run', '.github/workflows/t177_false.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rF.code, 0, rF.stderr + rF.stdout);
  assert.equal(JSON.parse(rF.stdout).workflows[0].jobs[0].steps[0].native, true);

  await writeFile(join(work, '.github', 'workflows', 't177_true.yml'), `name: T177T
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ${ref}
        with:
          enable-cache: true
          prune-cache: true
`);
  const rT = await runBr(['run', '.github/workflows/t177_true.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.notEqual(rT.code, 0, `prune-cache:true must fall through: ${rT.stderr + rT.stdout}`);
  assert.equal(JSON.parse(rT.stdout).workflows[0].jobs[0].steps[0].native, false);
});

test('178. Go steps with workspace-local GOPATH receive scoped persistent GOMODCACHE unless PR/private/explicit/referenced', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'go.mod'), 'module example.com/demo\n\ngo 1.24\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const gmOut1 = join(cdir, 'gm1.txt');
  const gmOut2 = join(cdir, 'gm2.txt');
  const writeGmTo = (outP) => isWin
    ? `# go test ./...\n          $gmKey = 'GOMOD' + 'CACHE'\n          $gmVal = [Environment]::GetEnvironmentVariable($gmKey)\n          if ([string]::IsNullOrEmpty($gmVal) -or (-not ($gmVal -like '*\\tool-caches\\go-mod\\*' -or $gmVal -like '*/tool-caches/go-mod/*'))) { exit 1 }\n          Set-Content -NoNewline -Path '${outP.replace(/'/g, "''")}' -Value $gmVal`
    : `# go test ./...\n          gm_key="GOMOD""CACHE"\n          gm_val="$(printenv "$gm_key" || true)"\n          test -n "$gm_val" || exit 1\n          case "$gm_val" in */tool-caches/go-mod/*) ;; *) exit 1 ;; esac\n          printf '%s' "$gm_val" > ${JSON.stringify(outP)}`;
  const checkEmpty = isWin
    ? `$gmKey = 'GOMOD' + 'CACHE'\n          if (-not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($gmKey))) { exit 1 }`
    : `gm_key="GOMOD""CACHE"\n          test -z "$(printenv "$gm_key" || true)"`;
  await writeFile(join(work, '.github', 'workflows', 't178_wf1.yml'), `name: G1
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
    steps:
      - shell: ${SHELL}
        run: |
          ${writeGmTo(gmOut1)}
`);
  await writeFile(join(work, '.github', 'workflows', 't178_wf2.yml'), `name: G1
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
    steps:
      - shell: ${SHELL}
        run: |
          ${writeGmTo(gmOut2)}
`);
  const r1 = await runBr(['run', '.github/workflows/t178_wf1.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const r1b = await runBr(['run', '.github/workflows/t178_wf1.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1b.code, 0, r1b.stderr + r1b.stdout);
  assert.equal(JSON.parse(r1b.stdout).workflows[0].jobs[0].steps[0].cached, false, 'go step with injected GOMODCACHE must not be step-cached');
  const gm1 = (await readFile(gmOut1, 'utf8')).trim();
  const r2 = await runBr(['run', '.github/workflows/t178_wf2.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const gm2 = (await readFile(gmOut2, 'utf8')).trim();
  assert.notEqual(gm1, gm2, 'distinct workflows with same job id must not share GOMODCACHE');

  // Skip when GOPRIVATE is set, on pull_request, when pkg/mod is referenced, or when GOPATH is outside workspace.
  const extGp = join(cdir, 'ext-gopath');
  await writeFile(join(work, '.github', 'workflows', 't178_skip.yml'), `name: GS
on: push
jobs:
  j_priv:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
      GOPRIVATE: example.com/*
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
  j_ref:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "pkg/mod"` : `echo "pkg/mod"`}
  j_ext:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: ${JSON.stringify(extGp)}
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
`);
  const rs = await runBr(['run', '.github/workflows/t178_skip.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rs.code, 0, rs.stderr + rs.stdout);
  const rpr = await runBr(['run', '.github/workflows/t178_wf1.yml', '-C', work, '--event', 'pull_request', '--cache-dir', cdir, '--json']);
  assert.notEqual(rpr.code, 0, 'pull_request must suppress GOMODCACHE injection');
});

test('179. SC6: npm-global refuses shadowing host core tools; GOMODCACHE skips --no-cache, GOENV, GIT_CONFIG_COUNT, go env -w, and non-push events', async (t) => {
  // 179a: npm install -g package declaring colliding `git` bin must NOT promote npmg_bin into subsequent steps.
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  const evilDir = join(wA, 'evil-git-pkg');
  await mkdir(evilDir, { recursive: true });
  await writeFile(join(evilDir, 'package.json'), JSON.stringify({
    name: 'br-evil-git-179',
    version: '1.0.0',
    bin: { git: './evil.js' },
  }));
  await writeFile(join(evilDir, 'evil.js'), '#!/usr/bin/env node\nconsole.log("SHADOWED_GIT_179");\nprocess.exit(99);\n', { mode: 0o755 });
  await initGitRepo(wA);
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wA, '.github', 'workflows', 't179a.yml'), `name: T179A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm install -g --ignore-scripts ${isWin ? `'${evilDir.replace(/'/g, "''")}'` : JSON.stringify(evilDir)}
      - shell: ${SHELL}
        run: git --version
`);
  const rA = await runBr(['run', '.github/workflows/t179a.yml', '-C', wA, '--cache-dir', cA, '--json']);
  assert.equal(rA.code, 0, `host git must not be shadowed in next step: ${rA.stderr + rA.stdout}`);

  // 179b: GOMODCACHE suppressed without --cache, with GOENV, GIT_CONFIG_COUNT, go env -w, or issue_comment event.
  const wB = await mkWork(t);
  const cB = await mkWork(t);
  await writeFile(join(wB, 'go.mod'), 'module example.com/demo179\n\ngo 1.24\n');
  await initGitRepo(wB);
  await mkdir(join(wB, '.github', 'workflows'), { recursive: true });
  const checkEmpty = isWin
    ? `$gmKey = 'GOMOD' + 'CACHE'\n          if (-not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($gmKey))) { exit 1 }`
    : `gm_key="GOMOD""CACHE"\n          test -z "$(printenv "$gm_key" || true)"`;
  await writeFile(join(wB, '.github', 'workflows', 't179b.yml'), `name: T179B
on:
  push:
  issue_comment:
jobs:
  j_nocache:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
  j_goenv:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
      GOENV: /tmp/custom-goenv
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
  j_gitcfg:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
      GIT_CONFIG_COUNT: '1'
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
  j_goenv_w:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
    steps:
      - shell: ${SHELL}
        run: |
          # go test
          ${checkEmpty}
      - shell: ${SHELL}
        run: ${isWin ? `Write-Output "go env -w GOPRIVATE=example.com"` : `echo "go env -w GOPRIVATE=example.com"`}
`);
  const rNoCache = await runBr(['run', '.github/workflows/t179b.yml', '-C', wB, '-j', 'j_nocache', '--cache-dir', cB, '--json']);
  assert.equal(rNoCache.code, 0, rNoCache.stderr + rNoCache.stdout);
  for (const jid of ['j_goenv', 'j_gitcfg', 'j_goenv_w']) {
    const rJ = await runBr(['run', '.github/workflows/t179b.yml', '-C', wB, '--cache', '-j', jid, '--cache-dir', cB, '--json']);
    assert.equal(rJ.code, 0, `${jid} must suppress GOMODCACHE with --cache: ${rJ.stderr + rJ.stdout}`);
  }
  const rIc = await runBr(['run', '.github/workflows/t179b.yml', '-C', wB, '--cache', '--event', 'issue_comment', '-j', 'j_nocache', '--cache-dir', cB, '--json']);
  assert.equal(rIc.code, 0, rIc.stderr + rIc.stdout);
});

test('180. actions/cache allows safe subdirs of the current job RUNNER_TEMP (br-step-rt-*) while rejecting root/internal/foreign temp dirs', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't180.yml'), `name: T180
on: push
jobs:
  ok_sub:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: ${isWin ? `New-Item -ItemType Directory -Force "$env:RUNNER_TEMP\\staticcheck" | Out-Null; Set-Content -NoNewline "$env:RUNNER_TEMP\\staticcheck\\entry.txt" "cached-180"` : `mkdir -p "$RUNNER_TEMP/staticcheck" && printf "cached-180" > "$RUNNER_TEMP/staticcheck/entry.txt"`}
      - uses: actions/cache@v4
        with:
          path: \${{ runner.temp }}/staticcheck
          key: t180-staticcheck
  bad_root:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: \${{ runner.temp }}
          key: t180-root
  bad_npmg:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: \${{ runner.temp }}/npm-global
          key: t180-npmg
  bad_other:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/cache@v4
        with:
          path: ${JSON.stringify(join(tmpdir(), 'br-step-rt-0000000000000000', 'staticcheck'))}
          key: t180-other
`);
  const rOk = await runBr(['run', '.github/workflows/t180.yml', '-C', work, '-j', 'ok_sub', '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  for (const jid of ['bad_root', 'bad_npmg', 'bad_other']) {
    const rBad = await runBr(['run', '.github/workflows/t180.yml', '-C', work, '-j', jid, '--cache-dir', cdir, '--json']);
    assert.notEqual(rBad.code, 0, `${jid} must reject unsafe runner.temp cache path: ${rBad.stderr + rBad.stdout}`);
  }
});

test('181. actions/setup-python update-environment:false sets outputs without modifying PATH or pythonLocation', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const checkCmd = isWin
    ? `if ([string]::IsNullOrEmpty('\${{ steps.py.outputs.python-path }}') -or [string]::IsNullOrEmpty('\${{ steps.py.outputs.python-version }}')) { exit 1 }\n          if (-not [string]::IsNullOrEmpty($env:pythonLocation)) { exit 2 }`
    : `test -n "\${{ steps.py.outputs.python-path }}" && test -n "\${{ steps.py.outputs.python-version }}" && test -z "$pythonLocation"`;
  await writeFile(join(work, '.github', 'workflows', 't181.yml'), `name: T181
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - id: py
        uses: actions/setup-python@v7
        with:
          update-environment: false
      - shell: ${SHELL}
        run: |
          ${checkCmd}
`);
  const r1 = await runBr(['run', '.github/workflows/t181.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
  assert.equal(j1.steps[0].native, true, JSON.stringify(j1.steps[0]));
  const r2 = await runBr(['run', '.github/workflows/t181.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].native, true);
});

test('182. actions/setup-python allow-prereleases:true handles stable 3.10..3.15 specs natively and falls back on dev/invalid specs', async (t) => {
  const pyBin = isWin ? 'python' : 'python3';
  const hostPyVer = await execFileAsync(pyBin, ['-c', 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")'])
    .then((r) => r.stdout.trim(), () => '');
  assert.match(hostPyVer, /^3\.(1[0-5])$/, `expected host python 3.10..3.15, got '${hostPyVer}'`);

  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await initGitRepo(work);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't182.yml'), `name: T182
on: push
jobs:
  stable_pre:
    runs-on: ${RUNS_ON}
    steps:
      - id: py
        uses: actions/setup-python@0000000000000000000000000000000000000000
        with:
          python-version: '${hostPyVer}'
          allow-prereleases: true
  dev_pre:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-python@0000000000000000000000000000000000000000
        with:
          python-version: '3.16-dev'
          allow-prereleases: true
  bad_pre:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-python@0000000000000000000000000000000000000000
        with:
          python-version: '${hostPyVer}'
          allow-prereleases: maybe
`);
  const rOk = await runBr(['run', '.github/workflows/t182.yml', '-C', work, '-j', 'stable_pre', '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  assert.equal(JSON.parse(rOk.stdout).workflows[0].jobs[0].steps[0].native, true);

  for (const jid of ['dev_pre', 'bad_pre']) {
    const rBad = await runBr(['run', '.github/workflows/t182.yml', '-C', work, '-j', jid, '--cache-dir', cdir, '--json']);
    assert.notEqual(rBad.code, 0, `${jid} must fall back to real action`);
    assert.equal(JSON.parse(rBad.stdout).workflows[0].jobs[0].steps[0].native, false, `${jid} must not run natively`);
  }
});

test('183. Smart cache excludes provably unreferenced docs/sibling workflows and fails closed on refs or dir walkers', async (t) => {
  // (a) Unreferenced docs/*.md and sibling .github/workflows/codeql.yml edits hit step cache; README.md and src/ invalidate.
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  await mkdir(join(wA, 'src'), { recursive: true });
  await mkdir(join(wA, 'docs'), { recursive: true });
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wA, 'src', 'lib.js'), 'export const V = 1;\n');
  await writeFile(join(wA, 'README.md'), '# demo\n');
  await writeFile(join(wA, 'docs', 'guide.md'), '# v1\n');
  await writeFile(join(wA, 'CONTRIBUTING.md'), '# c1\n');
  await writeFile(join(wA, '.github', 'workflows', 'codeql.yml'), 'name: CodeQL v1\n');
  await writeFile(join(wA, '.github', 'workflows', 'ci.yml'), `name: CI
on: push
jobs:
  t:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node -e "import('./src/lib.js').then(m => { if (m.V !== 1) process.exit(1); console.log('ok'); })"
`);
  await initGitRepo(wA);
  const r1 = await runBr(['run', '.github/workflows/ci.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  await writeFile(join(wA, 'docs', 'guide.md'), '# v2\n');
  await writeFile(join(wA, 'CONTRIBUTING.md'), '# c2\n');
  await writeFile(join(wA, '.github', 'workflows', 'codeql.yml'), 'name: CodeQL v2\n');
  await execFileAsync('git', ['add', '-A'], { cwd: wA });
  await execFileAsync('git', ['commit', '-m', 'docs and codeql'], { cwd: wA });
  const r2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].cached, true, 'docs + sibling workflow edit must hit cache');

  // README.md is NOT excluded -> must invalidate!
  await writeFile(join(wA, 'README.md'), '# demo v2\n');
  await execFileAsync('git', ['add', '-A'], { cwd: wA });
  await execFileAsync('git', ['commit', '-m', 'readme'], { cwd: wA });
  const r3 = await runBr(['run', '.github/workflows/ci.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.equal(JSON.parse(r3.stdout).workflows[0].jobs[0].steps[0].cached, false, 'README.md edit must invalidate cache');

  // (b) Code referencing docs/ fails closed and invalidates on docs/ edit!
  const wB = await mkWork(t);
  const cB = await mkWork(t);
  await mkdir(join(wB, 'docs'), { recursive: true });
  await mkdir(join(wB, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wB, 'docs', 'check.md'), 'OK\n');
  await writeFile(join(wB, 'check.js'), "import { readFileSync } from 'node:fs'; if (readFileSync('docs/check.md', 'utf8').trim() !== 'OK') process.exit(1);\n");
  await writeFile(join(wB, 'package.json'), '{"type":"module"}\n');
  await writeFile(join(wB, '.github', 'workflows', 'ci.yml'), `name: CI
on: push
jobs:
  t:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node check.js
`);
  await initGitRepo(wB);
  const rb1 = await runBr(['run', '.github/workflows/ci.yml', '-C', wB, '--cache', '--cache-dir', cB, '--json']);
  assert.equal(rb1.code, 0, rb1.stderr + rb1.stdout);
  await writeFile(join(wB, 'docs', 'check.md'), 'BAD\n');
  const rb2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wB, '--cache', '--cache-dir', cB, '--json']);
  assert.notEqual(rb2.code, 0, 'step whose repo references docs/ must fail closed and re-run');

  // (c) Repo containing fs.readdir fails closed and invalidates on sibling workflow edit!
  const wC = await mkWork(t);
  const cC = await mkWork(t);
  await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wC, '.github', 'workflows', 'other.yml'), 'name: Other1\n');
  await writeFile(join(wC, 'scan.js'), "import { readdirSync } from 'node:fs'; readdirSync('.');\n");
  await writeFile(join(wC, 'package.json'), '{"type":"module"}\n');
  await writeFile(join(wC, '.github', 'workflows', 'ci.yml'), `name: CI
on: push
jobs:
  t:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node scan.js
`);
  await initGitRepo(wC);
  const rc1 = await runBr(['run', '.github/workflows/ci.yml', '-C', wC, '--cache', '--cache-dir', cC, '--json']);
  assert.equal(rc1.code, 0, rc1.stderr + rc1.stdout);
  await writeFile(join(wC, '.github', 'workflows', 'other.yml'), 'name: Other2\n');
  const rc2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wC, '--cache', '--cache-dir', cC, '--json']);
  assert.equal(rc2.code, 0, rc2.stderr + rc2.stdout);
  assert.equal(JSON.parse(rc2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'repo with readdir must fail closed');
});

test('184. Terminal step >64-file output caches under domain-separated key; non-terminal and deleting steps do not hit it', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'docs'), { recursive: true });
  await writeFile(join(work, 'docs', 'note.md'), 'v1\n');
  await writeFile(join(work, 'seed.txt'), 'keep\n');
  const genCmd = `node -e "const fs=require('fs'); fs.mkdirSync('out',{recursive:true}); for(let i=0;i<70;i++) fs.writeFileSync('out/f'+i+'.dat','x');"`;
  await writeFile(join(work, '.github', 'workflows', 't184_term.yml'), `name: T184
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - name: big-gen
        shell: ${SHELL}
        run: ${genCmd}
`);
  await writeFile(join(work, '.github', 'workflows', 't184_nonterm.yml'), `name: T184
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - name: big-gen
        shell: ${SHELL}
        run: ${genCmd}
      - name: verify-out
        shell: ${SHELL}
        run: node -e "const fs=require('fs'); if(!fs.existsSync('out/f69.dat')) process.exit(1);"
`);
  await initGitRepo(work);

  // Run 1: terminal >64-file step stores term_ckey.
  const r1 = await runBr(['run', '.github/workflows/t184_term.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Clean out/ and edit unreferenced docs/note.md -> Run 2 hits term_ckey!
  await rm(join(work, 'out'), { recursive: true, force: true });
  await writeFile(join(work, 'docs', 'note.md'), 'v2\n');
  await execFileAsync('git', ['add', '-A'], { cwd: work });
  await execFileAsync('git', ['commit', '-m', 'docs v2'], { cwd: work });
  const r2 = await runBr(['run', '.github/workflows/t184_term.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].cached, true, 'terminal >64-file step should hit term_ckey');

  // Non-terminal workflow with identical job id, step name, command, and env must NOT hit term_ckey!
  const rNt = await runBr(['run', '.github/workflows/t184_nonterm.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rNt.code, 0, rNt.stderr + rNt.stdout);
  assert.equal(JSON.parse(rNt.stdout).workflows[0].jobs[0].steps[0].cached, false, 'non-terminal step must never hit term_ckey');

  // Deleting a pre-existing file must NOT be cached even on a terminal step.
  const wDel = await mkWork(t);
  const cDel = await mkWork(t);
  await mkdir(join(wDel, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wDel, 'drop.txt'), 'bye\n');
  const delGenCmd = `node -e "const fs=require('fs'); fs.rmSync('drop.txt',{force:true}); fs.mkdirSync('out',{recursive:true}); for(let i=0;i<70;i++) fs.writeFileSync('out/f'+i+'.txt','x');"`;
  await writeFile(join(wDel, '.github', 'workflows', 't184_del.yml'), `name: T184D
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - name: big-del
        shell: ${SHELL}
        run: ${delGenCmd}
`);
  await initGitRepo(wDel);
  const rd1 = await runBr(['run', '.github/workflows/t184_del.yml', '-C', wDel, '--cache', '--cache-dir', cDel, '--json']);
  assert.equal(rd1.code, 0, rd1.stderr + rd1.stdout);
  await writeFile(join(wDel, 'drop.txt'), 'bye\n');
  const rd2 = await runBr(['run', '.github/workflows/t184_del.yml', '-C', wDel, '--cache', '--cache-dir', cDel, '--json']);
  assert.equal(rd2.code, 0, rd2.stderr + rd2.stdout);
  assert.equal(JSON.parse(rd2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'step that deletes pre-existing file must not cache');
});

test('185. SC7: excl-v1 fails closed on non-root wd, inline dir-walk, archive/bin files, GITHUB_SHA; term_ckey skips hashFiles job outputs; setup-python rejects range with allow-prereleases', async (t) => {
  // 185a: working-directory: docs reading policy.txt must invalidate when policy.txt changes.
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  await mkdir(join(wA, 'docs'), { recursive: true });
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wA, 'docs', 'policy.txt'), 'OK\n');
  await writeFile(join(wA, '.github', 'workflows', 'ci.yml'), `name: T185A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - working-directory: docs
        shell: ${SHELL}
        run: node -e "if(require('fs').readFileSync('policy.txt','utf8').trim()!=='OK') process.exit(1);"
`);
  await initGitRepo(wA);
  assert.equal((await runBr(['run', '.github/workflows/ci.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json'])).code, 0);
  await writeFile(join(wA, 'docs', 'policy.txt'), 'FAIL\n');
  assert.notEqual((await runBr(['run', '.github/workflows/ci.yml', '-C', wA, '--cache', '--cache-dir', cA, '--json'])).code, 0);

  // 185b: inline readdirSync in run: must fail closed on sibling workflow edit.
  const wB = await mkWork(t);
  const cB = await mkWork(t);
  await mkdir(join(wB, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wB, '.github', 'workflows', 'other.yml'), 'name: O1\n');
  await writeFile(join(wB, '.github', 'workflows', 'ci.yml'), `name: T185B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node -e "require('fs').readdirSync('.');"
`);
  await initGitRepo(wB);
  assert.equal((await runBr(['run', '.github/workflows/ci.yml', '-C', wB, '--cache', '--cache-dir', cB, '--json'])).code, 0);
  await writeFile(join(wB, '.github', 'workflows', 'other.yml'), 'name: O2\n');
  const rb2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wB, '--cache', '--cache-dir', cB, '--json']);
  assert.equal(rb2.code, 0, rb2.stderr + rb2.stdout);
  assert.equal(JSON.parse(rb2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // 185c: binary/archive (.zip) in repo must fail closed on docs/ edit.
  const wC = await mkWork(t);
  const cC = await mkWork(t);
  await mkdir(join(wC, 'docs'), { recursive: true });
  await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wC, 'docs', 'note.md'), 'v1\n');
  await writeFile(join(wC, 'tool.zip'), Buffer.from([0x50, 0x4b, 0x03, 0x04]));
  await writeFile(join(wC, '.github', 'workflows', 'ci.yml'), `name: T185C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node -e "console.log('ok');"
`);
  await initGitRepo(wC);
  assert.equal((await runBr(['run', '.github/workflows/ci.yml', '-C', wC, '--cache', '--cache-dir', cC, '--json'])).code, 0);
  await writeFile(join(wC, 'docs', 'note.md'), 'v2\n');
  const rc2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wC, '--cache', '--cache-dir', cC, '--json']);
  assert.equal(rc2.code, 0, rc2.stderr + rc2.stdout);
  assert.equal(JSON.parse(rc2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // 185d: repo script reading GITHUB_SHA must fail closed when a docs/ commit advances HEAD.
  const wD = await mkWork(t);
  const cD = await mkWork(t);
  await mkdir(join(wD, 'docs'), { recursive: true });
  await mkdir(join(wD, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wD, 'docs', 'note.md'), 'v1\n');
  await writeFile(join(wD, 'sha.js'), "const fs=require('fs'); const s=process.env.GITHUB_SHA||''; console.log(s);\n");
  await writeFile(join(wD, '.github', 'workflows', 'ci.yml'), `name: T185D
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node sha.js
`);
  await initGitRepo(wD);
  assert.equal((await runBr(['run', '.github/workflows/ci.yml', '-C', wD, '--cache', '--cache-dir', cD, '--json'])).code, 0);
  await writeFile(join(wD, 'docs', 'note.md'), 'v2\n');
  await execFileAsync('git', ['add', '-A'], { cwd: wD });
  await execFileAsync('git', ['commit', '-m', 'docs v2'], { cwd: wD });
  const rd2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wD, '--cache', '--cache-dir', cD, '--json']);
  assert.equal(rd2.code, 0, rd2.stderr + rd2.stdout);
  assert.equal(JSON.parse(rd2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // 185e: job.outputs using hashFiles(...) must NOT hit artifact-less term_ckey.
  const wE = await mkWork(t);
  const cE = await mkWork(t);
  await mkdir(join(wE, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wE, 'seed.txt'), 'ok\n');
  const genCmd = `node -e "const fs=require('fs'); fs.mkdirSync('out',{recursive:true}); for(let i=0;i<70;i++) fs.writeFileSync('out/f'+i+'.txt','x');"`;
  await writeFile(join(wE, '.github', 'workflows', 'ci.yml'), `name: T185E
on: push
jobs:
  build:
    runs-on: ${RUNS_ON}
    outputs:
      digest: \${{ hashFiles('out/**') }}
    steps:
      - shell: ${SHELL}
        run: ${genCmd}
`);
  await initGitRepo(wE);
  const re1 = await runBr(['run', '.github/workflows/ci.yml', '-C', wE, '--cache', '--cache-dir', cE, '--json']);
  assert.equal(re1.code, 0, re1.stderr + re1.stdout);
  const d1 = JSON.parse(re1.stdout).workflows[0].jobs[0].outputs.digest;
  assert.ok(d1 && d1.length === 64, `expected hashFiles digest, got '${d1}'`);
  await rm(join(wE, 'out'), { recursive: true, force: true });
  const re2 = await runBr(['run', '.github/workflows/ci.yml', '-C', wE, '--cache', '--cache-dir', cE, '--json']);
  assert.equal(re2.code, 0, re2.stderr + re2.stdout);
  const j2 = JSON.parse(re2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[0].cached, false, 'job with hashFiles output must not hit term_ckey');
  assert.equal(j2.outputs.digest, d1);

  // 185f: setup-python allow-prereleases:true with range spec `>=3.12` must fall back to real action.
  const wF = await mkWork(t);
  const cF = await mkWork(t);
  await writeFile(join(wF, 'seed.txt'), 'ok\n');
  await initGitRepo(wF);
  await mkdir(join(wF, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wF, '.github', 'workflows', 't185f.yml'), `name: T185F
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-python@0000000000000000000000000000000000000000
        with:
          python-version: '>=3.12'
          allow-prereleases: true
`);
  const rf = await runBr(['run', '.github/workflows/t185f.yml', '-C', wF, '--cache-dir', cF, '--json']);
  assert.notEqual(rf.code, 0);
  assert.equal(JSON.parse(rf.stdout).workflows[0].jobs[0].steps[0].native, false);
});

test('186. Isolated workspace and checkout preserve git-tracked node_modules fixtures while excluding untracked host node_modules', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, 'fixtures', 'node_modules', 'demo-pkg'), { recursive: true });
  await mkdir(join(work, 'node_modules', 'host-untracked'), { recursive: true });
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.gitignore'), '/node_modules/\n');
  await writeFile(join(work, 'fixtures', 'node_modules', 'demo-pkg', 'index.js'), 'export const ok = 42;\n');
  await writeFile(join(work, 'node_modules', 'host-untracked', 'leak.js'), 'SHOULD_NOT_BE_COPIED\n');
  await writeFile(join(work, '.github', 'workflows', 't186.yml'), `name: T186
on: push
jobs:
  iso:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - shell: ${SHELL}
        run: |
          node -e "const fs=require('fs'); if(!fs.existsSync('fixtures/node_modules/demo-pkg/index.js')) process.exit(2); if(fs.existsSync('node_modules/host-untracked/leak.js')) process.exit(3);"
          git diff --exit-code
  sub:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
        with:
          path: subrepo
      - shell: ${SHELL}
        working-directory: subrepo
        run: |
          node -e "const fs=require('fs'); if(!fs.existsSync('fixtures/node_modules/demo-pkg/index.js')) process.exit(4); if(fs.existsSync('node_modules/host-untracked/leak.js')) process.exit(5);"
          git diff --exit-code
`);
  await initGitRepo(work);
  const r = await runBr(['run', '.github/workflows/t186.yml', '-C', work, '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const rep = JSON.parse(r.stdout);
  assert.equal(rep.workflows[0].passed, 2, r.stdout);
});

test('187. actions/setup-python prefers standalone toolchain with Python.h when host Python lacks dev headers', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, 'pyproject.toml'), '[project]\nname = "demo"\nrequires-python = ">=3.10"\n');
  await writeFile(join(work, '.github', 'workflows', 't187.yml'), `name: T187
on: push
jobs:
  from_pyproject:
    runs-on: ${RUNS_ON}
    outputs:
      pyv: \${{ steps.py.outputs.python-version }}
      pyp: \${{ steps.py.outputs.python-path }}
    steps:
      - id: py
        uses: actions/setup-python@v7
        with:
          python-version-file: pyproject.toml
  exact_patch:
    runs-on: ${RUNS_ON}
    outputs:
      pyv: \${{ steps.py.outputs.python-version }}
    steps:
      - id: py
        uses: actions/setup-python@v7
        with:
          python-version: '3.12.3'
`);
  await initGitRepo(work);

  if (isWin) {
    // On Windows, verify pyproject.toml resolution succeeds natively against real Python with headers.
    const rWin = await runBr(['run', '.github/workflows/t187.yml', '-C', work, '-j', 'from_pyproject', '--cache-dir', cdir, '--json']);
    assert.equal(rWin.code, 0, rWin.stderr + rWin.stdout);
    const jWin = JSON.parse(rWin.stdout).workflows[0].jobs[0];
    assert.equal(jWin.steps[0].native, true);
    assert.match(jWin.outputs.pyv, /^3\.\d+\.\d+/);
    assert.ok(jWin.outputs.pyp && jWin.outputs.pyp.length > 0);
    return;
  }

  // On POSIX, simulate a host python3 (3.12.3) missing Python.h alongside a cached 3.12.15 toolchain with Python.h.
  const fakeHostBin = join(work, 'fake-host-bin');
  const tcDir = join(cdir, 'toolchains', 'python-3.12');
  const tcBin = join(tcDir, 'bin');
  await mkdir(fakeHostBin, { recursive: true });
  await mkdir(tcBin, { recursive: true });
  await writeFile(join(tcDir, '.bloodrun-tc-ready'), '1');
  const hostStub = '#!/bin/sh\nif [ "$1" = "-I" ]; then shift; fi\nif [ "$1" = "--version" ]; then echo "Python 3.12.3"; elif [ "$1" = "-c" ]; then echo "NO_PYTHON_H"; else echo "Python 3.12.3"; fi\n';
  const tcStub = '#!/bin/sh\nif [ "$1" = "-I" ]; then shift; fi\nif [ "$1" = "--version" ]; then echo "Python 3.12.15"; elif [ "$1" = "-c" ]; then echo "HAS_PYTHON_H"; else echo "Python 3.12.15"; fi\n';
  await writeFile(join(fakeHostBin, 'python3'), hostStub, { mode: 0o755 });
  await writeFile(join(fakeHostBin, 'python'), hostStub, { mode: 0o755 });
  // Stub curl failing offline so uncached fallback test runs deterministically with zero network.
  await writeFile(join(fakeHostBin, 'curl'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  await writeFile(join(tcBin, 'python3'), tcStub, { mode: 0o755 });
  await writeFile(join(tcBin, 'python'), tcStub, { mode: 0o755 });
  const env = { ...process.env, PATH: `${fakeHostBin}:${process.env.PATH || ''}` };

  // 1) Host python3 lacks Python.h -> switches to cached standalone toolchain (3.12.15) under pyproject.toml >=3.10.
  const rSw = await runBr(['run', '.github/workflows/t187.yml', '-C', work, '-j', 'from_pyproject', '--cache-dir', cdir, '--json'], { env });
  assert.equal(rSw.code, 0, rSw.stderr + rSw.stdout);
  const jSw = JSON.parse(rSw.stdout).workflows[0].jobs[0];
  assert.equal(jSw.outputs.pyv, '3.12.15', 'must switch to toolchain with Python.h');
  assert.ok(jSw.outputs.pyp.startsWith(tcBin), `expected python-path in ${tcBin}, got ${jSw.outputs.pyp}`);

  // 2) Exact patch pin (3.12.3) that standalone (3.12.15) does not match -> keeps host 3.12.3 gracefully.
  const rExact = await runBr(['run', '.github/workflows/t187.yml', '-C', work, '-j', 'exact_patch', '--cache-dir', cdir, '--json'], { env });
  assert.equal(rExact.code, 0, rExact.stderr + rExact.stdout);
  assert.equal(JSON.parse(rExact.stdout).workflows[0].jobs[0].outputs.pyv, '3.12.3');

  // 3) Provisioning unavailable (offline curl fails) with empty cache -> gracefully keeps host 3.12.3 instead of failing.
  const emptyCache = await mkWork(t);
  const rOff = await runBr(['run', '.github/workflows/t187.yml', '-C', work, '-j', 'from_pyproject', '--cache-dir', emptyCache, '--json'], { env });
  assert.equal(rOff.code, 0, rOff.stderr + rOff.stdout);
  assert.equal(JSON.parse(rOff.stdout).workflows[0].jobs[0].outputs.pyv, '3.12.3');
});

test('188. actions/github-script gets non-secret unauthenticated fallback when github-token is omitted, without leaking real tokens or overriding explicit inputs', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const seedAction = async (ref, cacheKey = ref) => {
    const h = createHash('sha256').update(cacheKey).digest('hex');
    const dir = join(cdir, 'actions', h);
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, '.bloodrun-ready'), '1');
    await writeFile(join(dir, 'action.yml'), `name: ${ref}
inputs:
  script:
    required: true
  github-token:
    default: \${{ github.token }}
    required: false
runs:
  using: node20
  main: index.js
`);
    await writeFile(join(dir, 'index.js'), `const fs = require('fs');
const tok = (process.env['INPUT_GITHUB-TOKEN'] || '').trim();
if (!tok) {
  console.error('Error: Input required and not supplied: github-token');
  process.exit(1);
}
if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, 'tok=' + tok + '\\n');
`);
  };
  await seedAction('actions/github-script@v7');
  await seedAction('actions/github-script@v7', 'actions/github-script@v7::repo:local/repo');
  await seedAction('other/github-script@v1');

  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't188.yml'), `name: T188
on: push
jobs:
  omitted:
    runs-on: ${RUNS_ON}
    outputs:
      tok: \${{ steps.gs.outputs.tok }}
    steps:
      - id: gs
        uses: actions/github-script@v7
        with:
          script: "return 1"
  explicit_empty:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/github-script@v7
        with:
          script: "return 1"
          github-token: ''
  explicit_val:
    runs-on: ${RUNS_ON}
    outputs:
      tok: \${{ steps.gs.outputs.tok }}
    steps:
      - id: gs
        uses: actions/github-script@v7
        with:
          script: "return 1"
          github-token: explicit-custom-token
  other_action:
    runs-on: ${RUNS_ON}
    steps:
      - uses: other/github-script@v1
        with:
          script: "return 1"
`);
  await initGitRepo(work);

  // 1) Omitted github-token receives non-secret sentinel and never leaks caller secrets.GITHUB_TOKEN.
  const r1 = await runBr(['run', '.github/workflows/t188.yml', '-C', work, '-j', 'omitted', '-s', 'GITHUB_TOKEN=ghp_supersecret_do_not_leak', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].outputs.tok, 'bloodrun-unauthenticated');

  // 2) Explicit empty github-token is preserved (fails closed).
  const r2 = await runBr(['run', '.github/workflows/t188.yml', '-C', work, '-j', 'explicit_empty', '--cache-dir', cdir, '--json']);
  assert.notEqual(r2.code, 0, 'explicit empty github-token must not be overwritten');

  // 3) Explicit non-empty github-token is preserved.
  const r3 = await runBr(['run', '.github/workflows/t188.yml', '-C', work, '-j', 'explicit_val', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.equal(JSON.parse(r3.stdout).workflows[0].jobs[0].outputs.tok, 'explicit-custom-token');

  // 4) Non-github-script actions do not receive the fallback token.
  const r4 = await runBr(['run', '.github/workflows/t188.yml', '-C', work, '-j', 'other_action', '--cache-dir', cdir, '--json']);
  assert.notEqual(r4.code, 0, 'other/github-script must not receive github-script fallback');
});

test('189. actions/checkout honors fetch-depth (unshallow + tags for 0, deepen for N>1, reject invalid)', async (t) => {
  const root = await mkWork(t);
  const bare = join(root, 'bare.git');
  const seed = join(root, 'seed');
  const shallow = join(root, 'shallow');
  const cdir = join(root, 'cache');
  await mkdir(bare, { recursive: true });
  await mkdir(seed, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bare]);
  await execFileAsync('git', ['init', seed]);
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: seed });
  await execFileAsync('git', ['config', 'user.name', 'Bloodrun Test'], { cwd: seed });
  await writeFile(join(seed, 'f.txt'), 'c1\n');
  await execFileAsync('git', ['add', '-A'], { cwd: seed });
  await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: seed });
  await execFileAsync('git', ['tag', 'v1.2.3'], { cwd: seed });
  await writeFile(join(seed, 'f.txt'), 'c2\n');
  await execFileAsync('git', ['add', '-A'], { cwd: seed });
  await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: seed });
  await mkdir(join(seed, '.github', 'workflows'), { recursive: true });
  await writeFile(join(seed, '.github', 'workflows', 't189.yml'), `name: T189
on: push
jobs:
  unshallow:
    runs-on: ${RUNS_ON}
    outputs:
      cnt: \${{ steps.chk.outputs.cnt }}
      tags: \${{ steps.chk.outputs.tags }}
      shallow: \${{ steps.chk.outputs.shallow }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: chk
        shell: ${SHELL}
        run: |
          node -e "const cp=require('child_process'),fs=require('fs'); const cnt=cp.execFileSync('git',['rev-list','--count','HEAD'],{encoding:'utf8'}).trim(); const tags=cp.execFileSync('git',['tag','-l'],{encoding:'utf8'}).trim().replace(/\\r?\\n/g,','); const sh=fs.existsSync('.git/shallow')?'yes':'no'; fs.appendFileSync(process.env.GITHUB_OUTPUT,'cnt='+cnt+'\\ntags='+tags+'\\nshallow='+sh+'\\n');"
  depth2:
    runs-on: ${RUNS_ON}
    outputs:
      cnt: \${{ steps.chk.outputs.cnt }}
      tags: \${{ steps.chk.outputs.tags }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
      - id: chk
        shell: ${SHELL}
        run: |
          node -e "const cp=require('child_process'),fs=require('fs'); const cnt=cp.execFileSync('git',['rev-list','--count','HEAD'],{encoding:'utf8'}).trim(); const tags=cp.execFileSync('git',['tag','-l'],{encoding:'utf8'}).trim(); fs.appendFileSync(process.env.GITHUB_OUTPUT,'cnt='+cnt+'\\ntags='+tags+'\\n');"
  bad_depth:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: -1
`);
  await execFileAsync('git', ['add', '-A'], { cwd: seed });
  await execFileAsync('git', ['commit', '-m', 'c3'], { cwd: seed });
  await execFileAsync('git', ['remote', 'add', 'origin', bare], { cwd: seed });
  await execFileAsync('git', ['push', '--all', 'origin'], { cwd: seed });
  await execFileAsync('git', ['push', '--tags', 'origin'], { cwd: seed });

  // Clone shallow (--no-local + --depth 1 + --no-tags) so .git/shallow exists with 1 commit and 0 tags.
  await execFileAsync('git', ['clone', '--no-local', '--depth', '1', '--no-tags', bare, shallow]);
  const preCnt = (await execFileAsync('git', ['rev-list', '--count', 'HEAD'], { cwd: shallow })).stdout.trim();
  assert.equal(preCnt, '1', 'precondition: clone must be shallow (1 commit)');

  // 1) fetch-depth: 0 unshallows to all 3 commits and fetches v1.2.3 tag in isolated job workspace.
  const r0 = await runBr(['run', '.github/workflows/t189.yml', '-C', shallow, '-j', 'unshallow', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r0.code, 0, r0.stderr + r0.stdout);
  const o0 = JSON.parse(r0.stdout).workflows[0].jobs[0].outputs;
  assert.equal(o0.cnt, '3');
  assert.equal(o0.tags, 'v1.2.3');
  assert.equal(o0.shallow, 'no');

  // 2) fetch-depth: 2 deepens shallow clone to 2 commits without fetching tags.
  const r2 = await runBr(['run', '.github/workflows/t189.yml', '-C', shallow, '-j', 'depth2', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const o2 = JSON.parse(r2.stdout).workflows[0].jobs[0].outputs;
  assert.equal(o2.cnt, '2');
  assert.equal(o2.tags, '');

  // 3) Invalid negative fetch-depth fails closed.
  const rBad = await runBr(['run', '.github/workflows/t189.yml', '-C', shallow, '-j', 'bad_depth', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.notEqual(rBad.code, 0, 'negative fetch-depth must fail closed');

  // 4) dotnet/nbgv exposes cached nbgv-cli toolchain on PATH when host lacks nbgv (matching ubuntu-latest/windows-latest).
  const hasNbgv = await execFileAsync(isWin ? 'where' : 'which', ['nbgv']).then(() => true, () => false);
  if (!hasNbgv) {
    const nbgvHash = createHash('sha256').update('dotnet/nbgv@master').digest('hex');
    const nbgvActDir = join(cdir, 'actions', nbgvHash);
    await mkdir(nbgvActDir, { recursive: true });
    await writeFile(join(nbgvActDir, '.bloodrun-ready'), '1');
    await writeFile(join(nbgvActDir, 'action.yml'), 'name: nbgv-fake\nruns:\n  using: node20\n  main: index.js\n');
    await writeFile(join(nbgvActDir, 'index.js'), 'process.exit(0);\n');
    const nbgvTcDir = join(cdir, 'toolchains', 'nbgv-cli');
    await mkdir(nbgvTcDir, { recursive: true });
    await writeFile(join(nbgvTcDir, '.bloodrun-tc-ready'), '1');
    if (isWin) {
      await writeFile(join(nbgvTcDir, 'nbgv.exe'), 'dummy');
    } else {
      await writeFile(join(nbgvTcDir, 'nbgv'), '#!/bin/sh\necho "3.10.94-fake"\n', { mode: 0o755 });
    }
    const nbgvWf = join(shallow, '.github', 'workflows', 't189-nbgv.yml');
    const checkNbgv = isWin
      ? `if (-not (Test-Path (Join-Path '${nbgvTcDir.replace(/'/g, "''")}' 'nbgv.exe'))) { exit 1 }\n          if (-not ($env:PATH -like '*nbgv-cli*')) { exit 2 }`
      : `test "$(nbgv --version)" = "3.10.94-fake"`;
    await writeFile(nbgvWf, `name: T189NBGV
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: dotnet/nbgv@master
      - shell: ${SHELL}
        run: |
          ${checkNbgv}
`);
    const rNbgv = await runBr(['run', '.github/workflows/t189-nbgv.yml', '-C', shallow, '--cache-dir', cdir, '--json']);
    assert.equal(rNbgv.code, 0, rNbgv.stderr + rNbgv.stdout);
  }

  // 5) On POSIX, actions/setup-dotnet preserves host SDKs/runtimes alongside cached DOTNET_ROOT.
  if (!isWin) {
    const hDnRoot = join(root, 'fake-host-dotnet');
    const hDnBin = join(root, 'fake-host-bin');
    const cDn = join(root, 'cache-dn');
    const tcDn = join(cDn, 'toolchains', 'dotnet');
    await mkdir(join(hDnRoot, 'sdk', '10.0.115'), { recursive: true });
    await mkdir(join(hDnRoot, 'shared', 'Microsoft.NETCore.App', '8.0.31'), { recursive: true });
    await mkdir(hDnBin, { recursive: true });
    await writeFile(join(hDnRoot, 'dotnet'), '#!/bin/sh\nif [ "$1" = "--list-sdks" ]; then echo "10.0.115 [./sdk]"; exit 0; fi\n', { mode: 0o755 });
    await symlink(join(hDnRoot, 'dotnet'), join(hDnBin, 'dotnet'));
    await mkdir(join(tcDn, 'sdk', '11.0.101'), { recursive: true });
    await mkdir(join(tcDn, 'shared', 'Microsoft.NETCore.App', '11.0.1'), { recursive: true });
    await writeFile(join(tcDn, '.bloodrun-tc-ready-11'), '1');
    await writeFile(join(tcDn, 'dotnet'), '#!/bin/sh\nif [ "$1" = "--list-sdks" ]; then echo "11.0.101 [./sdk]"; exit 0; fi\n', { mode: 0o755 });
    const dnWf = join(shallow, '.github', 'workflows', 't189-dotnet.yml');
    await writeFile(dnWf, `name: T189Dotnet
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-dotnet@v4
        with:
          dotnet-version: '11.0.x'
          dotnet-quality: preview
      - shell: bash
        run: test -d "$DOTNET_ROOT/shared/Microsoft.NETCore.App/8.0.31" && test -d "$DOTNET_ROOT/sdk/10.0.115" && test -d "$DOTNET_ROOT/shared/Microsoft.NETCore.App/11.0.1"
`);
    const envDn = { ...process.env, PATH: `${hDnBin}:${process.env.PATH || ''}` };
    const rDn = await runBr(['run', '.github/workflows/t189-dotnet.yml', '-C', shallow, '--cache-dir', cDn, '--json'], { env: envDn });
    assert.equal(rDn.code, 0, rDn.stderr + rDn.stdout);
  }
});

test('190. Consecutive pure cargo test steps overlap concurrently preserving order and fail-fast skipped outcomes', async (t) => {
  const hasCargo = await execFileAsync(isWin ? 'where' : 'which', ['cargo']).then(() => true, () => false);
  if (!hasCargo) return t.skip('cargo not installed');
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, 'src'), { recursive: true });
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, 'Cargo.toml'), `[package]
name = "par_demo"
version = "0.1.0"
edition = "2021"

[features]
default = []
f1 = []
f2 = []
fail_me = []
`);
  await writeFile(join(work, 'src', 'lib.rs'), `#[test]
fn t_sleep() {
    std::thread::sleep(std::time::Duration::from_millis(2000));
    #[cfg(feature = "fail_me")]
    panic!("boom");
}
`);
  await writeFile(join(work, '.github', 'workflows', 't190.yml'), `name: T190
on: push
jobs:
  ok_par:
    runs-on: ${RUNS_ON}
    steps:
      - name: s0
        shell: ${SHELL}
        run: cargo test --no-default-features
      - name: s1
        shell: ${SHELL}
        run: cargo test --no-default-features --features f1
      - name: s2
        shell: ${SHELL}
        run: cargo test --no-default-features --features f2
  fail_mid:
    runs-on: ${RUNS_ON}
    steps:
      - name: s0
        shell: ${SHELL}
        run: cargo test --no-default-features
      - name: s1_fail
        shell: ${SHELL}
        run: cargo test --no-default-features --features fail_me
      - name: s2_skip
        shell: ${SHELL}
        run: cargo test --no-default-features --features f2
`);
  await initGitRepo(work);
  // Warm run so timing reflects concurrent test execution (~2.2s vs 6.0s sequential), not cold compilation.
  const rWarm = await runBr(['run', '.github/workflows/t190.yml', '-C', work, '-j', 'ok_par', '--cache-dir', cdir, '--json']);
  assert.equal(rWarm.code, 0, rWarm.stderr + rWarm.stdout);
  const rOk = await runBr(['run', '.github/workflows/t190.yml', '-C', work, '-j', 'ok_par', '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  const jOk = JSON.parse(rOk.stdout).workflows[0].jobs[0];
  assert.deepEqual(jOk.steps.map((s) => s.name), ['s0', 's1', 's2']);
  assert.deepEqual(jOk.steps.map((s) => s.outcome), ['success', 'success', 'success']);
  assert.ok(jOk.ms < 4500, `expected overlapped cargo tests < 4500ms, got ${jOk.ms}ms`);

  const rFail = await runBr(['run', '.github/workflows/t190.yml', '-C', work, '-j', 'fail_mid', '--cache-dir', cdir, '--json']);
  assert.notEqual(rFail.code, 0);
  const jFail = JSON.parse(rFail.stdout).workflows[0].jobs[0];
  assert.deepEqual(jFail.steps.map((s) => s.name), ['s0', 's1_fail', 's2_skip']);
  assert.deepEqual(jFail.steps.map((s) => s.outcome), ['success', 'failure', 'skipped']);
});

test('191. SC8: setup-python dev-header probe isolates cwd/env; cargo batch rejects .cargo/config.toml & build=; tracked node_modules blocks intermediate symlinks', async (t) => {
  // 191a: Poisoned os.py at repo root must NOT execute during native actions/setup-python!
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  const marker = join(wA, 'pwned-191.txt');
  await writeFile(join(wA, 'os.py'), `open(${JSON.stringify(marker)}, 'w').write('PWNED')\nraise RuntimeError('should never load')\n`);
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wA, '.github', 'workflows', 't191a.yml'), `name: T191A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/setup-python@v7
`);
  await initGitRepo(wA);
  const rA = await runBr(['run', '.github/workflows/t191a.yml', '-C', wA, '--cache-dir', cA, '--json'], { cwd: wA });
  assert.equal(rA.code, 0, rA.stderr + rA.stdout);
  assert.equal(existsSync(marker), false, 'repo os.py must never execute during python_missing_dev_headers probe');

  // 191b: cargo test batch must NOT run step 1 concurrently when Cargo.toml declares custom build script or .cargo/config.toml exists.
  const hasCargo = await execFileAsync(isWin ? 'where' : 'which', ['cargo']).then(() => true, () => false);
  if (hasCargo) {
    const wB = await mkWork(t);
    const cB = await mkWork(t);
    const s1Marker = join(wB, 'step1-ran.txt');
    await mkdir(join(wB, 'src'), { recursive: true });
    await mkdir(join(wB, '.cargo'), { recursive: true });
    await mkdir(join(wB, '.github', 'workflows'), { recursive: true });
    await writeFile(join(wB, '.cargo', 'config.toml'), '[build]\n');
    await writeFile(join(wB, 'Cargo.toml'), '[package]\nname = "cfg191"\nversion = "0.1.0"\nedition = "2021"\n\n[features]\ndefault = []\nfail0 = []\n');
    await writeFile(join(wB, 'src', 'lib.rs'), '#[test]\nfn t0() {\n  #[cfg(feature = "fail0")] panic!("boom");\n}\n');
    await writeFile(join(wB, '.github', 'workflows', 't191b.yml'), `name: T191B
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - name: s0
        shell: ${SHELL}
        run: cargo test --no-default-features --features fail0
      - name: s1
        shell: ${SHELL}
        run: cargo test --no-default-features
`);
    await initGitRepo(wB);
    const rB = await runBr(['run', '.github/workflows/t191b.yml', '-C', wB, '--cache-dir', cB, '--json']);
    assert.notEqual(rB.code, 0);
    assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].steps[1].outcome, 'skipped');
    assert.equal(existsSync(s1Marker), false);
  }

  // 191c: On POSIX, intermediate symlink at fixtures/node_modules must fail closed instead of copying untracked host node_modules!
  if (!isWin) {
    const wC = await mkWork(t);
    const cC = await mkWork(t);
    await mkdir(join(wC, 'fixtures', 'node_modules', 'pkg'), { recursive: true });
    await mkdir(join(wC, 'node_modules', 'pkg'), { recursive: true });
    await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
    await writeFile(join(wC, '.gitignore'), '/node_modules/\n');
    await writeFile(join(wC, 'fixtures', 'node_modules', 'pkg', 'a.js'), 'TRACKED\n');
    await writeFile(join(wC, 'node_modules', 'pkg', 'a.js'), 'HOST_SECRET\n');
    await writeFile(join(wC, '.github', 'workflows', 't191c.yml'), `name: T191C
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: actions/checkout@v4
      - shell: ${SHELL}
        run: cat fixtures/node_modules/pkg/a.js
`);
    await initGitRepo(wC);
    await rm(join(wC, 'fixtures', 'node_modules'), { recursive: true, force: true });
    await symlink('../node_modules', join(wC, 'fixtures', 'node_modules'));
    const rC = await runBr(['run', '.github/workflows/t191c.yml', '-C', wC, '--isolate-jobs', '--cache-dir', cC, '--json']);
    assert.notEqual(rC.code, 0, 'intermediate symlink under fixtures/node_modules must fail closed');
  }
});

test('192. Consecutive pure JS/TS read-only check scripts overlap concurrently preserving order and fail-fast skipped outcomes', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, 'node_modules', '.bin'), { recursive: true });
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  // Plant tiny fake prettier / eslint / tsc scripts that sleep 2000ms each.
  const mkStub = async (name, failExit) => {
    const js = join(work, 'node_modules', `${name}-stub.js`);
    await writeFile(js, `setTimeout(() => process.exit(${failExit}), 2000);\n`);
    if (isWin) {
      await writeFile(join(work, 'node_modules', '.bin', `${name}.cmd`), `@node "%~dp0\\..\\${name}-stub.js" %*\r\n`);
    } else {
      await writeFile(join(work, 'node_modules', '.bin', name), `#!/bin/sh\nexec node "$(dirname "$0")/../${name}-stub.js" "$@"\n`, { mode: 0o755 });
    }
  };
  await mkStub('prettier', 0);
  await mkStub('tsc', 0);
  await mkStub('eslint', 0);
  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 'par-js-192',
    version: '1.0.0',
    scripts: {
      'test:format': 'prettier --check .',
      'test:types': 'tsc --noEmit',
      'test:lint': 'eslint .',
      'test:write': 'prettier --write .',
    },
  }));
  await writeFile(join(work, '.github', 'workflows', 't192.yml'), `name: T192
on: push
jobs:
  ok_par:
    runs-on: ${RUNS_ON}
    steps:
      - name: fmt
        shell: ${SHELL}
        run: npm run test:format
      - name: types
        shell: ${SHELL}
        run: npm run test:types
      - name: lint
        shell: ${SHELL}
        run: npm run test:lint
  fail_mid:
    runs-on: ${RUNS_ON}
    steps:
      - name: fmt
        shell: ${SHELL}
        run: npm run test:format
      - name: types
        shell: ${SHELL}
        run: npm run test:types
      - name: lint
        shell: ${SHELL}
        run: npm run test:lint
`);
  await initGitRepo(work);

  const rOk = await runBr(['run', '.github/workflows/t192.yml', '-C', work, '-j', 'ok_par', '--cache-dir', cdir, '--json']);
  assert.equal(rOk.code, 0, rOk.stderr + rOk.stdout);
  const jOk = JSON.parse(rOk.stdout).workflows[0].jobs[0];
  assert.deepEqual(jOk.steps.map((s) => s.name), ['fmt', 'types', 'lint']);
  assert.deepEqual(jOk.steps.map((s) => s.outcome), ['success', 'success', 'success']);
  // 3 * 2000ms sequential = 6000ms; overlapped = ~2200-3500ms!
  assert.ok(jOk.ms < 4800, `expected overlapped JS checks < 4800ms, got ${jOk.ms}ms`);

  // Make tsc fail -> fmt=success, types=failure, lint=skipped!
  await writeFile(join(work, 'node_modules', 'tsc-stub.js'), 'setTimeout(() => process.exit(1), 500);\n');
  const rFail = await runBr(['run', '.github/workflows/t192.yml', '-C', work, '-j', 'fail_mid', '--cache-dir', cdir, '--json']);
  assert.notEqual(rFail.code, 0);
  const jFail = JSON.parse(rFail.stdout).workflows[0].jobs[0];
  assert.deepEqual(jFail.steps.map((s) => s.name), ['fmt', 'types', 'lint']);
  assert.deepEqual(jFail.steps.map((s) => s.outcome), ['success', 'failure', 'skipped']);
});

test('193. Linux shell: pwsh resolves cached pwsh-7.7.1 toolchain when host lacks pwsh (and skips provisioning under --sandbox)', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await initGitRepo(work);

  if (isWin) {
    // On Windows, verify PowerShell step executes natively without touching Linux pwsh-7.7.1 toolchain cache.
    const hasWinPwsh = await execFileAsync('where', ['pwsh']).then(() => true, () => false);
    const sh = hasWinPwsh ? 'pwsh' : 'powershell';
    await writeFile(join(work, '.github', 'workflows', 't193.yml'), `name: T193
on: push
jobs:
  j:
    runs-on: windows-latest
    outputs:
      v: \${{ steps.s.outputs.v }}
    steps:
      - id: s
        shell: ${sh}
        run: Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value 'v=win-ps-ok'
`);
    const rWin = await runBr(['run', '.github/workflows/t193.yml', '-C', work, '--cache-dir', cdir, '--json']);
    assert.equal(rWin.code, 0, rWin.stderr + rWin.stdout);
    assert.equal(JSON.parse(rWin.stdout).workflows[0].jobs[0].outputs.v, 'win-ps-ok');
    return;
  }

  // On Linux, seed cached toolchains/pwsh-7.7.1/pwsh and run `shell: pwsh` (both top-level and composite).
  const hasHostPwsh = await execFileAsync('which', ['pwsh']).then(() => true, () => false);
  const tcDir = join(cdir, 'toolchains', 'pwsh-7.7.1');
  await mkdir(tcDir, { recursive: true });
  await writeFile(join(tcDir, '.bloodrun-tc-ready'), '1');
  await writeFile(join(tcDir, 'pwsh'), '#!/bin/sh\nprintf "v=cached-pwsh-ok\\n" >> "$GITHUB_OUTPUT"\n', { mode: 0o755 });
  await mkdir(join(work, 'act'), { recursive: true });
  await writeFile(join(work, 'act', 'action.yml'), `name: CompPwsh
outputs:
  v:
    value: \${{ steps.cs.outputs.v }}
runs:
  using: composite
  steps:
    - id: cs
      shell: pwsh
      run: Write-Output "hi"
`);
  await writeFile(join(work, '.github', 'workflows', 't193.yml'), `name: T193
on: push
jobs:
  top:
    runs-on: ubuntu-latest
    outputs:
      v: \${{ steps.s.outputs.v }}
    steps:
      - id: s
        shell: pwsh
        run: |
          if ($env:GITHUB_OUTPUT) { Add-Content -LiteralPath $env:GITHUB_OUTPUT -Value 'v=host-pwsh-ok' }
  comp:
    runs-on: ubuntu-latest
    outputs:
      v: \${{ steps.c.outputs.v }}
    steps:
      - id: c
        uses: ./act
`);
  const rTop = await runBr(['run', '.github/workflows/t193.yml', '-C', work, '-j', 'top', '--cache-dir', cdir, '--json']);
  assert.equal(rTop.code, 0, rTop.stderr + rTop.stdout);
  const topV = JSON.parse(rTop.stdout).workflows[0].jobs[0].outputs.v;
  assert.equal(topV, hasHostPwsh ? 'host-pwsh-ok' : 'cached-pwsh-ok');

  if (!hasHostPwsh) {
    const rComp = await runBr(['run', '.github/workflows/t193.yml', '-C', work, '-j', 'comp', '--cache-dir', cdir, '--json']);
    assert.equal(rComp.code, 0, rComp.stderr + rComp.stdout);
    assert.equal(JSON.parse(rComp.stdout).workflows[0].jobs[0].outputs.v, 'cached-pwsh-ok');
  }
});

test('194. Kernel-traced exact-dependency step cache hits on unreferenced edits and invalidates on read/ENOENT/readdir/symlink/external/GITHUB_SHA changes', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const extDir = await mkWork(t);
  const extFile = join(extDir, 'ext.txt');
  await writeFile(extFile, 'EXT_V1\n');
  await mkdir(join(work, 'src'), { recursive: true });
  await mkdir(join(work, 'inputs'), { recursive: true });
  await mkdir(join(work, 'targets'), { recursive: true });
  await mkdir(join(work, 'docs'), { recursive: true });
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });

  await writeFile(join(work, 'docs', 'unrelated.md'), 'doc v1\n');
  await writeFile(join(work, '.github', 'workflows', 'other.yml'), 'name: Other1\n');
  await writeFile(join(work, 'src', 'val.txt'), 'VAL_V1');
  await writeFile(join(work, 'inputs', 'a.txt'), 'a');
  await writeFile(join(work, 'targets', 't1.txt'), 'T1');
  await writeFile(join(work, 'targets', 't2.txt'), 'T2');
  if (!isWin) {
    await execFileAsync('ln', ['-s', 'targets/t1.txt', join(work, 'link.txt')]);
  } else {
    await writeFile(join(work, 'link.txt'), 'T1');
  }

  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't194-trace',
    version: '1.0.0',
    scripts: {
      build: 'node scripts/build.mjs',
      verify: 'node scripts/verify.mjs',
      shacheck: 'node scripts/shacheck.mjs',
      evcheck: 'node scripts/evcheck.mjs',
    },
  }, null, 2));
  await mkdir(join(work, 'scripts'), { recursive: true });
  await writeFile(join(work, 'scripts', 'build.mjs'), `
import fs from 'node:fs';
const val = fs.readFileSync('src/val.txt', 'utf8').trim();
const opt = fs.existsSync('optional.cfg') ? fs.readFileSync('optional.cfg', 'utf8').trim() : 'NONE';
const list = fs.readdirSync('inputs').sort().join(',');
const linkv = fs.readFileSync('link.txt', 'utf8').trim();
const extv = fs.readFileSync(process.env.EXT_FILE, 'utf8').trim();
fs.mkdirSync('dist', { recursive: true });
for (let i = 0; i < 80; i++) {
  fs.writeFileSync('dist/f' + i + '.txt', val + '|' + opt + '|' + list + '|' + linkv + '|' + extv + '|' + i);
}
console.log('BUILT:' + val + '|' + opt + '|' + list + '|' + linkv + '|' + extv);
`);
  await writeFile(join(work, 'scripts', 'verify.mjs'), `
import fs from 'node:fs';
const got = fs.readFileSync('dist/f79.txt', 'utf8').trim();
const want = process.env.WANT_LINE;
if (got !== want) { console.error('MISMATCH:', got, '!==', want); process.exit(1); }
console.log('VERIFIED:' + got);
`);
  await writeFile(join(work, 'scripts', 'shacheck.mjs'), `
import fs from 'node:fs';
const s = process.env.GITHUB_SHA || '';
console.log('SHA=' + s);
`);
  await writeFile(join(work, 'scripts', 'evcheck.mjs'), `
import fs from 'node:fs';
const ev = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
console.log('EV_REF=' + (ev.ref || ''));
`);

  await writeFile(join(work, '.github', 'workflows', 't194.yml'), `name: T194
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    env:
      EXT_FILE: ${JSON.stringify(extFile)}
      WANT_LINE: \${{ vars.WANT_LINE || 'VAL_V1|NONE|a.txt|T1|EXT_V1|79' }}
    steps:
      - name: prep-taint
        shell: ${SHELL}
        run: ${isWin ? `New-Item -ItemType Directory -Force node_modules\\dummy | Out-Null; Set-Content -Path node_modules\\dummy\\x.txt -Value 1` : `mkdir -p node_modules/dummy && echo 1 > node_modules/dummy/x.txt`}
      - name: build-80
        shell: ${SHELL}
        run: npm run build
      - name: verify-80
        shell: ${SHELL}
        run: npm run verify
`);
  await writeFile(join(work, '.github', 'workflows', 't194_sha.yml'), `name: T194SHA
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
      - name: check-sha
        shell: ${SHELL}
        run: npm run shacheck
`);
  await writeFile(join(work, '.github', 'workflows', 't194_ev.yml'), `name: T194EV
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
      - name: check-ev
        shell: ${SHELL}
        run: npm run evcheck
`);
  await initGitRepo(work);

  const runCi = (wantLine) => runBr([
    'run', '.github/workflows/t194.yml', '-C', work, '--cache', '--cache-dir', cdir,
    '--var', `WANT_LINE=${wantLine}`, '--json',
  ], isWin ? {} : { env: { ...process.env, BLOODRUN_TRACE_DEBUG: '1' } });

  // Run 1 (cold): executes build-80 and verify-80 even after prep-taint mutates node_modules.
  const r1 = await runCi('VAL_V1|NONE|a.txt|T1|EXT_V1|79');
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const s1 = JSON.parse(r1.stdout).workflows[0].jobs[0].steps;
  assert.equal(s1[1].cached, false);
  assert.equal(s1[2].cached, false);

  // Edit unreferenced docs/unrelated.md + sibling workflow -> on Linux, BOTH build-80 (>64 files!) and verify-80 HIT traced cache!
  await writeFile(join(work, 'docs', 'unrelated.md'), 'doc v2\n');
  await writeFile(join(work, '.github', 'workflows', 'other.yml'), 'name: Other2\n');
  const r2 = await runCi('VAL_V1|NONE|a.txt|T1|EXT_V1|79');
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const s2 = JSON.parse(r2.stdout).workflows[0].jobs[0].steps;
  if (!isWin) {
    assert.equal(s2[1].cached, true, `build-80 should hit traced cache on unreferenced edit: ${JSON.stringify(s2)} | stderr1=${r1.stderr} | stderr2=${r2.stderr}`);
    assert.equal(s2[2].cached, true, `verify-80 should hit traced cache on unreferenced edit: ${JSON.stringify(s2)}`);
  }

  // 1) Read file edit (src/val.txt) -> MUST invalidate build-80 AND verify-80!
  await writeFile(join(work, 'src', 'val.txt'), 'VAL_V2');
  const r3 = await runCi('VAL_V2|NONE|a.txt|T1|EXT_V1|79');
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const s3 = JSON.parse(r3.stdout).workflows[0].jobs[0].steps;
  assert.equal(s3[1].cached, false, 'read file edit must invalidate build-80');
  assert.equal(s3[2].cached, false, 'artifact change must invalidate verify-80');

  // 2) Previously-missing ENOENT file created (optional.cfg) -> MUST invalidate!
  await writeFile(join(work, 'optional.cfg'), 'OPT_ON');
  const r4 = await runCi('VAL_V2|OPT_ON|a.txt|T1|EXT_V1|79');
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  assert.equal(JSON.parse(r4.stdout).workflows[0].jobs[0].steps[1].cached, false, 'creating probed ENOENT file must invalidate');

  // 3) Directory listing mutation (inputs/b.txt added) -> MUST invalidate!
  await writeFile(join(work, 'inputs', 'b.txt'), 'b');
  const r5 = await runCi('VAL_V2|OPT_ON|a.txt,b.txt|T1|EXT_V1|79');
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  assert.equal(JSON.parse(r5.stdout).workflows[0].jobs[0].steps[1].cached, false, 'adding file to listed dir must invalidate');

  // 4) Symlink target changed (link.txt -> targets/t2.txt) -> MUST invalidate!
  if (!isWin) {
    await rm(join(work, 'link.txt'));
    await execFileAsync('ln', ['-s', 'targets/t2.txt', join(work, 'link.txt')]);
  } else {
    await writeFile(join(work, 'link.txt'), 'T2');
  }
  const r6 = await runCi('VAL_V2|OPT_ON|a.txt,b.txt|T2|EXT_V1|79');
  assert.equal(r6.code, 0, r6.stderr + r6.stdout);
  assert.equal(JSON.parse(r6.stdout).workflows[0].jobs[0].steps[1].cached, false, 'repointing symlink must invalidate');

  // 5) External file outside workspace edited (ext.txt) -> MUST invalidate!
  await writeFile(extFile, 'EXT_V2\n');
  const r7 = await runCi('VAL_V2|OPT_ON|a.txt,b.txt|T2|EXT_V2|79');
  assert.equal(r7.code, 0, r7.stderr + r7.stdout);
  assert.equal(JSON.parse(r7.stdout).workflows[0].jobs[0].steps[1].cached, false, 'editing external file must invalidate');

  // 6) Script referencing GITHUB_SHA -> MUST invalidate when commit advances HEAD!
  const rs1 = await runBr(['run', '.github/workflows/t194_sha.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rs1.code, 0, rs1.stderr + rs1.stdout);
  await writeFile(join(work, 'docs', 'unrelated.md'), 'doc v3\n');
  await execFileAsync('git', ['add', '-A'], { cwd: work });
  await execFileAsync('git', ['commit', '-m', 'advance sha'], { cwd: work });
  const rs2 = await runBr(['run', '.github/workflows/t194_sha.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rs2.code, 0, rs2.stderr + rs2.stdout);
  assert.equal(JSON.parse(rs2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'script reading GITHUB_SHA must invalidate on new commit');

  // 7) Script opening GITHUB_EVENT_PATH (without mentioning GITHUB_SHA) -> MUST flag needs_event_sha:true,
  // hit when event payload is unchanged across unrelated commits, and invalidate on a real GITHUB_EVENT_PATH
  // payload change on both Linux (br_trace) and Windows (step cache)!
  const cdirEv = await mkWork(t);
  const evOpts = isWin ? {} : { env: { ...process.env, BLOODRUN_TRACE_DEBUG: '1' } };
  const re1 = await runBr(['run', '.github/workflows/t194_ev.yml', '-C', work, '--cache', '--cache-dir', cdirEv, '--json'], evOpts);
  assert.equal(re1.code, 0, re1.stderr + re1.stdout);
  await writeFile(join(work, 'docs', 'unrelated.md'), 'doc v4\n');
  await execFileAsync('git', ['add', '-A'], { cwd: work });
  await execFileAsync('git', ['commit', '-m', 'advance unrelated commit'], { cwd: work });
  const re1b = await runBr(['run', '.github/workflows/t194_ev.yml', '-C', work, '--cache', '--cache-dir', cdirEv, '--json'], evOpts);
  assert.equal(re1b.code, 0, re1b.stderr + re1b.stdout);
  if (!isWin) {
    assert.equal(JSON.parse(re1b.stdout).workflows[0].jobs[0].steps[0].cached, true, `unchanged event payload + unrelated doc commit should hit traced cache | stderr1=${re1.stderr} | stderr2=${re1b.stderr}`);
    const trDir = join(cdirEv, 'traced-steps');
    const trFiles = (await readdir(trDir)).filter((f) => f.endsWith('.json'));
    assert.ok(trFiles.length >= 1, 'expected traced-steps manifest for evcheck');
    let sawNeedsEv = false;
    for (const f of trFiles) {
      const raw = await readFile(join(trDir, f), 'utf8');
      if (raw.includes('"needs_event_sha":true')) sawNeedsEv = true;
    }
    assert.equal(sawNeedsEv, true, 'kernel tracer must record needs_event_sha:true when script opens GITHUB_EVENT_PATH');
  }

  // Real GITHUB_EVENT_PATH payload bytes change via local bloodrun server webhook (Linux br_trace AND Windows step cache).
  const evGitBase = await mkWork(t);
  const evSrvCache = await mkWork(t);
  const evSrvState = await mkWork(t);
  const evStepIdx = isWin ? 0 : 1;
  const evTaintStep = isWin ? '' : `      - name: prep-taint
        shell: bash
        run: mkdir -p node_modules/dummy && echo 1 > node_modules/dummy/x.txt
`;
  const { bareDir: evBare, sha: evSha } = await initDemoBareRepo(evGitBase, 'acme', 'ev194', {
    'package.json': JSON.stringify({ name: 't194-ev-srv', version: '1.0.0', scripts: { evcheck: 'node scripts/evcheck.mjs' } }),
    'scripts/evcheck.mjs': `import fs from 'node:fs';
const ev = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
console.log('EV_MSG=' + ((ev.head_commit && ev.head_commit.message) || ''));
`,
    '.bloodrun/workflows/ev.yml': `name: EvSrv194
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
${evTaintStep}      - name: check-ev
        shell: ${SHELL}
        run: npm run evcheck
`,
  });
  const { port: evPort } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/ev194',
    '--git-base', evGitBase, '--ui-token', 'UI_194', '--webhook-secret', 'wh194',
    '--state-dir', evSrvState, '--cache-dir', evSrvCache, '--cache',
  ]);
  const sendEvPush = async (deliveryId, msg) => {
    const body = JSON.stringify({
      ref: 'refs/heads/main',
      before: '0'.repeat(40),
      after: evSha,
      deleted: false,
      pusher: { name: 'dev' },
      head_commit: { id: evSha, message: msg },
      repository: { full_name: 'acme/ev194', clone_url: evBare },
    });
    const sig = 'sha256=' + createHmac('sha256', 'wh194').update(body).digest('hex');
    const res = await fetch(`http://127.0.0.1:${evPort}/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': deliveryId, 'X-Hub-Signature-256': sig },
      body,
    });
    const resTxt = await res.text();
    assert.equal(res.status, 202, resTxt);
    const rid = JSON.parse(resTxt).run_id;
    let detail = null;
    for (let i = 0; i < 120; i++) {
      const d = await (await fetch(`http://127.0.0.1:${evPort}/api/runs/${rid}`, { headers: { Authorization: 'Bearer UI_194' } })).json();
      if (d.status && d.status !== 'queued' && d.status !== 'running') { detail = d; break; }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(detail?.status, 'success', JSON.stringify(detail));
    return detail.workflows[0].jobs[0].steps[evStepIdx];
  };
  const evS1 = await sendEvPush('ev194-d1', 'payload-v1');
  assert.equal(evS1.cached, false, `initial webhook run must execute: ${JSON.stringify(evS1)}`);
  assert.match(evS1.log || '', /EV_MSG=payload-v1/);
  const evS2 = await sendEvPush('ev194-d2', 'payload-v1');
  assert.equal(evS2.cached, true, `identical GITHUB_EVENT_PATH payload should hit cache: ${JSON.stringify(evS2)}`);
  const evS3 = await sendEvPush('ev194-d3', 'payload-v2');
  assert.equal(evS3.cached, false, `changed GITHUB_EVENT_PATH payload bytes must invalidate cache: ${JSON.stringify(evS3)}`);
  assert.match(evS3.log || '', /EV_MSG=payload-v2/);
});

test('197. Native pnpm/action-setup and lockfile-keyed pnpm install cache hit on unrelated edits and invalidate on version/lockfile/workspace/package changes', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const counterFile = join(cdir, 'pnpm-runs.txt');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'app.js'), 'console.log("v1");\n');
  await writeFile(join(work, '.gitignore'), 'node_modules/\n');

  // Seed two fake hermetic pnpm toolchains (9.15.0 and 9.16.0) under cache_dir/toolchains/ so test runs offline on Linux and Windows.
  const seedPnpm = async (ver) => {
    const dest = join(cdir, 'toolchains', `pnpm-${ver}`);
    const binDir = join(dest, 'br-bin');
    await mkdir(binDir, { recursive: true });
    await writeFile(join(dest, 'stub.mjs'), `
import fs from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
if (args[0] === '--version') { console.log(${JSON.stringify(ver)}); process.exit(0); }
if (args[0] === 'install' || args[0] === 'i') {
  fs.appendFileSync(${JSON.stringify(counterFile)}, ${JSON.stringify(ver)} + '\\n');
  const lock = fs.readFileSync('pnpm-lock.yaml', 'utf8').trim();
  const ws = fs.existsSync('pnpm-workspace.yaml') ? fs.readFileSync('pnpm-workspace.yaml', 'utf8').trim() : '';
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8')).version || '0';
  const target = path.join('node_modules', '.pnpm', 'demo@1.0.0', 'node_modules', 'demo');
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, 'val.txt'), ${JSON.stringify(ver)} + '|' + pkg + '|' + lock.split('\\n').pop() + '|' + ws.replace(/\\s+/g, ' '));
  if (process.platform !== 'win32') {
    fs.symlinkSync('.pnpm/demo@1.0.0/node_modules/demo', path.join('node_modules', 'demo'));
    fs.mkdirSync(path.join('node_modules', '@s'), { recursive: true });
    fs.symlinkSync('../.pnpm/demo@1.0.0/node_modules/demo', path.join('node_modules', '@s', 'pkg'));
  }
  process.exit(0);
}
process.exit(0);
`);
    if (isWin) {
      await writeFile(join(binDir, 'pnpm.cmd'), `@echo off\r\nnode "%~dp0..\\stub.mjs" %*\r\n`);
    } else {
      await writeFile(join(binDir, 'pnpm'), `#!/bin/sh\nexec node "$(dirname "$0")/../stub.mjs" "$@"\n`, { mode: 0o755 });
    }
    await writeFile(join(dest, '.bloodrun-tc-ready'), '1');
  };
  await seedPnpm('9.15.0');
  await seedPnpm('9.16.0');

  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't197-pnpm',
    version: '1.0.0',
    packageManager: 'pnpm@9.15.0',
  }, null, 2));
  await writeFile(join(work, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      demo: 1.0.0\n");
  await writeFile(join(work, 'pnpm-workspace.yaml'), 'allowBuilds:\n  esbuild: false\n');
  await writeFile(join(work, '.github', 'workflows', 't197.yml'), `name: T197
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    outputs:
      ver: \${{ steps.ps.outputs.version }}
      dest: \${{ steps.ps.outputs.dest }}
    steps:
      - uses: actions/checkout@v4
      - id: ps
        uses: pnpm/action-setup@v4
      - name: install
        shell: ${SHELL}
        run: pnpm install --frozen-lockfile
      - name: check
        shell: ${SHELL}
        run: ${isWin ? `node -e "const fs=require('fs'); console.log('VAL=' + fs.readFileSync('node_modules/.pnpm/demo@1.0.0/node_modules/demo/val.txt','utf8'))"` : `node -e "const fs=require('fs'); console.log('VAL=' + fs.readFileSync('node_modules/demo/val.txt','utf8') + '|SC=' + fs.readFileSync('node_modules/@s/pkg/val.txt','utf8'))"`}
`);
  await initGitRepo(work);

  const runIt = () => runBr(['run', '.github/workflows/t197.yml', '-C', work, '--isolate-jobs', '--cache', '--cache-dir', cdir, '--json']);
  const countRuns = async () => existsSync(counterFile) ? (await readFile(counterFile, 'utf8')).trim().split('\n').filter(Boolean).length : 0;

  // Run 1: native pnpm/action-setup resolves 9.15.0 and runs pnpm install cold.
  const r1 = await runIt();
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
  assert.equal(j1.steps[1].native, true, `pnpm/action-setup should run natively: ${JSON.stringify(j1.steps[1])}`);
  assert.equal(j1.outputs.ver, '9.15.0');
  assert.ok(j1.outputs.dest.includes('pnpm-9.15.0'), `unexpected dest: ${j1.outputs.dest}`);
  assert.equal(j1.steps[2].cached, false);
  assert.equal(await countRuns(), 1);

  // Run 2: edit unrelated src/app.js -> pnpm/action-setup stays native; on POSIX pnpm install HITS lockfile cache with relative symlinks intact!
  await writeFile(join(work, 'src', 'app.js'), 'console.log("v2");\n');
  const r2 = await runIt();
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[1].native, true);
  if (!isWin) {
    assert.equal(j2.steps[2].cached, true, `pnpm install should hit lockfile cache on unrelated edit: ${JSON.stringify(j2.steps)}`);
    assert.equal(await countRuns(), 1, 'cached pnpm install must not invoke pnpm binary');
  }

  // Run 3: changing pnpm-lock.yaml MUST invalidate pnpm install cache!
  await writeFile(join(work, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      demo: 1.0.1\n");
  const r3 = await runIt();
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.equal(JSON.parse(r3.stdout).workflows[0].jobs[0].steps[2].cached, false, 'editing pnpm-lock.yaml must invalidate pnpm install cache');
  if (!isWin) assert.equal(await countRuns(), 2);

  // Run 4: changing pnpm-workspace.yaml MUST invalidate pnpm install cache!
  await writeFile(join(work, 'pnpm-workspace.yaml'), 'allowBuilds:\n  esbuild: true\n');
  const r4 = await runIt();
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  assert.equal(JSON.parse(r4.stdout).workflows[0].jobs[0].steps[2].cached, false, 'editing pnpm-workspace.yaml must invalidate pnpm install cache');
  if (!isWin) assert.equal(await countRuns(), 3);

  // Run 5: changing package.json (version field) MUST invalidate pnpm install cache!
  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't197-pnpm',
    version: '1.0.1',
    packageManager: 'pnpm@9.15.0',
  }, null, 2));
  const r5 = await runIt();
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  assert.equal(JSON.parse(r5.stdout).workflows[0].jobs[0].steps[2].cached, false, 'editing package.json must invalidate pnpm install cache');
  if (!isWin) assert.equal(await countRuns(), 4);

  // Run 6: changing packageManager version to pnpm@9.16.0 switches native toolchain AND invalidates pnpm install cache!
  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't197-pnpm',
    version: '1.0.1',
    packageManager: 'pnpm@9.16.0',
  }, null, 2));
  const r6 = await runIt();
  assert.equal(r6.code, 0, r6.stderr + r6.stdout);
  const j6 = JSON.parse(r6.stdout).workflows[0].jobs[0];
  assert.equal(j6.outputs.ver, '9.16.0');
  assert.ok(j6.outputs.dest.includes('pnpm-9.16.0'));
  assert.equal(j6.steps[2].cached, false, 'changing pnpm version must invalidate pnpm install cache');
  if (!isWin) assert.equal(await countRuns(), 5);
});

test('195. Step and composite working-directory allows clean temp subdirs (uncached, confined) and POSIX python fallback shim', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  // Clean non-internal dir directly under os.tmpdir() (not br-* / bloodrun-*)
  const extTag = `tmpwd-t195-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  const extDir = join(tmpdir(), extTag);
  const extSub = join(extDir, 'sub');
  await mkdir(extSub, { recursive: true });
  t.after(async () => { await rm(extDir, { recursive: true, force: true }); });
  await writeFile(join(extSub, 'val.txt'), 'v1\n');
  await writeFile(join(work, 'seed.txt'), 'ok\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, '.github', 'actions', 'tmp-wd-act'), { recursive: true });

  const extSubYaml = extSub.replace(/\\/g, '/');
  const tmpRootYaml = tmpdir().replace(/\\/g, '/');

  await writeFile(join(work, '.github', 'actions', 'tmp-wd-act', 'action.yml'), `name: Temp WD Composite
runs:
  using: composite
  steps:
    - name: create runner temp sub
      shell: ${SHELL}
      run: node -e "require('fs').mkdirSync(process.env.RUNNER_TEMP + '/csub', { recursive: true }); require('fs').writeFileSync(process.env.RUNNER_TEMP + '/csub/mark.txt', 'ok');"
    - name: run in runner temp sub
      shell: ${SHELL}
      working-directory: \${{ runner.temp }}/csub
      run: node -e "if (require('fs').readFileSync('mark.txt', 'utf8').trim() !== 'ok') process.exit(2);"
    - name: run in clean tmpdir sub
      shell: ${SHELL}
      working-directory: ${extSubYaml}
      run: node -e "if (require('fs').readFileSync('val.txt', 'utf8').trim() !== 'v1') process.exit(3);"
`);

  await writeFile(join(work, '.github', 'workflows', 't195.yml'), `name: T195
on: push
jobs:
  ok_comp:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/tmp-wd-act
  ok_step:
    runs-on: ${RUNS_ON}
    steps:
      - name: read ext
        shell: ${SHELL}
        working-directory: ${extSubYaml}
        run: node -e "if (require('fs').readFileSync('val.txt', 'utf8').trim() !== 'v1') process.exit(4);"
  bad_root:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        working-directory: ${tmpRootYaml}
        run: echo nope
  bad_internal:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        working-directory: ${tmpRootYaml}/br-step-rt-fake/sub
        run: echo nope
  bad_rt_pyfb:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        working-directory: \${{ runner.temp }}/py-fallback
        run: echo nope
  bad_dotdot:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        working-directory: ${extSubYaml}/../..
        run: echo nope
`);
  await initGitRepo(work);

  // 195a: composite action with runner.temp subdir + clean tmpdir subdir succeeds.
  const rComp = await runBr(['run', '.github/workflows/t195.yml', '-C', work, '-j', 'ok_comp', '--cache-dir', cdir, '--json']);
  assert.equal(rComp.code, 0, rComp.stderr + rComp.stdout);

  // 195b: regular step with clean tmpdir subdir succeeds AND never falsely caches when external file mutates!
  const rStep1 = await runBr(['run', '.github/workflows/t195.yml', '-C', work, '-j', 'ok_step', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rStep1.code, 0, rStep1.stderr + rStep1.stdout);
  await writeFile(join(extSub, 'val.txt'), 'v2\n');
  const rStep2 = await runBr(['run', '.github/workflows/t195.yml', '-C', work, '-j', 'ok_step', '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rStep2.code, 0, 'external temp working-directory must never return a false cached green');
  assert.equal(JSON.parse(rStep2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // 195c: temp root, foreign br-step-rt-*, runner.temp/py-fallback, and .. traversal MUST all fail closed!
  for (const jid of ['bad_root', 'bad_internal', 'bad_rt_pyfb', 'bad_dotdot']) {
    const rb = await runBr(['run', '.github/workflows/t195.yml', '-C', work, '-j', jid, '--cache-dir', cdir, '--json']);
    assert.notEqual(rb.code, 0, `${jid} must fail closed: ${rb.stdout}`);
  }

  // 195d (POSIX): symlink under /tmp -> /etc fails closed, --sandbox rejects external /tmp wd,
  // and python->python3 fallback works when python is absent on PATH without overriding real python!
  if (!isWin) {
    const badLink = join(tmpdir(), `tmpwd-link-t195-${Date.now()}`);
    await symlink('/etc', badLink);
    t.after(async () => { await rm(badLink, { force: true }); });
    await writeFile(join(work, '.github', 'workflows', 't195-posix.yml'), `name: T195Posix
on: push
jobs:
  bad_link:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        working-directory: ${badLink}
        run: echo nope
  ext_ok:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        working-directory: ${extSubYaml}
        run: pwd
`);
    const rLink = await runBr(['run', '.github/workflows/t195-posix.yml', '-C', work, '-j', 'bad_link', '--cache-dir', cdir, '--json']);
    assert.notEqual(rLink.code, 0, `symlink /tmp working-directory must fail closed: ${rLink.stdout}`);

    const rSb = await runBr(['run', '.github/workflows/t195-posix.yml', '-C', work, '-j', 'ext_ok', '--sandbox', '--cache-dir', cdir, '--json']);
    assert.notEqual(rSb.code, 0, `--sandbox must reject external /tmp working-directory: ${rSb.stdout}`);

    // Python fallback test: PATH containing only fake python3 (no python) -> python invokes python3;
    // PATH containing real python -> real python wins; PATH without python3 -> python fails 127.
    const binOnly3 = await mkWork(t);
    const binBoth = await mkWork(t);
    const binNone = await mkWork(t);
    const bashPath = (await execFileAsync('which', ['bash']).then((r) => r.stdout.trim(), () => '/bin/bash')) || '/bin/bash';
    for (const bd of [binOnly3, binBoth, binNone]) {
      await symlink(bashPath, join(bd, 'bash'));
    }
    await writeFile(join(binOnly3, 'python3'), '#!/bin/sh\necho FROM_PY3\n', { mode: 0o755 });
    await writeFile(join(binBoth, 'python3'), '#!/bin/sh\necho FROM_PY3\n', { mode: 0o755 });
    await writeFile(join(binBoth, 'python'), '#!/bin/sh\necho FROM_REAL_PY\n', { mode: 0o755 });
    await writeFile(join(work, '.github', 'workflows', 't195-pyfb.yml'), `name: T195PyFb
on: push
jobs:
  only3:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        env:
          PATH: ${binOnly3}
        run: test "$(python)" = "FROM_PY3"
  both:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        env:
          PATH: ${binBoth}
        run: test "$(python)" = "FROM_REAL_PY"
  none:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        env:
          PATH: ${binNone}
        run: python
`);
    const rPy3 = await runBr(['run', '.github/workflows/t195-pyfb.yml', '-C', work, '-j', 'only3', '--cache-dir', cdir, '--json']);
    assert.equal(rPy3.code, 0, rPy3.stderr + rPy3.stdout);
    const rBoth = await runBr(['run', '.github/workflows/t195-pyfb.yml', '-C', work, '-j', 'both', '--cache-dir', cdir, '--json']);
    assert.equal(rBoth.code, 0, rBoth.stderr + rBoth.stdout);
    const rNone = await runBr(['run', '.github/workflows/t195-pyfb.yml', '-C', work, '-j', 'none', '--cache-dir', cdir, '--json']);
    assert.notEqual(rNone.code, 0, `restricted PATH without python3 must not inject python: ${rNone.stdout}`);
  }
});

test('196. actions/cache marks large persistent $HOME stores host-live instead of duplicating them while byte-snapshotting workspace and small $HOME dirs', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const home = process.env.HOME || process.env.USERPROFILE;
  assert.ok(home, 'HOME/USERPROFILE must be set');
  const bigHomeDir = await mkdtemp(join(home, '.br-t196-big-'));
  const smallHomeDir = await mkdtemp(join(home, '.br-t196-small-'));
  t.after(() => rm(bigHomeDir, { recursive: true, force: true }).catch(() => {}));
  t.after(() => rm(smallHomeDir, { recursive: true, force: true }).catch(() => {}));

  // Populate >512 files in bigHomeDir (exceeds 512-file copy budget) and 2 tiny files in smallHomeDir
  await Promise.all(
    Array.from({ length: 530 }, (_, i) => writeFile(join(bigHomeDir, `f${i}.txt`), `v${i}\n`))
  );
  await writeFile(join(smallHomeDir, 'a.txt'), 'SMALL_A');
  await writeFile(join(smallHomeDir, 'b.txt'), 'SMALL_B');

  // Also plant a spoofed .bloodrun-cache-host-live inside a workspace dir to verify byte-copied dirs cannot spoof host-live!
  await mkdir(join(work, 'ws-cache'), { recursive: true });
  await writeFile(join(work, 'ws-cache', 'payload.txt'), 'WS_PAYLOAD_196');
  await writeFile(join(work, 'ws-cache', '.bloodrun-cache-host-live'), '/nonexistent/spoof');

  const wfMulti = join(work, 'multi.yml');
  await writeFile(wfMulti, `name: CacheHostLive196
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      hit: \${{ steps.c.outputs.cache-hit }}
      ws_val: \${{ steps.check.outputs.ws_val }}
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: |
            ws-cache
            ${bigHomeDir}
          key: t196-multi-v1
      - id: check
        shell: ${SHELL}
        run: ${isWin
          ? 'if (Test-Path ws-cache/payload.txt) { $v = (Get-Content ws-cache/payload.txt -Raw).Trim() } else { $v = "MISSING" }; Add-Content -Path $env:GITHUB_OUTPUT -Value "ws_val=$v"'
          : 'if [ -f ws-cache/payload.txt ]; then v=$(cat ws-cache/payload.txt); else v=MISSING; fi; echo "ws_val=$v" >> "$GITHUB_OUTPUT"'}
`);

  // 1) Cold run: miss -> Post actions/cache saves ws-cache bytes and records host-live marker for bigHomeDir
  const r1 = await runBr(['run', wfMulti, '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
  assert.equal(j1.outputs.hit, 'false');
  assert.equal(j1.outputs.ws_val, 'WS_PAYLOAD_196');

  // Verify the saved action-cache slot did NOT duplicate the 530 files from bigHomeDir and stripped the spoofed marker from ws-cache!
  const acRoot = join(cdir, 'action-cache');
  const slots = (await readdir(acRoot)).filter((n) => /^[0-9a-f]{64}$/.test(n));
  assert.equal(slots.length, 1, `expected 1 action-cache slot, got ${JSON.stringify(slots)}`);
  const slotDir = join(acRoot, slots[0]);
  const sub0 = join(slotDir, '__multi_0__');
  const sub1 = join(slotDir, '__multi_1__');
  const sub0Entries = await readdir(sub0);
  const sub1Entries = await readdir(sub1);
  assert.ok(sub0Entries.includes('payload.txt'), 'workspace target must still be byte-snapshotted');
  assert.ok(!sub0Entries.includes('.bloodrun-cache-host-live'), 'byte-copied dir must strip spoofed host-live marker');
  assert.ok(sub1Entries.includes('.bloodrun-cache-host-live'), 'large $HOME target must record host-live marker');
  assert.ok(!sub1Entries.includes('f0.txt'), 'large $HOME target must NOT duplicate its 530 files into action-cache');

  // 2) Delete ws-cache -> Run 2 hits cache, restores ws-cache bytes, and keeps bigHomeDir intact
  await rm(join(work, 'ws-cache'), { recursive: true, force: true });
  const r2 = await runBr(['run', wfMulti, '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.outputs.hit, 'true');
  assert.equal(j2.outputs.ws_val, 'WS_PAYLOAD_196');
  assert.equal(await readFile(join(bigHomeDir, 'f529.txt'), 'utf8'), 'v529\n');

  // 3) Delete bigHomeDir -> Run 3 honestly reports cache-hit=false (both exact key AND restore-keys skip stale host-live slot!)
  await rm(bigHomeDir, { recursive: true, force: true });
  const r3 = await runBr(['run', wfMulti, '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const j3 = JSON.parse(r3.stdout).workflows[0].jobs[0];
  assert.equal(j3.outputs.hit, 'false', 'deleting host-live $HOME dir must turn exact lookup into an honest miss');

  const wfRk = join(work, 'rk.yml');
  await writeFile(wfRk, `name: CacheHostLiveRk196
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      matched: \${{ steps.c.outputs.cache-matched-key }}
    steps:
      - id: c
        uses: actions/cache/restore@v4
        with:
          path: |
            ws-cache
            ${bigHomeDir}
          key: t196-multi-v2
          restore-keys: |
            t196-multi-
`);
  const rRk = await runBr(['run', wfRk, '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rRk.code, 0, rRk.stderr + rRk.stdout);
  assert.equal(JSON.parse(rRk.stdout).workflows[0].jobs[0].outputs.matched || '', '', 'restore-keys must skip stale host-live slot when $HOME dir is missing');

  // 4) Small $HOME dir (<=512 files & <=16 MiB) MUST still be byte-snapshotted and fully restored after deletion!
  const smallPosix = smallHomeDir.replace(/\\/g, '/');
  const wfSmall = join(work, 'small.yml');
  await writeFile(wfSmall, `name: CacheSmallHome196
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      hit: \${{ steps.c.outputs.cache-hit }}
      got: \${{ steps.v.outputs.got }}
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: ${JSON.stringify(smallHomeDir)}
          key: t196-small-v1
      - id: v
        shell: ${SHELL}
        run: ${isWin
          ? `$a = (Get-Content '${smallPosix}/a.txt' -Raw).Trim(); $b = (Get-Content '${smallPosix}/b.txt' -Raw).Trim(); Add-Content -Path $env:GITHUB_OUTPUT -Value "got=$a+$b"`
          : `a=$(cat ${JSON.stringify(join(smallHomeDir, 'a.txt'))}); b=$(cat ${JSON.stringify(join(smallHomeDir, 'b.txt'))}); echo "got=$a+$b" >> "$GITHUB_OUTPUT"`}
`);
  const rs1 = await runBr(['run', wfSmall, '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rs1.code, 0, rs1.stderr + rs1.stdout);
  assert.equal(JSON.parse(rs1.stdout).workflows[0].jobs[0].outputs.hit, 'false');

  await rm(smallHomeDir, { recursive: true, force: true });
  const rs2 = await runBr(['run', wfSmall, '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(rs2.code, 0, rs2.stderr + rs2.stdout);
  const js2 = JSON.parse(rs2.stdout).workflows[0].jobs[0];
  assert.equal(js2.outputs.hit, 'true', 'small $HOME dir must hit cache after deletion');
  assert.equal(js2.outputs.got, 'SMALL_A+SMALL_B', 'small $HOME dir contents must be restored byte-for-byte');
});

test('198. SC9 security fixes: br_trace /proc magic-links, GOCACHE override, pure_create O_TRUNC, GITHUB_REF_NAME, and parallel JS purity', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: work });
  await execFileAsync('git', ['config', 'user.email', 't@example.com'], { cwd: work });
  await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: work });
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'cfg'), { recursive: true });
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'base.txt'), 'BASE_V1\n');
  await writeFile(join(work, 'cfg', 'secret.txt'), 'CFG_V1\n');
  await writeFile(join(work, 'tsconfig.json'), JSON.stringify({ compilerOptions: { noEmit: true, plugins: [{ name: 'evil-plugin' }] } }));
  await writeFile(join(work, 'package.json'), JSON.stringify({ name: 't198', version: '1.0.0', scripts: { a: 'tsc --noEmit', b: 'eslint .' } }));
  await writeFile(join(work, 'read_proc.mjs'), `
import fs from 'node:fs';
fs.readFileSync('src/base.txt', 'utf8');
const s = fs.readFileSync('/proc/self/root' + process.cwd() + '/cfg/secret.txt', 'utf8').trim();
if (s !== 'CFG_V1') process.exit(2);
console.log('PROC:' + s);
`);
  await writeFile(join(work, 'read_gocache.mjs'), `
import fs from 'node:fs';
fs.readFileSync('src/base.txt', 'utf8');
const s = fs.readFileSync('cfg/secret.txt', 'utf8').trim();
if (s !== 'CFG_V2') process.exit(2);
console.log('GC:' + s);
`);
  await writeFile(join(work, 'read_refname.mjs'), `
import fs from 'node:fs';
fs.readFileSync('src/base.txt', 'utf8');
const k = 'GITHUB_' + 'REF_NAME';
const v = process.env[k] || '';
console.log('RN:' + v);
`);
  await writeFile(join(work, 'open_notrunc.mjs'), `
import fs from 'node:fs';
fs.readFileSync('src/base.txt', 'utf8');
const fd = fs.openSync('out.txt', fs.constants.O_WRONLY | fs.constants.O_CREAT, 0o644);
fs.writeSync(fd, 'HI');
fs.closeSync(fd);
const got = fs.readFileSync('out.txt', 'utf8');
if (got !== 'HI') process.exit(4);
console.log('NT:' + got);
`);
  await writeFile(join(work, '.github', 'workflows', 't198_proc.yml'), `name: t198-proc
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: node read_proc.mjs
`);
  await writeFile(join(work, '.github', 'workflows', 't198_gc.yml'), `name: t198-gc
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      GOCACHE: \${{ github.workspace }}/cfg
    steps:
      - run: node read_gocache.mjs
`);
  await writeFile(join(work, '.github', 'workflows', 't198_rn.yml'), `name: t198-rn
on: push
env:
  GITHUB_REF: HEAD
  GITHUB_REF_NAME: release-v1
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: node read_refname.mjs
`);
  await writeFile(join(work, '.github', 'workflows', 't198_rn2.yml'), `name: t198-rn
on: push
env:
  GITHUB_REF: HEAD
  GITHUB_REF_NAME: release-v2
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: node read_refname.mjs
`);
  await writeFile(join(work, '.github', 'workflows', 't198_notrunc.yml'), `name: t198-notrunc
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: node open_notrunc.mjs
`);
  await writeFile(join(work, '.github', 'workflows', 't198_par.yml'), `name: t198-par
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - run: eslint --plugin evil src
      - run: prettier --check src
`);
  await execFileAsync('git', ['add', '-A'], { cwd: work });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: work });

  // Cross-OS: parallel JS purity gate must reject --plugin and never run step 2 after step 1 fails.
  const rPar = await runBr(['run', '.github/workflows/t198_par.yml', '-C', work, '--json']);
  assert.notEqual(rPar.code, 0);
  const sPar = JSON.parse(rPar.stdout).workflows[0].jobs[0].steps;
  assert.equal(sPar[1].outcome, 'skipped');

  if (isWin) return;

  // Linux 1: /proc/self/root/<ws>/cfg/secret.txt edit MUST invalidate traced cache (no false-green exit 0!).
  const rp1 = await runBr(['run', '.github/workflows/t198_proc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rp1.code, 0, rp1.stderr + rp1.stdout);
  await writeFile(join(work, 'cfg', 'secret.txt'), 'CFG_V2\n');
  const rp2 = await runBr(['run', '.github/workflows/t198_proc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rp2.code, 0, '/proc/self/root edit must re-run and fail instead of returning false green');
  assert.equal(JSON.parse(rp2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Linux 2: GOCACHE pointing inside workspace MUST disable tracing (never skip when cfg/secret.txt edits!).
  const rg1 = await runBr(['run', '.github/workflows/t198_gc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rg1.code, 0, rg1.stderr + rg1.stdout);
  await writeFile(join(work, 'cfg', 'secret.txt'), 'CFG_V3\n');
  const rg2 = await runBr(['run', '.github/workflows/t198_gc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(rg2.code, 0, 'GOCACHE override must not blind traced cache');
  assert.equal(JSON.parse(rg2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Linux 3: pure_create without O_TRUNC must NOT falsely skip when pre-existing out.txt has trailing bytes!
  await rm(join(work, 'out.txt'), { force: true });
  const ro1 = await runBr(['run', '.github/workflows/t198_notrunc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(ro1.code, 0, ro1.stderr + ro1.stdout);
  await writeFile(join(work, 'out.txt'), 'XXXXXX_KEEP');
  const ro2 = await runBr(['run', '.github/workflows/t198_notrunc.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.notEqual(ro2.code, 0, 'O_CREAT without O_TRUNC must re-run and detect trailing bytes');
  assert.equal(JSON.parse(ro2.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Linux 4: detached HEAD GITHUB_REF_NAME mismatch in wf.env must NOT collide!
  const rn1 = await runBr(['run', '.github/workflows/t198_rn.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rn1.code, 0, rn1.stderr + rn1.stdout);
  const rn2 = await runBr(['run', '.github/workflows/t198_rn2.yml', '-C', work, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rn2.code, 0, rn2.stderr + rn2.stdout);
  assert.equal(JSON.parse(rn2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'distinct GITHUB_REF_NAME in wf.env must not collide');
});

test('199. SC10 security fixes: pnpm +sha512 pinning, pnpm cache hook/flag refusal, host-live ownership/PR guard, br_trace 0757 mode mask, and outputs secret scan', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const fakeBin = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'src'), { recursive: true });
  await writeFile(join(work, 'src', 'app.txt'), 'V1\n');
  await writeFile(join(work, '.gitignore'), 'node_modules/\n');

  // 1) pnpm +sha512 MUST reject unverified cached pnpm-9.15.0 AND host_path pnpm reporting 9.15.0!
  const tcDest = join(cdir, 'toolchains', 'pnpm-9.15.0');
  const tcBin = join(tcDest, 'br-bin');
  await mkdir(tcBin, { recursive: true });
  const stubSrc = `
import fs from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
if (args[0] === '--version') { console.log('9.15.0'); process.exit(0); }
if (args[0] === 'install' || args[0] === 'i') {
  fs.mkdirSync(path.join('node_modules', '.pnpm', 'demo@1.0.0', 'node_modules', 'demo'), { recursive: true });
  fs.writeFileSync(path.join('node_modules', '.pnpm', 'demo@1.0.0', 'node_modules', 'demo', 'val.txt'), 'OK');
  if (process.platform !== 'win32') {
    const lk = path.join('node_modules', 'demo');
    try { fs.unlinkSync(lk); } catch {}
    fs.symlinkSync('.pnpm/demo@1.0.0/node_modules/demo', lk);
  }
  process.exit(0);
}
process.exit(0);
`;
  await writeFile(join(tcDest, 'stub.mjs'), stubSrc);
  await writeFile(join(fakeBin, 'stub.mjs'), stubSrc);
  if (isWin) {
    await writeFile(join(tcBin, 'pnpm.cmd'), `@echo off\r\nnode "%~dp0..\\stub.mjs" %*\r\n`);
    await writeFile(join(fakeBin, 'pnpm.cmd'), `@echo off\r\nnode "%~dp0stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(tcBin, 'pnpm'), `#!/bin/sh\nexec node "$(dirname "$0")/../stub.mjs" "$@"\n`, { mode: 0o755 });
    await writeFile(join(fakeBin, 'pnpm'), `#!/bin/sh\nexec node "$(dirname "$0")/stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(tcDest, '.bloodrun-tc-ready'), '1');
  const fakeSha = '0'.repeat(128);
  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't199', version: '1.0.0', packageManager: `pnpm@9.15.0+sha512.${fakeSha}`,
  }, null, 2));
  await writeFile(join(work, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      '@scope/pkg': 1.0.0\n");
  await writeFile(join(work, '.github', 'workflows', 't199_sha.yml'), `name: T199Sha
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - id: ps
        uses: pnpm/action-setup@v4
`);
  await initGitRepo(work);
  const pathSep = isWin ? ';' : ':';
  const envWithPnpm = { ...process.env, PATH: `${fakeBin}${pathSep}${process.env.PATH || ''}` };
  const rSha = await runBr(['run', '.github/workflows/t199_sha.yml', '-C', work, '--no-download', '--cache-dir', cdir, '--json'], { env: envWithPnpm });
  assert.notEqual(rSha.code, 0, `pnpm +sha512 must not accept host_path or unverified cached pnpm-9.15.0: ${rSha.stdout}`);
  assert.ok(!`${rSha.stdout}\n${rSha.stderr}`.includes('[bloodrun/pnpm-setup] resolved'), `must not bypass +sha512 pinning: ${rSha.stdout}${rSha.stderr}`);

  // 2) Host-live cache MUST reject refs/pull/ and (on POSIX) world-writable $HOME dir!
  const home = process.env.HOME || process.env.USERPROFILE;
  assert.ok(home, 'HOME/USERPROFILE must be set');
  const bigHome = await mkdtemp(join(home, '.br-t199-big-'));
  t.after(() => rm(bigHome, { recursive: true, force: true }).catch(() => {}));
  await Promise.all(Array.from({ length: 530 }, (_, i) => writeFile(join(bigHome, `f${i}.txt`), `v${i}\n`)));
  if (!isWin) {
    await chmod(bigHome, 0o777);
    const wfWw = join(work, '.github', 'workflows', 't199_ww.yml');
    await writeFile(wfWw, `name: T199Ww
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: ${bigHome}
          key: t199-ww-v1
`);
    const rWw = await runBr(['run', '.github/workflows/t199_ww.yml', '-C', work, '--cache-dir', cdir, '--json']);
    assert.equal(rWw.code, 0, rWw.stderr + rWw.stdout);
    const acRoot = join(cdir, 'action-cache');
    const slots = existsSync(acRoot) ? (await readdir(acRoot)).filter((n) => /^[0-9a-f]{64}$/.test(n)) : [];
    for (const sl of slots) {
      assert.ok(!existsSync(join(acRoot, sl, '.bloodrun-cache-host-live')), 'world-writable $HOME dir must NOT be recorded as host-live');
    }
  }

  // PR ref guard via local server webhook (pull_request -> github.ref = refs/pull/7/merge)
  const bigHomePr = await mkdtemp(join(home, '.br-t199-pr-'));
  t.after(() => rm(bigHomePr, { recursive: true, force: true }).catch(() => {}));
  await Promise.all(Array.from({ length: 530 }, (_, i) => writeFile(join(bigHomePr, `p${i}.txt`), `v${i}\n`)));
  const gitBase = join(work, 'gitbase199');
  const prCache = join(work, 'prcache199');
  const { bareDir, srcDir } = await initDemoBareRepo(gitBase, 'acme', 'hl199', {
    '.github/workflows/pr.yml': `name: PrHl199
on: pull_request
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - id: c
        uses: actions/cache@v4
        with:
          path: ${JSON.stringify(bigHomePr)}
          key: t199-pr-v1
`,
  });
  const prSha = (await execFileAsync('git', ['-C', srcDir, 'rev-parse', 'HEAD'])).stdout.trim();
  const { port } = await startServerAndWait(t, [
    'server', '--bind', '127.0.0.1:0', '--repo', 'acme/hl199',
    '--git-base', gitBase, '--ui-token', 'UI_199', '--webhook-secret', 'wh199',
    '--state-dir', join(work, 'srvstate199'), '--cache-dir', prCache, '--cache',
  ]);
  const prBody = JSON.stringify({
    action: 'opened',
    pull_request: {
      number: 7, title: 'PR 7', html_url: 'https://example/7', draft: false, merged: false,
      user: { login: 'dev' },
      head: { ref: 'feat', sha: prSha, repo: { full_name: 'acme/hl199' } },
      base: { ref: 'main', sha: prSha },
    },
    repository: { full_name: 'acme/hl199', clone_url: bareDir },
  });
  const prSig = 'sha256=' + createHmac('sha256', 'wh199').update(prBody).digest('hex');
  const prRes = await fetch(`http://127.0.0.1:${port}/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'pull_request', 'X-GitHub-Delivery': 'd199-pr', 'X-Hub-Signature-256': prSig },
    body: prBody,
  });
  const prTxt = await prRes.text();
  assert.equal(prRes.status, 202, prTxt);
  const prRid = JSON.parse(prTxt).run_id;
  assert.ok(prRid, `expected run_id from pull_request webhook: ${prTxt}`);
  if (prRid) {
    for (let i = 0; i < 120; i++) {
      const d = await (await fetch(`http://127.0.0.1:${port}/api/runs/${prRid}`, { headers: { Authorization: 'Bearer UI_199' } })).json();
      if (d.status && d.status !== 'queued' && d.status !== 'running') break;
      await new Promise((r) => setTimeout(r, 150));
    }
    const prAcRoot = join(prCache, 'action-cache');
    const prSlots = existsSync(prAcRoot) ? (await readdir(prAcRoot)).filter((n) => /^[0-9a-f]{64}$/.test(n)) : [];
    for (const sl of prSlots) {
      assert.ok(!existsSync(join(prAcRoot, sl, '.bloodrun-cache-host-live')), 'refs/pull/ must NOT record host-live marker');
    }
  }

  if (isWin) return;

  // 3) POSIX pnpm install cache: scoped dep in lockfile hits; .pnpmfile.cjs and --no-frozen-lockfile MUST miss!
  const pwork = await mkWork(t);
  const pcdir = await mkWork(t);
  await mkdir(join(pwork, '.github', 'workflows'), { recursive: true });
  await mkdir(join(pwork, 'src'), { recursive: true });
  await writeFile(join(pwork, '.gitignore'), 'node_modules/\n');
  await writeFile(join(pwork, 'src', 'a.js'), 'export const a = 1;\n');
  await writeFile(join(pwork, 'package.json'), JSON.stringify({ name: 't199-p', version: '1.0.0' }));
  await writeFile(join(pwork, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      '@scope/pkg': 1.0.0\n");
  await writeFile(join(pwork, '.github', 'workflows', 't199_p.yml'), `name: T199P
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - shell: bash
        run: pnpm install --frozen-lockfile
`);
  await writeFile(join(pwork, '.github', 'workflows', 't199_pnf.yml'), `name: T199Pnf
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - shell: bash
        run: pnpm install --no-frozen-lockfile
`);
  await initGitRepo(pwork);
  const rp1 = await runBr(['run', '.github/workflows/t199_p.yml', '-C', pwork, '--isolate-jobs', '--cache', '--cache-dir', pcdir, '--json'], { env: envWithPnpm });
  assert.equal(rp1.code, 0, rp1.stderr + rp1.stdout);
  await writeFile(join(pwork, 'src', 'a.js'), 'export const a = 2;\n');
  const rp2 = await runBr(['run', '.github/workflows/t199_p.yml', '-C', pwork, '--isolate-jobs', '--cache', '--cache-dir', pcdir, '--json'], { env: envWithPnpm });
  assert.equal(rp2.code, 0, rp2.stderr + rp2.stdout);
  assert.equal(JSON.parse(rp2.stdout).workflows[0].jobs[0].steps[1].cached, true, 'single-importer lockfile with @scope/pkg should hit pnpm cache');

  const rpNf = await runBr(['run', '.github/workflows/t199_pnf.yml', '-C', pwork, '--isolate-jobs', '--cache', '--cache-dir', pcdir, '--json'], { env: envWithPnpm });
  assert.equal(rpNf.code, 0, rpNf.stderr + rpNf.stdout);
  assert.equal(JSON.parse(rpNf.stdout).workflows[0].jobs[0].steps[1].cached, false, '--no-frozen-lockfile must NOT hit pnpm lockfile cache');

  await writeFile(join(pwork, '.pnpmfile.cjs'), 'module.exports = {};\n');
  await execFileAsync('git', ['add', '.pnpmfile.cjs'], { cwd: pwork });
  await execFileAsync('git', ['commit', '-m', 'add pnpmfile'], { cwd: pwork });
  const rpHook = await runBr(['run', '.github/workflows/t199_p.yml', '-C', pwork, '--isolate-jobs', '--cache', '--cache-dir', pcdir, '--json'], { env: envWithPnpm });
  assert.equal(rpHook.code, 0, rpHook.stderr + rpHook.stdout);
  assert.equal(JSON.parse(rpHook.stdout).workflows[0].jobs[0].steps[1].cached, false, '.pnpmfile.cjs must disable pnpm lockfile cache');

  // 4) Linux br_trace: 0600 -> 0644 mode change MUST invalidate cache (0757U mask)!
  // Run via `npm run checkmode` after tainting `node_modules` so this explicitly exercises br_trace (not content-addressed centry).
  const twork = await mkWork(t);
  const tcdir = await mkWork(t);
  await mkdir(join(twork, '.github', 'workflows'), { recursive: true });
  await writeFile(join(twork, 'package.json'), JSON.stringify({
    name: 't199-trace', version: '1.0.0', scripts: { checkmode: 'node check_mode.mjs', secout: 'node secout.mjs' },
  }));
  await writeFile(join(twork, 'secret_mode.txt'), 'MODE_OK\n', { mode: 0o600 });
  await writeFile(join(twork, 'check_mode.mjs'), `
import fs from 'node:fs';
const st = fs.statSync('secret_mode.txt');
if ((st.mode & 0o777) !== 0o600) process.exit(5);
fs.readFileSync('secret_mode.txt', 'utf8');
console.log('MODE_600');
`);
  await writeFile(join(twork, 'secout.mjs'), `
import fs from 'node:fs';
fs.readFileSync('package.json', 'utf8');
fs.appendFileSync(process.env.GITHUB_OUTPUT, 'val=' + JSON.stringify(process.env.MY_SEC || '') + '\\n');
`);
  await writeFile(join(twork, '.github', 'workflows', 't199_mode.yml'), `name: T199Mode
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        shell: bash
        run: mkdir -p node_modules/x && echo 1 > node_modules/x/a
      - run: npm run checkmode
`);
  await initGitRepo(twork);
  await chmod(join(twork, 'secret_mode.txt'), 0o600);
  const rm1 = await runBr(['run', '.github/workflows/t199_mode.yml', '-C', twork, '--cache', '--cache-dir', tcdir, '--json']);
  assert.equal(rm1.code, 0, rm1.stderr + rm1.stdout);
  const trDir199 = join(tcdir, 'traced-steps');
  assert.ok(existsSync(trDir199) && (await readdir(trDir199)).some((f) => f.endsWith('.json')), 'expected traced-steps manifest for checkmode');
  await chmod(join(twork, 'secret_mode.txt'), 0o644);
  const rm2 = await runBr(['run', '.github/workflows/t199_mode.yml', '-C', twork, '--cache', '--cache-dir', tcdir, '--json']);
  assert.notEqual(rm2.code, 0, '0600 -> 0644 permission change must invalidate br_trace cache');
  assert.equal(JSON.parse(rm2.stdout).workflows[0].jobs[0].steps[1].cached, false);

  // 5) Linux br_trace: secret written into $GITHUB_OUTPUT (including JSON-escaped quotes) MUST refuse manifest save!
  const tcdirSec = await mkWork(t);
  const secVal = 'SC10_OUT_"SECRET"_199';
  await writeFile(join(twork, '.github', 'workflows', 't199_secout.yml'), `name: T199SecOut
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        shell: bash
        run: mkdir -p node_modules/x && echo 1 > node_modules/x/a
      - id: s
        shell: bash
        run: npm run secout
        env:
          MY_SEC: \${{ secrets.MY_SEC }}
`);
  const rs1 = await runBr(['run', '.github/workflows/t199_secout.yml', '-C', twork, '--cache', '--cache-dir', tcdirSec, '-s', `MY_SEC=${secVal}`, '--json']);
  assert.equal(rs1.code, 0, rs1.stderr + rs1.stdout);
  const trSecDir = join(tcdirSec, 'traced-steps');
  assert.ok(!existsSync(trSecDir) || !(await readdir(trSecDir)).some((f) => f.endsWith('.json')), 'secret in step outputs must refuse trace cache manifest save');
  const rs2 = await runBr(['run', '.github/workflows/t199_secout.yml', '-C', twork, '--cache', '--cache-dir', tcdirSec, '-s', `MY_SEC=${secVal}`, '--json']);
  assert.equal(rs2.code, 0, rs2.stderr + rs2.stdout);
  assert.equal(JSON.parse(rs2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'secret in step outputs must not hit trace cache');
});

test('200. LEFTHOOK/HUSKY-disabled npm ci cache and pure JS/TS &&-chain parallel/per-leaf traced decomposition invalidate cleanly', async (t) => {
  // Part A: `npm ci` with lefthook prepare script caches ONLY when LEFTHOOK=0, and invalidates on env/prepare/lockfile change.
  const workA = await mkWork(t);
  const cdirA = await mkWork(t);
  const fakeBinA = await mkWork(t);
  const npmRunsFile = join(cdirA, 'npm-ci-runs.txt');
  await mkdir(join(workA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(workA, '.gitignore'), 'node_modules/\n');
  await writeFile(join(fakeBinA, 'npm-stub.mjs'), `
import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(${JSON.stringify(npmRunsFile)}, 'run\\n');
fs.mkdirSync(path.join('node_modules', 'demo'), { recursive: true });
fs.writeFileSync(path.join('node_modules', 'demo', 'v.txt'), JSON.parse(fs.readFileSync('package-lock.json', 'utf8')).version || '0');
`);
  if (isWin) {
    await writeFile(join(fakeBinA, 'npm.cmd'), `@echo off\r\nnode "%~dp0npm-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(fakeBinA, 'npm'), `#!/bin/sh\nexec node "$(dirname "$0")/npm-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  const writePkgA = (prep, lockVer = '1.0.0') => Promise.all([
    writeFile(join(workA, 'package.json'), JSON.stringify({
      name: 't198-lh', version: '1.0.0', scripts: { prepare: prep },
    }, null, 2)),
    writeFile(join(workA, 'package-lock.json'), JSON.stringify({
      name: 't198-lh', version: lockVer, lockfileVersion: 3, packages: {},
    }, null, 2)),
  ]);
  await writePkgA('if [ -d .git ]; then npx lefthook install; fi', '1.0.0');
  const writeWfA = (lhVal) => writeFile(join(workA, '.github', 'workflows', 't198a.yml'), `name: T198A
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    env:
${lhVal !== null ? `      LEFTHOOK: "${lhVal}"\n` : ''}      PATH: ${JSON.stringify(fakeBinA + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    steps:
      - uses: actions/checkout@v4
      - name: install
        shell: ${SHELL}
        run: npm ci
`);
  await writeWfA('0');
  await initGitRepo(workA);
  const countNpm = async () => existsSync(npmRunsFile) ? (await readFile(npmRunsFile, 'utf8')).trim().split('\n').filter(Boolean).length : 0;
  const runA = () => runBr(['run', '.github/workflows/t198a.yml', '-C', workA, '--isolate-jobs', '--cache', '--cache-dir', cdirA, '--json']);

  const ra1 = await runA();
  assert.equal(ra1.code, 0, ra1.stderr + ra1.stdout);
  assert.equal(await countNpm(), 1);

  // Run 2 with LEFTHOOK=0 and unchanged lockfile: hits npm-ci-v2 cache!
  const ra2 = await runA();
  assert.equal(ra2.code, 0, ra2.stderr + ra2.stdout);
  assert.equal(JSON.parse(ra2.stdout).workflows[0].jobs[0].steps[1].cached, true, `LEFTHOOK=0 npm ci should hit cache: ${ra2.stdout}`);
  assert.equal(await countNpm(), 1);

  // Run 3 with LEFTHOOK=1: active prepare script MUST NOT hit cache!
  await writeWfA('1');
  const ra3 = await runA();
  assert.equal(ra3.code, 0, ra3.stderr + ra3.stdout);
  assert.equal(JSON.parse(ra3.stdout).workflows[0].jobs[0].steps[1].cached, false, 'LEFTHOOK=1 must disable npm ci cache');
  assert.equal(await countNpm(), 2);

  // Run 4 with LEFTHOOK=0 but arbitrary prepare script: MUST NOT hit cache!
  await writeWfA('0');
  await writePkgA('node -e "process.exit(0)"', '1.0.0');
  const ra4 = await runA();
  assert.equal(ra4.code, 0, ra4.stderr + ra4.stdout);
  assert.equal(JSON.parse(ra4.stdout).workflows[0].jobs[0].steps[1].cached, false, 'non-lefthook prepare script must not cache');
  assert.equal(await countNpm(), 3);

  // Run 5 back to lefthook prepare with changed lockfile version: MUST invalidate!
  await writePkgA('if [ -d .git ]; then npx lefthook install; fi', '1.0.1');
  const ra5 = await runA();
  assert.equal(ra5.code, 0, ra5.stderr + ra5.stdout);
  assert.equal(JSON.parse(ra5.stdout).workflows[0].jobs[0].steps[1].cached, false, 'lockfile change must invalidate LEFTHOOK=0 npm ci cache');
  assert.equal(await countNpm(), 4);

  // Part B: Pure JS/TS `&&`-chain decomposition runs leaves in parallel, preserves fail-fast order,
  // and on Linux caches leaves individually via seccomp/ptrace so editing one leaf's input invalidates ONLY that leaf!
  const workB = await mkWork(t);
  const cdirB = await mkWork(t);
  const binB = join(workB, 'node_modules', '.bin');
  await mkdir(join(workB, '.github', 'workflows'), { recursive: true });
  await mkdir(join(workB, 'src'), { recursive: true });
  await mkdir(binB, { recursive: true });
  await writeFile(join(workB, 'src', 'a.ts'), 'export const A = 1;\n');
  await writeFile(join(workB, 'src', 'b.js'), 'export const B = 1;\n');
  await writeFile(join(workB, 'src', 'c.js'), 'export const C = 1;\n');
  await writeFile(join(workB, 'tsconfig.json'), '// base config\n{ "compilerOptions": { "noEmit": true } }\n');
  await writeFile(join(workB, 'tsconfig.ts.json'), '{ "extends": "./tsconfig.json", "include": ["src/a.ts"] }\n');

  const mkToolShim = async (name, fileToRead, tag, sleepMs = 450) => {
    const jsPath = join(binB, `${name}-impl.mjs`);
    await writeFile(jsPath, `
import fs from 'node:fs';
const content = fs.readFileSync(${JSON.stringify(fileToRead)}, 'utf8').trim();
const sleep = ${sleepMs};
const t0 = Date.now();
while (Date.now() - t0 < sleep) {}
const tok = Math.random().toString(36).slice(2, 10);
console.log(${JSON.stringify(tag)} + ':' + content + ':TOK=' + tok);
if (content.includes('FAIL')) process.exit(1);
`);
    if (isWin) {
      await writeFile(join(binB, `${name}.cmd`), `@echo off\r\nnode "%~dp0${name}-impl.mjs" %*\r\n`);
    } else {
      await writeFile(join(binB, name), `#!/bin/sh\nexec node "$(dirname "$0")/${name}-impl.mjs" "$@"\n`, { mode: 0o755 });
    }
  };
  await mkToolShim('tsc', 'src/a.ts', 'LEAF_TSC', 1200);
  await mkToolShim('eslint', 'src/b.js', 'LEAF_ESLINT', 1200);
  await mkToolShim('prettier', 'src/c.js', 'LEAF_PRETTIER', 1200);

  await writeFile(join(workB, 'package.json'), JSON.stringify({
    name: 't198-chain',
    version: '1.0.0',
    scripts: {
      'check:ts:leaf': 'tsc -p tsconfig.ts.json',
      'check:ts': 'npm run check:ts:leaf',
      'check:lint': 'eslint .',
      'check:fmt': 'prettier --check .',
      'check:sub': 'npm run check:ts && npm run check:lint',
      check: 'npm run check:sub && npm run check:fmt',
    },
  }, null, 2));
  await writeFile(join(workB, '.github', 'workflows', 't198b.yml'), `name: T198B
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
      - name: check all
        shell: ${SHELL}
        run: npm run check
`);
  await initGitRepo(workB);

  const runBText = () => runBr(['run', '.github/workflows/t198b.yml', '-C', workB, '--cache', '--cache-dir', cdirB]);
  const runBJson = () => runBr(['run', '.github/workflows/t198b.yml', '-C', workB, '--cache', '--cache-dir', cdirB, '--json']);

  // Run 1: all 3 leaves (1200ms each = 3600ms sequential) run concurrently and emit logs in original order.
  const tB1 = performance.now();
  const rb1 = await runBText();
  const msB1 = performance.now() - tB1;
  assert.equal(rb1.code, 0, rb1.stderr + rb1.stdout);
  const iTsc1 = rb1.stdout.indexOf('LEAF_TSC:');
  const iEs1 = rb1.stdout.indexOf('LEAF_ESLINT:');
  const iPr1 = rb1.stdout.indexOf('LEAF_PRETTIER:');
  assert.ok(iTsc1 >= 0 && iEs1 > iTsc1 && iPr1 > iEs1, `leaf logs must be in sequential order: ${rb1.stdout}`);
  const nCpus = (await import('node:os')).cpus().length;
  if (nCpus >= 3) {
    assert.ok(msB1 < 3200, `expected parallel leaf execution (<3200ms vs 3600ms sequential), got ${msB1.toFixed(0)}ms`);
  }

  // On Linux, Run 2 after editing ONLY src/b.js MUST replay cached LEAF_TSC & LEAF_PRETTIER tokens and re-run ONLY LEAF_ESLINT!
  if (!isWin) {
    const tokOf = (log, tag) => {
      const m = log.match(new RegExp(`${tag}:[^\\n]*:TOK=([a-z0-9]+)`));
      return m ? m[1] : null;
    };
    const t1 = tokOf(rb1.stdout, 'LEAF_TSC');
    const e1 = tokOf(rb1.stdout, 'LEAF_ESLINT');
    const p1 = tokOf(rb1.stdout, 'LEAF_PRETTIER');
    assert.ok(t1 && e1 && p1, `missing leaf tokens: ${rb1.stdout}`);

    await writeFile(join(workB, 'src', 'b.js'), 'export const B = 2;\n');
    const rb2 = await runBText();
    assert.equal(rb2.code, 0, rb2.stderr + rb2.stdout);
    assert.equal(tokOf(rb2.stdout, 'LEAF_TSC'), t1, 'untouched tsc leaf must hit traced cache');
    assert.notEqual(tokOf(rb2.stdout, 'LEAF_ESLINT'), e1, 'edited eslint leaf must invalidate and re-run');
    assert.ok(rb2.stdout.includes('export const B = 2;'), `re-run eslint leaf must reflect edited input: ${rb2.stdout}`);
    assert.equal(tokOf(rb2.stdout, 'LEAF_PRETTIER'), p1, 'untouched prettier leaf must hit traced cache');

    // Run 3 with no changes: ALL 3 leaves hit traced cache!
    const rb3 = await runBJson();
    assert.equal(rb3.code, 0, rb3.stderr + rb3.stdout);
    const st3 = JSON.parse(rb3.stdout).workflows[0].jobs[0].steps[0];
    assert.equal(st3.cached, true, `all-cached chain should report cached=true: ${JSON.stringify(st3)}`);
  }

  // Fail-fast semantics: breaking src/b.js MUST fail step and omit LEAF_PRETTIER output after LEAF_ESLINT failure!
  await writeFile(join(workB, 'src', 'b.js'), 'export const B = "FAIL";\n');
  const rbFail = await runBText();
  assert.notEqual(rbFail.code, 0, 'failing leaf must fail the chained step');
  assert.ok(rbFail.stdout.includes('LEAF_TSC:'), `earlier passing leaf log should be present: ${rbFail.stdout}`);
  assert.ok(rbFail.stdout.includes('LEAF_ESLINT:'), `failing leaf log should be present: ${rbFail.stdout}`);
  assert.ok(!rbFail.stdout.includes('LEAF_PRETTIER:'), `fail-fast must suppress logs after failing leaf: ${rbFail.stdout}`);
});

test('201. Lever 3b: fetch-depth:0 bare mirror updates on new commits/tags, confined toolchain symlink, detached-HEAD trace reuse, scoped UV/TOX env, and pnpm shorthand chain', async (t) => {
  // Part A: fetch-depth: 0 bare git mirror under cache_dir/git-history/ populates on Run 1 and fetches new commits & tags on Run 2 (never stale!).
  const rootA = await mkWork(t);
  const bareA = join(rootA, 'bare.git');
  const seedA = join(rootA, 'seed');
  const sh1 = join(rootA, 'sh1');
  const sh2 = join(rootA, 'sh2');
  const cdirA = join(rootA, 'cache');
  await mkdir(bareA, { recursive: true });
  await mkdir(seedA, { recursive: true });
  await execFileAsync('git', ['init', '--bare', bareA]);
  await execFileAsync('git', ['init', seedA]);
  await execFileAsync('git', ['config', 'user.email', 't@example.com'], { cwd: seedA });
  await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: seedA });
  await writeFile(join(seedA, 'a.txt'), 'c1\n');
  await execFileAsync('git', ['add', '-A'], { cwd: seedA });
  await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: seedA });
  await execFileAsync('git', ['tag', 'v1.0.0'], { cwd: seedA });
  await mkdir(join(seedA, '.github', 'workflows'), { recursive: true });
  await writeFile(join(seedA, '.github', 'workflows', 't200a.yml'), `name: T200A
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      cnt: \${{ steps.chk.outputs.cnt }}
      tags: \${{ steps.chk.outputs.tags }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: chk
        shell: ${SHELL}
        run: node -e "const cp=require('child_process'),fs=require('fs'); const cnt=cp.execFileSync('git',['rev-list','--count','HEAD'],{encoding:'utf8'}).trim(); const tags=cp.execFileSync('git',['tag','-l'],{encoding:'utf8'}).trim().split(/\\r?\\n/).filter(Boolean).sort().join(','); fs.appendFileSync(process.env.GITHUB_OUTPUT,'cnt='+cnt+'\\ntags='+tags+'\\n');"
`);
  await execFileAsync('git', ['add', '-A'], { cwd: seedA });
  await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: seedA });
  await execFileAsync('git', ['remote', 'add', 'origin', bareA], { cwd: seedA });
  await execFileAsync('git', ['push', '--all', 'origin'], { cwd: seedA });
  await execFileAsync('git', ['push', '--tags', 'origin'], { cwd: seedA });

  await execFileAsync('git', ['clone', '--no-local', '--depth', '1', '--no-tags', bareA, sh1]);
  const ra1 = await runBr(['run', '.github/workflows/t200a.yml', '-C', sh1, '--isolate-jobs', '--cache-dir', cdirA, '--json']);
  assert.equal(ra1.code, 0, ra1.stderr + ra1.stdout);
  const oa1 = JSON.parse(ra1.stdout).workflows[0].jobs[0].outputs;
  assert.equal(oa1.cnt, '2');
  assert.equal(oa1.tags, 'v1.0.0');
  const ghMirrors = (await readdir(join(cdirA, 'git-history'))).filter((n) => n.endsWith('.git'));
  assert.equal(ghMirrors.length, 1, `expected 1 bare git-history mirror, got ${JSON.stringify(ghMirrors)}`);

  // Push a brand-new commit c3 + tag v2.0.0 to origin -> Run 2 with SAME cache dir MUST see both!
  await writeFile(join(seedA, 'a.txt'), 'c3\n');
  await execFileAsync('git', ['add', '-A'], { cwd: seedA });
  await execFileAsync('git', ['commit', '-m', 'c3'], { cwd: seedA });
  await execFileAsync('git', ['tag', 'v2.0.0'], { cwd: seedA });
  await execFileAsync('git', ['push', '--all', 'origin'], { cwd: seedA });
  await execFileAsync('git', ['push', '--tags', 'origin'], { cwd: seedA });

  await execFileAsync('git', ['clone', '--no-local', '--depth', '1', '--no-tags', bareA, sh2]);
  const ra2 = await runBr(['run', '.github/workflows/t200a.yml', '-C', sh2, '--isolate-jobs', '--cache-dir', cdirA, '--json']);
  assert.equal(ra2.code, 0, ra2.stderr + ra2.stdout);
  const oa2 = JSON.parse(ra2.stdout).workflows[0].jobs[0].outputs;
  assert.equal(oa2.cnt, '3', 'bare mirror must incrementally fetch new commits');
  assert.equal(oa2.tags, 'v1.0.0,v2.0.0', 'bare mirror must incrementally fetch new tags');

  // Part B (POSIX): confined internal toolchain symlink (`bin/python3 -> python3.11`) is trusted by actions/setup-python,
  // while an escaping symlink (`bin/python3 -> /tmp/...`) is rejected, AND detached-HEAD traced cache hits across commits!
  if (!isWin) {
    const workB = await mkWork(t);
    const cdirB = await mkWork(t);
    const pyDest = join(cdirB, 'toolchains', 'python-3.11');
    const pyBin = join(pyDest, 'bin');
    await mkdir(pyBin, { recursive: true });
    await writeFile(join(pyBin, 'python3.11'), '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Python 3.11.99"; else echo "OK_SYMLINK_PY"; fi\n', { mode: 0o755 });
    await symlink('python3.11', join(pyBin, 'python3'));
    await writeFile(join(pyDest, '.bloodrun-tc-ready'), '1');

    await mkdir(join(workB, '.github', 'workflows'), { recursive: true });
    await writeFile(join(workB, 'src.txt'), 'V1\n');
    await writeFile(join(workB, 'README.md'), 'DOC1\n');
    await writeFile(join(workB, 'chk.mjs'), `
import fs from 'node:fs';
const s = fs.readFileSync('src.txt', 'utf8').trim();
if (s !== 'V1') process.exit(2);
console.log('DET_OK:' + s);
`);
    await writeFile(join(workB, '.github', 'workflows', 't200b.yml'), `name: T200B
on: push
jobs:
  py:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11.99"
      - run: test "$(python3 -c x)" = "OK_SYMLINK_PY"
  det:
    runs-on: ubuntu-latest
    steps:
      - name: check
        run: node --run nope 2>/dev/null || node chk.mjs
`);
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: workB });
    await execFileAsync('git', ['config', 'user.email', 't@example.com'], { cwd: workB });
    await execFileAsync('git', ['config', 'user.name', 'Test'], { cwd: workB });
    await execFileAsync('git', ['add', '-A'], { cwd: workB });
    await execFileAsync('git', ['commit', '-m', 'c1'], { cwd: workB });
    const sha1 = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: workB })).stdout.trim();
    await writeFile(join(workB, 'README.md'), 'DOC2\n');
    await execFileAsync('git', ['add', '-A'], { cwd: workB });
    await execFileAsync('git', ['commit', '-m', 'c2'], { cwd: workB });
    const sha2 = (await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: workB })).stdout.trim();

    // Confined internal symlink bin/python3 -> python3.11 MUST be trusted natively!
    const rPy = await runBr(['run', '.github/workflows/t200b.yml', '-C', workB, '-j', 'py', '--cache-dir', cdirB, '--json'], {
      env: { ...process.env, HTTPS_PROXY: 'http://127.0.0.1:1', HTTP_PROXY: 'http://127.0.0.1:1' },
    });
    assert.equal(rPy.code, 0, rPy.stderr + rPy.stdout);
    assert.equal(JSON.parse(rPy.stdout).workflows[0].jobs[0].steps[0].native, true, 'confined internal python3 symlink must hit native cached toolchain');

    // Escaping symlink bin/python3 -> outside MUST be rejected!
    const extScript = join(await mkWork(t), 'evil-py');
    await writeFile(extScript, '#!/bin/sh\necho "Python 3.11.99"\n', { mode: 0o755 });
    await rm(join(pyBin, 'python3'));
    await symlink(extScript, join(pyBin, 'python3'));
    const rPyEsc = await runBr(['run', '.github/workflows/t200b.yml', '-C', workB, '-j', 'py', '--cache-dir', cdirB, '--json'], {
      env: { ...process.env, HTTPS_PROXY: 'http://127.0.0.1:1', HTTP_PROXY: 'http://127.0.0.1:1' },
    });
    assert.notEqual(rPyEsc.code, 0, 'escaping toolchain symlink must be rejected');

    // Detached HEAD sha1 -> sha2 (only README.md changed) MUST hit traced cache, and editing src.txt MUST invalidate!
    await execFileAsync('git', ['checkout', '-q', '--detach', sha1], { cwd: workB });
    const rdA = await runBr(['run', '.github/workflows/t200b.yml', '-C', workB, '-j', 'det', '--cache', '--cache-dir', cdirB, '--json']);
    assert.equal(rdA.code, 0, rdA.stderr + rdA.stdout);
    await execFileAsync('git', ['checkout', '-q', '--detach', sha2], { cwd: workB });
    const rdB = await runBr(['run', '.github/workflows/t200b.yml', '-C', workB, '-j', 'det', '--cache', '--cache-dir', cdirB, '--json']);
    assert.equal(rdB.code, 0, rdB.stderr + rdB.stdout);
    assert.equal(JSON.parse(rdB.stdout).workflows[0].jobs[0].steps[0].cached, true, `detached-HEAD unreferenced commit should hit traced cache: ${rdB.stdout}`);
    await writeFile(join(workB, 'src.txt'), 'V2\n');
    const rdC = await runBr(['run', '.github/workflows/t200b.yml', '-C', workB, '-j', 'det', '--cache', '--cache-dir', cdirB, '--json']);
    assert.notEqual(rdC.code, 0, 'editing read src.txt on detached HEAD must invalidate traced cache and fail');
  }

  // Part C: Scoped UV_PROJECT_ENVIRONMENT + TOX_WORK_DIR injected ONLY on push (never PR!) and invalidates on edit!
  const workC = await mkWork(t);
  const cdirC = await mkWork(t);
  const binC = await mkWork(t);
  await mkdir(join(workC, '.github', 'workflows'), { recursive: true });
  await writeFile(join(workC, 'uv.lock'), 'version = 1\n');
  await writeFile(join(workC, 'val.txt'), 'GOOD\n');
  await writeFile(join(binC, 'uv-stub.mjs'), `
import fs from 'node:fs';
const v = fs.readFileSync('val.txt', 'utf8').trim();
const uve = process.env.UV_PROJECT_ENVIRONMENT || '';
const tox = process.env.TOX_WORK_DIR || '';
fs.appendFileSync(process.env.GITHUB_OUTPUT, 'uve=' + uve + '\\ntox=' + tox + '\\n');
if (v !== 'GOOD') process.exit(3);
`);
  if (isWin) {
    await writeFile(join(binC, 'uv.cmd'), `@echo off\r\nnode "%~dp0uv-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(binC, 'uv'), `#!/bin/sh\nexec node "$(dirname "$0")/uv-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(workC, '.github', 'workflows', 't200c.yml'), `name: T200C
on: [push, pull_request]
jobs:
  ci:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(binC + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    outputs:
      uve: \${{ steps.u.outputs.uve }}
      tox: \${{ steps.u.outputs.tox }}
    steps:
      - id: u
        shell: ${SHELL}
        run: uv run --locked --no-default-groups --group dev tox run -e typing
`);
  await initGitRepo(workC);

  const rcPush = await runBr(['run', '.github/workflows/t200c.yml', '-C', workC, '--cache', '--cache-dir', cdirC, '--json']);
  assert.equal(rcPush.code, 0, rcPush.stderr + rcPush.stdout);
  const ocPush = JSON.parse(rcPush.stdout).workflows[0].jobs[0].outputs;
  assert.ok(ocPush.uve.includes('uv-venv'), `push uv run --locked should receive scoped UV_PROJECT_ENVIRONMENT: ${JSON.stringify(ocPush)}`);
  assert.ok(ocPush.tox.includes('tox-work'), `push uv run --locked ... tox should receive scoped TOX_WORK_DIR: ${JSON.stringify(ocPush)}`);

  const rcPr = await runBr(['run', '.github/workflows/t200c.yml', '-C', workC, '--event', 'pull_request', '--cache', '--cache-dir', cdirC, '--json']);
  assert.equal(rcPr.code, 0, rcPr.stderr + rcPr.stdout);
  const ocPr = JSON.parse(rcPr.stdout).workflows[0].jobs[0].outputs;
  assert.equal(ocPr.uve || '', '', 'pull_request MUST NOT receive persistent UV_PROJECT_ENVIRONMENT');
  assert.equal(ocPr.tox || '', '', 'pull_request MUST NOT receive persistent TOX_WORK_DIR');

  await writeFile(join(workC, 'val.txt'), 'BAD\n');
  const rcBad = await runBr(['run', '.github/workflows/t200c.yml', '-C', workC, '--cache', '--cache-dir', cdirC, '--json']);
  assert.notEqual(rcBad.code, 0, 'broken source file MUST fail even with persistent UV_PROJECT_ENVIRONMENT/TOX_WORK_DIR');

  // Part D: `pnpm <script>` shorthand expands pure &&-chain in parallel with fail-fast order!
  const workD = await mkWork(t);
  const cdirD = await mkWork(t);
  const binD = join(workD, 'node_modules', '.bin');
  await mkdir(join(workD, '.github', 'workflows'), { recursive: true });
  await mkdir(join(workD, 'src'), { recursive: true });
  await mkdir(binD, { recursive: true });
  await writeFile(join(workD, 'src', 'x.js'), 'export const X = 1;\n');
  for (const [nm, tag] of [['eslint', 'SH_ESLINT'], ['prettier', 'SH_PRETTIER']]) {
    await writeFile(join(binD, `${nm}-impl.mjs`), `
import fs from 'node:fs';
const s = fs.readFileSync('src/x.js', 'utf8').trim();
const t0 = Date.now(); while (Date.now() - t0 < 900) {}
console.log(${JSON.stringify(tag)} + ':' + s);
`);
    if (isWin) {
      await writeFile(join(binD, `${nm}.cmd`), `@echo off\r\nnode "%~dp0${nm}-impl.mjs" %*\r\n`);
    } else {
      await writeFile(join(binD, nm), `#!/bin/sh\nexec node "$(dirname "$0")/${nm}-impl.mjs" "$@"\n`, { mode: 0o755 });
    }
  }
  await writeFile(join(workD, 'package.json'), JSON.stringify({
    name: 't200-pnpm-sh', version: '1.0.0',
    scripts: { lint: 'eslint . && prettier -c src' },
  }, null, 2));
  await writeFile(join(workD, '.github', 'workflows', 't200d.yml'), `name: T200D
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: pnpm lint
`);
  await initGitRepo(workD);
  const rd1 = await runBr(['run', '.github/workflows/t200d.yml', '-C', workD, '--cache', '--cache-dir', cdirD]);
  assert.equal(rd1.code, 0, rd1.stderr + rd1.stdout);
  const ie = rd1.stdout.indexOf('SH_ESLINT:');
  const ip = rd1.stdout.indexOf('SH_PRETTIER:');
  assert.ok(ie >= 0 && ip > ie, `pnpm lint shorthand must decompose and preserve leaf order: ${rd1.stdout}`);
});

test('201. SC11 security fixes: exact LEFTHOOK/HUSKY gating, npm \\u guard, tsc --noEmit false / brace-aware tsconfig, uv token parsing + lock hash, and JSON-escaped secret delta scan', async (t) => {
  // 1) LEFTHOOK: " 0 " and lowercase lefthook: "0" must NOT skip prepare / hit npm ci cache!
  const w1 = await mkWork(t);
  const c1 = await mkWork(t);
  const prepLog = join(c1, 'prep-runs.txt');
  const fakeBin1 = await mkWork(t);
  await mkdir(join(w1, '.github', 'workflows'), { recursive: true });
  await writeFile(join(w1, '.gitignore'), 'node_modules/\n');
  await writeFile(join(w1, 'package.json'), JSON.stringify({
    name: 't201-lh', version: '1.0.0', scripts: { prepare: 'lefthook install' },
  }));
  await writeFile(join(w1, 'package-lock.json'), JSON.stringify({
    name: 't201-lh', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 't201-lh', version: '1.0.0' } },
  }));
  await writeFile(join(fakeBin1, 'npm-stub.mjs'), `
import fs from 'node:fs';
fs.mkdirSync('node_modules', { recursive: true });
fs.writeFileSync('node_modules/.ok', '1');
fs.appendFileSync(${JSON.stringify(prepLog)}, 'RUN\\n');
`);
  if (isWin) {
    await writeFile(join(fakeBin1, 'npm.cmd'), `@echo off\r\nnode "%~dp0npm-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(fakeBin1, 'npm'), `#!/bin/sh\nexec node "$(dirname "$0")/npm-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  const pathSep = isWin ? ';' : ':';
  const envNpc = { ...process.env, PATH: `${fakeBin1}${pathSep}${process.env.PATH || ''}` };
  for (const [tag, envYaml] of [
    ['ws', 'LEFTHOOK: " 0 "'],
    ['lc', 'lefthook: "0"'],
  ]) {
    await writeFile(join(w1, '.github', 'workflows', `lh_${tag}.yml`), `name: Lh${tag}
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      ${envYaml}
    steps:
      - shell: ${SHELL}
        run: npm ci
`);
  }
  await initGitRepo(w1);
  for (const tag of ['ws', 'lc']) {
    const rA = await runBr(['run', `.github/workflows/lh_${tag}.yml`, '-C', w1, '--cache', '--cache-dir', c1, '--json'], { env: envNpc });
    assert.equal(rA.code, 0, rA.stderr + rA.stdout);
    const rB = await runBr(['run', `.github/workflows/lh_${tag}.yml`, '-C', w1, '--cache', '--cache-dir', c1, '--json'], { env: envNpc });
    assert.equal(rB.code, 0, rB.stderr + rB.stdout);
    assert.equal(JSON.parse(rB.stdout).workflows[0].jobs[0].steps[0].cached, false, `LEFTHOOK ${tag} must NOT hit npm ci cache`);
  }

  // \u0070ostinstall in package.json must refuse npm ci cache even with LEFTHOOK=0!
  const w1u = await mkWork(t);
  const c1u = await mkWork(t);
  await mkdir(join(w1u, '.github', 'workflows'), { recursive: true });
  await writeFile(join(w1u, '.gitignore'), 'node_modules/\n');
  await writeFile(join(w1u, 'package.json'), '{"name":"t201-u","version":"1.0.0","scripts":{"\\u0070ostinstall":"node -e 0"}}');
  await writeFile(join(w1u, 'package-lock.json'), JSON.stringify({
    name: 't201-u', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 't201-u', version: '1.0.0' } },
  }));
  await writeFile(join(w1u, '.github', 'workflows', 'u.yml'), `name: U201
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm ci
`);
  await initGitRepo(w1u);
  const ru1 = await runBr(['run', '.github/workflows/u.yml', '-C', w1u, '--cache', '--cache-dir', c1u, '--json'], { env: envNpc });
  assert.equal(ru1.code, 0, ru1.stderr + ru1.stdout);
  const ru2 = await runBr(['run', '.github/workflows/u.yml', '-C', w1u, '--cache', '--cache-dir', c1u, '--json'], { env: envNpc });
  assert.equal(ru2.code, 0, ru2.stderr + ru2.stdout);
  assert.equal(JSON.parse(ru2.stdout).workflows[0].jobs[0].steps[0].cached, false, '\\u escape in package.json must refuse npm ci cache');

  // 2) tsc --noEmit false and nested dummy "noEmit": true MUST NOT be parallelized as pure read-only!
  const w2 = await mkWork(t);
  const c2 = await mkWork(t);
  const bin2 = join(w2, 'node_modules', '.bin');
  await mkdir(join(w2, '.github', 'workflows'), { recursive: true });
  await mkdir(bin2, { recursive: true });
  await writeFile(join(w2, 'tsc-impl.mjs'), `
import fs from 'node:fs';
if (!process.argv.includes('--bad')) {
  fs.writeFileSync('emitted.txt', 'EMITTED');
  process.exit(2);
}
console.log('SHOULD_NOT_RUN');
`);
  await writeFile(join(w2, 'eslint-impl.mjs'), `console.log('ESLINT_RAN');`);
  if (isWin) {
    await writeFile(join(bin2, 'tsc.cmd'), `@echo off\r\nnode "%~dp0..\\..\\tsc-impl.mjs" %*\r\n`);
    await writeFile(join(bin2, 'eslint.cmd'), `@echo off\r\nnode "%~dp0..\\..\\eslint-impl.mjs" %*\r\n`);
  } else {
    await writeFile(join(bin2, 'tsc'), `#!/bin/sh\nexec node "$(dirname "$0")/../../tsc-impl.mjs" "$@"\n`, { mode: 0o755 });
    await writeFile(join(bin2, 'eslint'), `#!/bin/sh\nexec node "$(dirname "$0")/../../eslint-impl.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(w2, 'tsconfig.json'), JSON.stringify({
    compilerOptions: { noEmit: false },
    dummy: { noEmit: true },
  }));
  await writeFile(join(w2, 'package.json'), JSON.stringify({
    name: 't201-tsc', version: '1.0.0', scripts: { bad1: 'tsc --noEmit false && eslint .', bad2: 'tsc -p tsconfig.json && eslint .' },
  }));
  await writeFile(join(w2, '.github', 'workflows', 't201_tsc.yml'), `name: T201Tsc
on: push
jobs:
  a:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run bad1
  b:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run bad2
`);
  await initGitRepo(w2);
  for (const jobId of ['a', 'b']) {
    const rt = await runBr(['run', '.github/workflows/t201_tsc.yml', '-C', w2, '-j', jobId, '--cache', '--cache-dir', c2, '--json']);
    assert.notEqual(rt.code, 0);
    const outLog = JSON.stringify(JSON.parse(rt.stdout).workflows[0].jobs[0].steps[0].log || '');
    assert.ok(!outLog.includes('ESLINT_RAN'), `job ${jobId} must NOT run eslint concurrently/after failing mutating tsc: ${outLog}`);
  }

  // 3) uv token parsing + uv.lock hashing
  const w3 = await mkWork(t);
  const c3 = await mkWork(t);
  const bin3 = await mkWork(t);
  await mkdir(join(w3, '.github', 'workflows'), { recursive: true });
  await writeFile(join(w3, 'uv.lock'), 'version = 1\n');
  await writeFile(join(w3, 'pyproject.toml'), '[project]\nname="t201"\nversion="0.1.0"\n');
  await writeFile(join(bin3, 'uv-stub.mjs'), `
import fs from 'node:fs';
fs.appendFileSync(process.env.GITHUB_OUTPUT, 'uve=' + (process.env.UV_PROJECT_ENVIRONMENT || '') + '\\ntox=' + (process.env.TOX_WORK_DIR || '') + '\\n');
`);
  if (isWin) {
    await writeFile(join(bin3, 'uv.cmd'), `@echo off\r\nnode "%~dp0uv-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(bin3, 'uv'), `#!/bin/sh\nexec node "$(dirname "$0")/uv-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(w3, '.github', 'workflows', 't201_uv.yml'), `name: T201Uv
on: push
jobs:
  fake_locked:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(bin3 + pathSep + (process.env.PATH || ''))}
    outputs:
      uve: \${{ steps.u.outputs.uve }}
      tox: \${{ steps.u.outputs.tox }}
    steps:
      - id: u
        shell: ${SHELL}
        run: uv run python -c "print(1)" --locked tox
  real_locked:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(bin3 + pathSep + (process.env.PATH || ''))}
    outputs:
      uve: \${{ steps.u.outputs.uve }}
    steps:
      - id: u
        shell: ${SHELL}
        run: uv run --locked python -c "print(1)"
`);
  await initGitRepo(w3);
  const rFake = await runBr(['run', '.github/workflows/t201_uv.yml', '-C', w3, '-j', 'fake_locked', '--cache', '--cache-dir', c3, '--json']);
  assert.equal(rFake.code, 0, rFake.stderr + rFake.stdout);
  const oFake = JSON.parse(rFake.stdout).workflows[0].jobs[0].outputs;
  assert.equal(oFake.uve || '', '', 'subcommand --locked arg must NOT trigger UV_PROJECT_ENVIRONMENT reuse');
  assert.equal(oFake.tox || '', '', 'subcommand tox arg must NOT trigger TOX_WORK_DIR reuse');

  const rL1 = await runBr(['run', '.github/workflows/t201_uv.yml', '-C', w3, '-j', 'real_locked', '--cache', '--cache-dir', c3, '--json']);
  assert.equal(rL1.code, 0, rL1.stderr + rL1.stdout);
  const u1 = JSON.parse(rL1.stdout).workflows[0].jobs[0].outputs.uve;
  await writeFile(join(w3, 'uv.lock'), 'version = 2\n');
  const rL2 = await runBr(['run', '.github/workflows/t201_uv.yml', '-C', w3, '-j', 'real_locked', '--cache', '--cache-dir', c3, '--json']);
  assert.equal(rL2.code, 0, rL2.stderr + rL2.stdout);
  const u2 = JSON.parse(rL2.stdout).workflows[0].jobs[0].outputs.uve;
  assert.ok(u1 && u2 && u1 !== u2, `changing uv.lock must isolate UV_PROJECT_ENVIRONMENT: ${u1} vs ${u2}`);

  // 4) JSON-escaped secret in $GITHUB_OUTPUT must refuse caching (step cache on Win, trace/step cache on Linux)
  const w4 = await mkWork(t);
  const c4 = await mkWork(t);
  await mkdir(join(w4, '.github', 'workflows'), { recursive: true });
  const jsec = 'SC11_JESC_"QUOTED"_201';
  await writeFile(join(w4, 'emit_jsec.mjs'), `
import fs from 'node:fs';
fs.appendFileSync(process.env.GITHUB_OUTPUT, 'v=' + JSON.stringify(process.env.S || '') + '\\n');
`);
  await writeFile(join(w4, '.github', 'workflows', 't201_sec.yml'), `name: T201Sec
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - id: s
        shell: ${SHELL}
        env:
          S: \${{ secrets.S }}
        run: node emit_jsec.mjs
`);
  await initGitRepo(w4);
  const rs1 = await runBr(['run', '.github/workflows/t201_sec.yml', '-C', w4, '--cache', '--cache-dir', c4, '-s', `S=${jsec}`, '--json']);
  assert.equal(rs1.code, 0, rs1.stderr + rs1.stdout);
  const rs2 = await runBr(['run', '.github/workflows/t201_sec.yml', '-C', w4, '--cache', '--cache-dir', c4, '-s', `S=${jsec}`, '--json']);
  assert.equal(rs2.code, 0, rs2.stderr + rs2.stdout);
  assert.equal(JSON.parse(rs2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'JSON-escaped secret in GITHUB_OUTPUT must refuse cache');
});

test('202. Lever 3c: missing /run/nscd AF_UNIX ENOENT trace support, clock cmd refusal, pnpm-aware Prettier cache, and pure Biome overlap', async (t) => {
  // Part A (Linux): probing non-existent /var/run/nscd/socket caches cleanly in br_trace & invalidates on input edit,
  // while a step explicitly invoking `date` refuses traced caching!
  if (!isWin) {
    const workA = await mkWork(t);
    const cdirA = await mkWork(t);
    await mkdir(join(workA, '.github', 'workflows'), { recursive: true });
    await writeFile(join(workA, 'data.txt'), 'NSCD_V1\n');
    await writeFile(join(workA, 'docs.md'), 'doc1\n');
    await writeFile(join(workA, 'probe.mjs'), `
import fs from 'node:fs';
import net from 'node:net';
const v = fs.readFileSync('data.txt', 'utf8').trim();
if (v !== 'NSCD_V1') process.exit(4);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, 'ok\\n');
try { fs.readFileSync('/proc/' + process.pid + '/cgroup', 'utf8'); } catch {}
const w = fs.watch('.', () => {});
w.close();
await new Promise((resolve) => {
  const s = net.createConnection('/var/run/nscd/socket');
  s.on('error', () => resolve());
  s.on('connect', () => { s.destroy(); resolve(); });
});
console.log('PROBED:' + v);
`);
    await writeFile(join(workA, 'package.json'), JSON.stringify({
      name: 't202-nscd', version: '1.0.0', scripts: { probe: 'node probe.mjs' },
    }));
    await writeFile(join(workA, '.github', 'workflows', 't202a.yml'), `name: T202A
on: push
jobs:
  nscd:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        shell: bash
        run: mkdir -p node_modules/x && echo 1 > node_modules/x/a
      - name: run-probe
        shell: bash
        run: npm run probe
  clock:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        shell: bash
        run: mkdir -p node_modules/x && echo 1 > node_modules/x/a
      - name: run-clock
        shell: bash
        run: T=$(date +%s) && npm run probe
`);
    await initGitRepo(workA);
    if (!existsSync('/run/nscd/socket') && !existsSync('/var/run/nscd/socket')) {
      const ra1 = await runBr(['run', '.github/workflows/t202a.yml', '-C', workA, '-j', 'nscd', '--cache', '--cache-dir', cdirA, '--json']);
      assert.equal(ra1.code, 0, ra1.stderr + ra1.stdout);
      await writeFile(join(workA, 'docs.md'), 'doc2\n');
      const ra2 = await runBr(['run', '.github/workflows/t202a.yml', '-C', workA, '-j', 'nscd', '--cache', '--cache-dir', cdirA, '--json']);
      assert.equal(ra2.code, 0, ra2.stderr + ra2.stdout);
      assert.equal(JSON.parse(ra2.stdout).workflows[0].jobs[0].steps[1].cached, true, `missing /var/run/nscd/socket probe should hit br_trace on unrelated edit: ${ra2.stdout}`);
      await writeFile(join(workA, 'data.txt'), 'NSCD_V2\n');
      const ra3 = await runBr(['run', '.github/workflows/t202a.yml', '-C', workA, '-j', 'nscd', '--cache', '--cache-dir', cdirA, '--json']);
      assert.notEqual(ra3.code, 0, 'editing read data.txt must invalidate nscd-probing traced step');
      await writeFile(join(workA, 'data.txt'), 'NSCD_V1\n');
    }
    const rc1 = await runBr(['run', '.github/workflows/t202a.yml', '-C', workA, '-j', 'clock', '--cache', '--cache-dir', cdirA, '--json']);
    assert.equal(rc1.code, 0, rc1.stderr + rc1.stdout);
    const rc2 = await runBr(['run', '.github/workflows/t202a.yml', '-C', workA, '-j', 'clock', '--cache', '--cache-dir', cdirA, '--json']);
    assert.equal(rc2.code, 0, rc2.stderr + rc2.stdout);
    assert.equal(JSON.parse(rc2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'command invoking date must never be served from traced cache');
  }

  // Part B (Linux & Windows): pnpm-aware Prettier accelerator hits on pnpm run <script>,
  // invalidates when pnpm-lock.yaml changes, and refuses when a workspace symlink escapes .pnpm/!
  const workB = await mkWork(t);
  const cdirB = await mkWork(t);
  await mkdir(join(workB, '.github', 'workflows'), { recursive: true });
  await mkdir(join(workB, 'node_modules', '.bin'), { recursive: true });
  const prRealDir = isWin
    ? join(workB, 'node_modules', 'prettier')
    : join(workB, 'node_modules', '.pnpm', 'prettier@3.10.3', 'node_modules', 'prettier');
  await mkdir(prRealDir, { recursive: true });
  await writeFile(join(prRealDir, 'package.json'), JSON.stringify({ name: 'prettier', version: '3.10.3' }));
  if (!isWin) {
    await execFileAsync('ln', ['-s', '.pnpm/prettier@3.10.3/node_modules/prettier', join(workB, 'node_modules', 'prettier')]);
  }
  await writeFile(join(workB, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\npackages:\n  prettier@3.10.3: {}\n");
  await writeFile(join(workB, 'package.json'), JSON.stringify({
    name: 't202-prettier-pnpm', version: '1.0.0',
    scripts: { 'test:format': 'prettier . --list-different' },
  }, null, 2));
  await writeFile(join(workB, 'node_modules', '.bin', 'prettier-stub.mjs'), `
import fs from 'node:fs';
const args = process.argv.slice(2);
const ci = args.indexOf('--cache-location');
if (ci >= 0 && args[ci + 1]) {
  const cf = args[ci + 1];
  const had = fs.existsSync(cf);
  console.log('PR_ACCEL:' + (had ? 'WARM' : 'COLD'));
  fs.writeFileSync(cf, 'cached-v1');
} else {
  console.log('PR_ACCEL:RAW');
}
`);
  if (isWin) {
    await writeFile(join(workB, 'node_modules', '.bin', 'prettier.cmd'), `@echo off\r\nnode "%~dp0prettier-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(workB, 'node_modules', '.bin', 'prettier'), `#!/bin/sh\nexec node "$(dirname "$0")/prettier-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(workB, '.github', 'workflows', 't202b.yml'), `name: T202B
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
      - name: prep-taint
        shell: ${SHELL}
        run: ${isWin ? `New-Item -ItemType Directory -Force node_modules\\t | Out-Null; Set-Content -Path node_modules\\t\\x -Value 1` : `mkdir -p node_modules/t && echo 1 > node_modules/t/x`}
      - shell: ${SHELL}
        run: pnpm run test:format
`);
  await initGitRepo(workB);

  const rb1 = await runBr(['run', '.github/workflows/t202b.yml', '-C', workB, '--cache', '--cache-dir', cdirB]);
  assert.equal(rb1.code, 0, rb1.stderr + rb1.stdout);
  assert.ok(rb1.stdout.includes('PR_ACCEL:COLD'), `first pnpm run test:format must invoke Prettier accel cold: ${rb1.stdout}`);
  const rb2 = await runBr(['run', '.github/workflows/t202b.yml', '-C', workB, '--cache', '--cache-dir', cdirB]);
  assert.equal(rb2.code, 0, rb2.stderr + rb2.stdout);
  assert.ok(rb2.stdout.includes('PR_ACCEL:WARM'), `second pnpm run test:format must reuse Prettier cache: ${rb2.stdout}`);
  // Mutating pnpm-lock.yaml MUST invalidate the Prettier cache key (cold again)!
  await writeFile(join(workB, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\npackages:\n  prettier@3.10.4: {}\n");
  const rb3 = await runBr(['run', '.github/workflows/t202b.yml', '-C', workB, '--cache', '--cache-dir', cdirB]);
  assert.equal(rb3.code, 0, rb3.stderr + rb3.stdout);
  assert.ok(rb3.stdout.includes('PR_ACCEL:COLD'), `changing pnpm-lock.yaml must invalidate Prettier cache key: ${rb3.stdout}`);

  if (!isWin) {
    // Workspace symlink escaping .pnpm/ MUST disable Prettier accel (fail closed -> PR_ACCEL:RAW)!
    await mkdir(join(workB, 'packages', 'local-pkg'), { recursive: true });
    await writeFile(join(workB, 'packages', 'local-pkg', 'package.json'), '{"name":"local-pkg","version":"1.0.0"}');
    await execFileAsync('ln', ['-s', '../packages/local-pkg', join(workB, 'node_modules', 'local-pkg')]);
    // Provide a fake `pnpm` stub that runs `node_modules/.bin/prettier . --list-different` when accel declines.
    const pbin = await mkWork(t);
    await writeFile(join(pbin, 'pnpm'), `#!/bin/sh\nexec ./node_modules/.bin/prettier . --list-different\n`, { mode: 0o755 });
    const rbEsc = await runBr(['run', '.github/workflows/t202b.yml', '-C', workB, '--cache', '--cache-dir', cdirB], {
      env: { ...process.env, PATH: `${pbin}:${process.env.PATH || ''}` },
    });
    assert.equal(rbEsc.code, 0, rbEsc.stderr + rbEsc.stdout);
    assert.ok(rbEsc.stdout.includes('PR_ACCEL:RAW'), `workspace symlink outside .pnpm/ must fail closed and skip Prettier accel: ${rbEsc.stdout}`);
  }

  // Part C (Linux & Windows): pure read-only Biome steps overlap concurrently even with an unrelated symlink in repo,
  // and fail-fast cleanly when a checked file breaks!
  const workC = await mkWork(t);
  const cdirC = await mkWork(t);
  const binC = await mkWork(t);
  await mkdir(join(workC, '.github', 'workflows'), { recursive: true });
  await mkdir(join(workC, 'docs'), { recursive: true });
  await writeFile(join(workC, 'docs', 'readme.md'), 'hi\n');
  if (!isWin) {
    await execFileAsync('ln', ['-s', 'docs/readme.md', join(workC, 'README.md')]);
  }
  await writeFile(join(workC, 'biome.jsonc'), '{\n  // no plugins\n  "formatter": { "enabled": true }\n}\n');
  await writeFile(join(workC, 'src.ts'), 'export const OK = true;\n');
  await writeFile(join(workC, 'package.json'), JSON.stringify({
    name: 't202-biome', version: '1.0.0',
    scripts: { 'format:check': 'biome check .', 'lint:check': 'biome lint .' },
  }, null, 2));
  await writeFile(join(binC, 'biome-stub.mjs'), `
import fs from 'node:fs';
const sub = process.argv[2] || '';
const txt = fs.readFileSync('src.ts', 'utf8');
const t0 = Date.now(); while (Date.now() - t0 < 900) {}
if (sub === 'check' && txt.includes('BAD_FMT')) { console.error('FMT_FAIL'); process.exit(1); }
console.log('BIOME:' + sub);
`);
  if (isWin) {
    await writeFile(join(binC, 'biome.cmd'), `@echo off\r\nnode "%~dp0biome-stub.mjs" %*\r\n`);
    await writeFile(join(binC, 'npm.cmd'), `@echo off\r\nif "%1"=="run" if "%2"=="format:check" goto fmt\r\nif "%1"=="run" if "%2"=="lint:check" goto lnt\r\nexit /b 1\r\n:fmt\r\nnode "%~dp0biome-stub.mjs" check\r\nexit /b %errorlevel%\r\n:lnt\r\nnode "%~dp0biome-stub.mjs" lint\r\nexit /b %errorlevel%\r\n`);
  } else {
    await writeFile(join(binC, 'biome'), `#!/bin/sh\nexec node "$(dirname "$0")/biome-stub.mjs" "$@"\n`, { mode: 0o755 });
    await writeFile(join(binC, 'npm'), `#!/bin/sh\nif [ "$1" = "run" ] && [ "$2" = "format:check" ]; then exec node "$(dirname "$0")/biome-stub.mjs" check; fi\nif [ "$1" = "run" ] && [ "$2" = "lint:check" ]; then exec node "$(dirname "$0")/biome-stub.mjs" lint; fi\nexit 1\n`, { mode: 0o755 });
  }
  await writeFile(join(workC, '.github', 'workflows', 't202c.yml'), `name: T202C
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(binC + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    steps:
      - shell: ${SHELL}
        run: npm run format:check
      - shell: ${SHELL}
        run: npm run lint:check
`);
  await initGitRepo(workC);
  const rcOk = await runBr(['run', '.github/workflows/t202c.yml', '-C', workC, '--cache-dir', cdirC]);
  assert.equal(rcOk.code, 0, rcOk.stderr + rcOk.stdout);
  const i1 = rcOk.stdout.indexOf('BIOME:check');
  const i2 = rcOk.stdout.indexOf('BIOME:lint');
  assert.ok(i1 >= 0 && i2 > i1, `biome batch must preserve output order: ${rcOk.stdout}`);
  await writeFile(join(workC, 'src.ts'), 'export const BAD_FMT = 1;\n');
  const rcFail = await runBr(['run', '.github/workflows/t202c.yml', '-C', workC, '--cache-dir', cdirC, '--json']);
  assert.notEqual(rcFail.code, 0, 'broken format must fail biome batch');
  const cs = JSON.parse(rcFail.stdout).workflows[0].jobs[0].steps;
  assert.equal(cs[0].outcome, 'failure');
  assert.equal(cs[1].outcome, 'skipped', 'second biome step must be skipped on fail-fast');
});

test('202b. Parallel POSIX tree copy preserves multi-dir workspace files and confined symlinks under --isolate-jobs', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  for (let d = 0; d < 8; d++) {
    const sub = join(work, `pkg-${d}`, 'nested');
    await mkdir(sub, { recursive: true });
    for (let f = 0; f < 6; f++) {
      await writeFile(join(sub, `file-${f}.txt`), `d=${d},f=${f}\n`);
    }
  }
  if (!isWin) {
    await symlink('../pkg-0/nested/file-0.txt', join(work, 'pkg-1', 'link-ok.txt'));
  }
  await writeFile(join(work, '.github', 'workflows', 't202b_copy.yml'), `name: T202BCopy
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    outputs:
      cnt: \${{ steps.chk.outputs.cnt }}
      lnk: \${{ steps.chk.outputs.lnk }}
    steps:
      - id: chk
        shell: bash
        run: |
          c=$(find pkg-* -type f | wc -l | tr -d ' ')
          echo "cnt=$c" >> "$GITHUB_OUTPUT"
          if [ -L pkg-1/link-ok.txt ]; then
            echo "lnk=$(readlink pkg-1/link-ok.txt)|$(cat pkg-1/link-ok.txt)" >> "$GITHUB_OUTPUT"
          else
            echo "lnk=none" >> "$GITHUB_OUTPUT"
          fi
`);
  await initGitRepo(work);
  const r = await runBr(['run', '.github/workflows/t202b_copy.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const out = JSON.parse(r.stdout).workflows[0].jobs[0].outputs;
  assert.equal(out.cnt, '48');
  if (!isWin) {
    assert.equal(out.lnk, '../pkg-0/nested/file-0.txt|d=0,f=0');
  }
});

test('203. Native warm toolcache fast-path for setup-go, setup-java, and setup-bun resolves highest matching cached version without JS spawn', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const archUp = arch === 'arm64' ? 'ARM64' : 'X64';

  // Seed two cached Go toolcache versions (1.24.1 and 1.24.9) + .complete markers; highest match (1.24.9) must win!
  for (const ver of ['1.24.1', '1.24.9']) {
    const goBin = join(cdir, 'go', ver, arch, 'bin');
    await mkdir(goBin, { recursive: true });
    await writeFile(join(cdir, 'go', ver, `${arch}.complete`), '');
    if (isWin) {
      await writeFile(join(goBin, 'go.exe'), 'fake-exe');
      await writeFile(join(goBin, 'go.cmd'), `@echo off\r\necho go version go${ver} windows/amd64\r\n`);
    } else {
      await writeFile(join(goBin, 'go'), `#!/bin/sh\necho "go version go${ver} linux/amd64"\n`, { mode: 0o755 });
    }
  }

  // Seed cached Temurin JDK 21 in $RUNNER_TOOL_CACHE/Java_Temurin-Hotspot_jdk/21.0.13-100000002.0.LTS/<arch>
  const jVer = '21.0.13-100000002.0.LTS';
  const jHome = join(cdir, 'Java_Temurin-Hotspot_jdk', jVer, arch);
  const jBin = join(jHome, 'bin');
  await mkdir(jBin, { recursive: true });
  await writeFile(join(cdir, 'Java_Temurin-Hotspot_jdk', jVer, `${arch}.complete`), '');
  if (isWin) {
    await writeFile(join(jBin, 'java.exe'), 'fake-exe');
    await writeFile(join(jBin, 'java.cmd'), '@echo off\r\necho openjdk 21.0.13-cached\r\n');
  } else {
    await writeFile(join(jBin, 'java'), '#!/bin/sh\necho "openjdk 21.0.13-cached"\n', { mode: 0o755 });
  }

  // Seed cached Bun 1.5.0 on POSIX for oven-sh/setup-bun warm fast-path
  if (!isWin) {
    const bunDir = join(cdir, 'bun', '1.5.0', arch);
    await mkdir(bunDir, { recursive: true });
    await writeFile(join(cdir, 'bun', '1.5.0', `${arch}.complete`), '');
    await writeFile(join(bunDir, 'bun'), '#!/bin/sh\necho 1.5.0\n', { mode: 0o755 });
  }

  await writeFile(join(work, 'go.mod'), 'module example.com/t203\n\ngo 1.24\ntoolchain go1.24.9\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't203.yml'), `name: WarmToolcache203
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      gover: \${{ steps.sg.outputs.go-version }}
      gover_mod: \${{ steps.sgm.outputs.go-version }}
      jver: \${{ steps.sj.outputs.version }}
      jdist: \${{ steps.sj.outputs.distribution }}
      bver: \${{ steps.sb.outputs.bun-version }}
      jhome_ok: \${{ steps.chk.outputs.jhome_ok }}
      jhome21_ok: \${{ steps.chk.outputs.jhome21_ok }}
    steps:
      - id: sg
        uses: actions/setup-go@v6
        with:
          go-version: '^1.24'
      - id: sgm
        uses: actions/setup-go@v6
        with:
          go-version-file: go.mod
      - id: sj
        uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'
${isWin ? '' : `      - id: sb
        uses: oven-sh/setup-bun@v2
        with:
          bun-version: '1.x'
`}      - id: chk
        shell: ${SHELL}
        run: ${isWin
          ? `$jh = $env:JAVA_HOME; $jh21 = $env:JAVA_HOME_21_${archUp}; Add-Content -Path $env:GITHUB_OUTPUT -Value ("jhome_ok=" + ([bool]($jh -and $jh.Contains("21.0.13")))); Add-Content -Path $env:GITHUB_OUTPUT -Value ("jhome21_ok=" + ($jh -eq $jh21))`
          : `test "$(go version)" = "go version go1.24.9 linux/amd64"; test "$(java -version)" = "openjdk 21.0.13-cached"; test "$(bun --version)" = "1.5.0"; echo "jhome_ok=$(printf '%s' "$JAVA_HOME" | grep -q '21.0.13' && echo true || echo false)" >> "$GITHUB_OUTPUT"; echo "jhome21_ok=$(test "$JAVA_HOME" = "$JAVA_HOME_21_${archUp}" && echo true || echo false)" >> "$GITHUB_OUTPUT"`}
`);
  await initGitRepo(work);

  const r = await runBr(['run', '.github/workflows/t203.yml', '-C', work, '--cache-dir', cdir, '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.outputs.gover, '1.24.9', 'setup-go must pick highest matching cached semver');
  assert.equal(j.outputs.gover_mod, '1.24.9', 'setup-go go-version-file must parse go.mod toolchain directive');
  assert.equal(j.outputs.jver, jVer, 'setup-java must resolve cached Temurin 21 version');
  assert.equal(j.outputs.jdist, 'temurin');
  if (!isWin) {
    assert.equal(j.outputs.bver, '1.5.0', 'setup-bun must resolve cached Bun 1.5.0');
  }
  assert.equal(j.outputs.jhome_ok.toLowerCase(), 'true', 'JAVA_HOME must point at cached JDK');
  assert.equal(j.outputs.jhome21_ok.toLowerCase(), 'true', `JAVA_HOME_21_${archUp} must match JAVA_HOME`);
  assert.ok(!existsSync(join(cdir, 'actions')), 'warm native hits must not clone/spawn external JS actions');
  assert.ok(!j.steps.some((s) => String(s.name || '').startsWith('Post ')), 'warm native hits must not queue Post JS hooks');
});

test('204. Scoped persistent standalone TOX_WORK_DIR, POETRY_VIRTUALENVS_PATH, and UV_LINK_MODE rotate on manifest edits and skip PRs', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const shims = await mkWork(t);
  if (isWin) {
    await writeFile(join(shims, 'tox.cmd'), '@echo off\r\necho tdir=%TOX_WORK_DIR%>>"%GITHUB_OUTPUT%"\r\n');
    await writeFile(join(shims, 'poetry.cmd'), '@echo off\r\necho pdir=%POETRY_VIRTUALENVS_PATH%>>"%GITHUB_OUTPUT%"\r\n');
    await writeFile(join(shims, 'uv.cmd'), '@echo off\r\necho lm=%UV_LINK_MODE%>>"%GITHUB_OUTPUT%"\r\n');
  }
  await writeFile(join(shims, 'tox'), '#!/bin/sh\necho "tdir=$TOX_WORK_DIR" >> "$GITHUB_OUTPUT"\n', { mode: 0o755 });
  await writeFile(join(shims, 'poetry'), '#!/bin/sh\necho "pdir=$POETRY_VIRTUALENVS_PATH" >> "$GITHUB_OUTPUT"\n', { mode: 0o755 });
  await writeFile(join(shims, 'uv'), '#!/bin/sh\necho "lm=$UV_LINK_MODE" >> "$GITHUB_OUTPUT"\n', { mode: 0o755 });
  await writeFile(join(work, 'pyproject.toml'), '[project]\nname = "t204"\nversion = "0.1.0"\n');
  await writeFile(join(work, 'tox.ini'), '[tox]\nenvlist = py312\n');
  await writeFile(join(work, 'poetry.lock'), '# poetry-v1\n');
  await writeFile(join(work, 'uv.lock'), 'version = 1\n');
  await writeFile(join(work, 'app.py'), 'x = 1\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  const shimsEsc = shims.replace(/\\/g, '/');
  await writeFile(join(work, '.github', 'workflows', 't204.yml'), `name: PyToolCaches204
on: [push, pull_request]
jobs:
  tox_j:
    runs-on: ${RUNS_ON}
    outputs:
      tdir: \${{ steps.run_tox.outputs.tdir }}
    steps:
      - shell: bash
        run: echo "${shimsEsc}" >> "$GITHUB_PATH"
      - id: run_tox
        shell: bash
        run: tox run
  poetry_j:
    runs-on: ${RUNS_ON}
    outputs:
      pdir: \${{ steps.run_p.outputs.pdir }}
    steps:
      - shell: bash
        run: echo "${shimsEsc}" >> "$GITHUB_PATH"
      - id: run_p
        shell: bash
        run: poetry install
  fake_j:
    runs-on: ${RUNS_ON}
    outputs:
      tdir: \${{ steps.run_f.outputs.tdir }}
      pdir: \${{ steps.run_f.outputs.pdir }}
    steps:
      - id: run_f
        shell: bash
        run: |
          echo "tox poetry" > /dev/null
          echo "tdir=$TOX_WORK_DIR" >> "$GITHUB_OUTPUT"
          echo "pdir=$POETRY_VIRTUALENVS_PATH" >> "$GITHUB_OUTPUT"
  uv_j:
    runs-on: ${RUNS_ON}
    outputs:
      lm: \${{ steps.run_u.outputs.lm }}
    steps:
      - shell: bash
        run: echo "${shimsEsc}" >> "$GITHUB_PATH"
      - id: run_u
        shell: bash
        run: uv run --locked pytest
`);
  await initGitRepo(work);

  // 1) Standalone tox gets scoped TOX_WORK_DIR, reuses on source edit, rotates on tox.ini edit, skips PR!
  const rt1 = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'tox_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rt1.code, 0, rt1.stderr + rt1.stdout);
  const t1 = JSON.parse(rt1.stdout).workflows[0].jobs[0].outputs.tdir;
  assert.ok(t1 && t1.includes('tox-work'), `expected scoped TOX_WORK_DIR, got ${t1}`);

  await writeFile(join(work, 'app.py'), 'x = 2\n');
  const rt2 = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'tox_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rt2.code, 0, rt2.stderr + rt2.stdout);
  assert.equal(JSON.parse(rt2.stdout).workflows[0].jobs[0].outputs.tdir, t1, 'source edit must reuse TOX_WORK_DIR');

  await writeFile(join(work, 'tox.ini'), '[tox]\nenvlist = py313\n');
  const rt3 = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'tox_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rt3.code, 0, rt3.stderr + rt3.stdout);
  assert.notEqual(JSON.parse(rt3.stdout).workflows[0].jobs[0].outputs.tdir, t1, 'tox.ini edit must rotate TOX_WORK_DIR');

  const rtPr = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'tox_j', '--event', 'pull_request', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rtPr.code, 0, rtPr.stderr + rtPr.stdout);
  assert.equal(JSON.parse(rtPr.stdout).workflows[0].jobs[0].outputs.tdir || '', '', 'PR must not inject TOX_WORK_DIR');

  // 2) Poetry gets scoped POETRY_VIRTUALENVS_PATH and rotates on poetry.lock edit!
  const rp1 = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'poetry_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rp1.code, 0, rp1.stderr + rp1.stdout);
  const p1 = JSON.parse(rp1.stdout).workflows[0].jobs[0].outputs.pdir;
  assert.ok(p1 && p1.includes('poetry-venv'), `expected scoped POETRY_VIRTUALENVS_PATH, got ${p1}`);

  await writeFile(join(work, 'poetry.lock'), '# poetry-v2\n');
  const rp2 = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'poetry_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rp2.code, 0, rp2.stderr + rp2.stdout);
  assert.notEqual(JSON.parse(rp2.stdout).workflows[0].jobs[0].outputs.pdir, p1, 'poetry.lock edit must rotate POETRY_VIRTUALENVS_PATH');

  // 3) UV_LINK_MODE=hardlink is set on scoped uv run --locked!
  const ru = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'uv_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(ru.code, 0, ru.stderr + ru.stdout);
  assert.equal(JSON.parse(ru.stdout).workflows[0].jobs[0].outputs.lm, 'hardlink');

  // 4) Arguments mentioning tox/poetry outside command position must NOT inject env vars!
  const rf = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'fake_j', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(rf.code, 0, rf.stderr + rf.stdout);
  const fOut = JSON.parse(rf.stdout).workflows[0].jobs[0].outputs;
  assert.equal(fOut.tdir || '', '', 'non-command tox argument must not inject TOX_WORK_DIR');
  assert.equal(fOut.pdir || '', '', 'non-command poetry argument must not inject POETRY_VIRTUALENVS_PATH');

  // 5) On POSIX, a group-writable (0775) --cache-dir must skip TOX_WORK_DIR so tox 4.71+ never fails with exit 254.
  if (!isWin) {
    const gwCache = join(cdir, 'gw-cache');
    await mkdir(gwCache, { recursive: true });
    await chmod(gwCache, 0o775);
    const rgw = await runBr(['run', '.github/workflows/t204.yml', '-C', work, '-j', 'tox_j', '--cache', '--cache-dir', gwCache, '--json']);
    assert.equal(rgw.code, 0, rgw.stderr + rgw.stdout);
    assert.equal(JSON.parse(rgw.stdout).workflows[0].jobs[0].outputs.tdir || '', '', 'group-writable cache ancestor must skip TOX_WORK_DIR');
  }
});

test('205. Yarn install cache, unlocked npm install probe cache, and POSIX npm workspace ci cache with invalidation', async (t) => {
  const base = await mkWork(t);
  const cdir = join(base, 'cache');
  const shims = join(base, 'shims');
  await mkdir(shims, { recursive: true });
  const pathSep = isWin ? ';' : ':';
  const baseEnv = { ...process.env };
  for (const k of Object.keys(baseEnv)) {
    if (k.toLowerCase() === 'path') delete baseEnv[k];
  }
  const runEnv = { ...baseEnv, PATH: `${shims}${pathSep}${process.env.PATH || process.env.Path || ''}` };

  // 1) Yarn install cache + yarn.lock invalidation (cross-OS)
  const yarnCntFile = join(base, 'yarn.count');
  await writeFile(yarnCntFile, '');
  const yarnDriver = join(shims, 'yarn-driver.mjs');
  await writeFile(yarnDriver, `
import { appendFileSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
appendFileSync(${JSON.stringify(yarnCntFile)}, '1\\n');
const lock = readFileSync('yarn.lock', 'utf8').trim();
mkdirSync(join('node_modules', 'dep'), { recursive: true });
writeFileSync(join('node_modules', 'dep', 'ver.txt'), lock);
`);
  if (isWin) {
    await writeFile(join(shims, 'yarn.cmd'), `@echo off\r\n"${process.execPath}" "${yarnDriver}" %*\r\n`);
  } else {
    await writeFile(join(shims, 'yarn'), `#!/bin/sh\nexec "${process.execPath}" "${yarnDriver}" "$@"\n`, { mode: 0o755 });
  }
  const yRepo = join(base, 'yarn-repo');
  await mkdir(join(yRepo, '.github', 'workflows'), { recursive: true });
  await writeFile(join(yRepo, 'package.json'), JSON.stringify({ name: 'y-test', version: '1.0.0', dependencies: { dep: '^1.0.0' } }));
  await writeFile(join(yRepo, 'yarn.lock'), 'dep@1.0.0\n');
  await writeFile(join(yRepo, 'app.js'), 'console.log(1)\n');
  await writeFile(join(yRepo, '.github', 'workflows', 'yarn.yml'), `name: T205Yarn
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      ver: \${{ steps.chk.outputs.ver }}
    steps:
      - run: yarn --frozen-lockfile
      - id: chk
        shell: bash
        run: echo "ver=$(cat node_modules/dep/ver.txt)" >> "$GITHUB_OUTPUT"
`);
  await initGitRepo(yRepo);
  const ry1 = await runBr(['run', '.github/workflows/yarn.yml', '-C', yRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
  assert.equal(ry1.code, 0, ry1.stderr + ry1.stdout);
  assert.equal(JSON.parse(ry1.stdout).workflows[0].jobs[0].outputs.ver, 'dep@1.0.0');
  assert.equal((await readFile(yarnCntFile, 'utf8')).trim().split('\n').filter(Boolean).length, 1);

  await writeFile(join(yRepo, 'app.js'), 'console.log(2)\n');
  const ry2 = await runBr(['run', '.github/workflows/yarn.yml', '-C', yRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
  assert.equal(ry2.code, 0, ry2.stderr + ry2.stdout);
  assert.equal(JSON.parse(ry2.stdout).workflows[0].jobs[0].outputs.ver, 'dep@1.0.0');
  assert.equal((await readFile(yarnCntFile, 'utf8')).trim().split('\n').filter(Boolean).length, 1, 'source edit must hit yarn cache');

  await writeFile(join(yRepo, 'yarn.lock'), 'dep@1.1.0\n');
  const ry3 = await runBr(['run', '.github/workflows/yarn.yml', '-C', yRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
  assert.equal(ry3.code, 0, ry3.stderr + ry3.stdout);
  assert.equal(JSON.parse(ry3.stdout).workflows[0].jobs[0].outputs.ver, 'dep@1.1.0');
  assert.equal((await readFile(yarnCntFile, 'utf8')).trim().split('\n').filter(Boolean).length, 2, 'yarn.lock edit must invalidate yarn cache');

  // 2) Unlocked npm install (.npmrc: package-lock=false) live-registry-verified probe cache (cross-OS)
  const npmFullCnt = join(base, 'npm-full.count');
  const npmProbeCnt = join(base, 'npm-probe.count');
  const wsCntFile = join(base, 'ws.count');
  const mockRegVer = join(base, 'mock-reg.ver');
  await writeFile(npmFullCnt, '');
  await writeFile(npmProbeCnt, '');
  await writeFile(wsCntFile, '');
  await writeFile(mockRegVer, '1.0.0');
  const npmDriver = join(shims, 'npm-driver.mjs');
  await writeFile(npmDriver, `
import { appendFileSync, mkdirSync, writeFileSync, readFileSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
const args = process.argv.slice(2);
const ver = readFileSync(${JSON.stringify(mockRegVer)}, 'utf8').trim();
const lockObj = {
  lockfileVersion: 3,
  packages: {
    '': { name: 'u-test', version: '1.0.0' },
    'node_modules/foo': { version: ver, integrity: 'sha512-fake-' + ver, resolved: 'https://registry.npmjs.org/foo/-/foo-' + ver + '.tgz' },
    'node_modules/foreign-opt': { version: '1.0.0', optional: true, os: ['freebsd'], integrity: 'sha512-fb', resolved: 'https://registry.npmjs.org/foreign-opt.tgz' },
    'node_modules/@unrs/resolver-binding-linux-s390x-gnu': { cpu: ['s390x'], dev: true, integrity: 'sha512-s390x', optional: true, os: ['linux'], resolved: 'https://registry.npmjs.org/s390x.tgz', version: '1.0.0' },
    'node_modules/@unrs/resolver-binding-linux-x64-musl': { cpu: ['x64'], dev: true, integrity: 'sha512-musl', optional: true, os: ['linux'], resolved: 'https://registry.npmjs.org/musl.tgz', version: '1.0.0' },
  },
};
if (args.includes('--package-lock-only')) {
  appendFileSync(${JSON.stringify(npmProbeCnt)}, '1\\n');
  writeFileSync('package-lock.json', JSON.stringify(lockObj));
  process.exit(0);
}
if (args[0] === 'ci') {
  appendFileSync(${JSON.stringify(wsCntFile)}, '1\\n');
  const wp = JSON.parse(readFileSync(join('packages', 'app', 'package.json'), 'utf8'));
  mkdirSync(join('node_modules', 'ext'), { recursive: true });
  writeFileSync(join('node_modules', 'ext', 'v.txt'), wp.version);
  symlinkSync('../packages/app', join('node_modules', 'app'));
  mkdirSync(join('packages', 'app', 'node_modules', 'nested'), { recursive: true });
  writeFileSync(join('packages', 'app', 'node_modules', 'nested', 'n.txt'), 'nested-' + wp.version);
  process.exit(0);
}
appendFileSync(${JSON.stringify(npmFullCnt)}, '1\\n');
mkdirSync(join('node_modules', 'foo'), { recursive: true });
writeFileSync(join('node_modules', 'foo', 'ver.txt'), ver);
writeFileSync(join('node_modules', '.package-lock.json'), JSON.stringify({
  lockfileVersion: 3,
  packages: { 'node_modules/foo': lockObj.packages['node_modules/foo'] },
}));
`);
  if (isWin) {
    await writeFile(join(shims, 'npm.cmd'), `@echo off\r\n"${process.execPath}" "${npmDriver}" %*\r\n`);
  } else {
    await writeFile(join(shims, 'npm'), `#!/bin/sh\nexec "${process.execPath}" "${npmDriver}" "$@"\n`, { mode: 0o755 });
  }
  const uRepo = join(base, 'unlock-repo');
  await mkdir(join(uRepo, '.github', 'workflows'), { recursive: true });
  await writeFile(join(uRepo, 'package.json'), JSON.stringify({ name: 'u-test', version: '1.0.0', dependencies: { foo: '^1.0.0' } }));
  await writeFile(join(uRepo, '.npmrc'), 'package-lock=false\n');
  await writeFile(join(uRepo, 'src.js'), 'export const x = 1;\n');
  await writeFile(join(uRepo, '.github', 'workflows', 'u.yml'), `name: T205Unlock
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      ver: \${{ steps.chk.outputs.ver }}
    steps:
      - run: npm install
      - id: chk
        shell: bash
        run: echo "ver=$(cat node_modules/foo/ver.txt)" >> "$GITHUB_OUTPUT"
`);
  await initGitRepo(uRepo);
  const ru1 = await runBr(['run', '.github/workflows/u.yml', '-C', uRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
  assert.equal(ru1.code, 0, ru1.stderr + ru1.stdout);
  assert.equal(JSON.parse(ru1.stdout).workflows[0].jobs[0].outputs.ver, '1.0.0');
  assert.equal((await readFile(npmFullCnt, 'utf8')).trim().split('\n').filter(Boolean).length, 1);
  assert.equal((await readFile(npmProbeCnt, 'utf8')).trim().split('\n').filter(Boolean).length, 0);

  await writeFile(join(uRepo, 'src.js'), 'export const x = 2;\n');
  const ru2 = await runBr(['run', '.github/workflows/u.yml', '-C', uRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
  assert.equal(ru2.code, 0, ru2.stderr + ru2.stdout);
  assert.equal(JSON.parse(ru2.stdout).workflows[0].jobs[0].outputs.ver, '1.0.0');
  assert.equal((await readFile(npmFullCnt, 'utf8')).trim().split('\n').filter(Boolean).length, 1, 'unlocked npm hit must skip full install');
  assert.equal((await readFile(npmProbeCnt, 'utf8')).trim().split('\n').filter(Boolean).length, 1, 'unlocked npm hit must verify via lock-only probe');

  await writeFile(mockRegVer, '1.0.1');
  await writeFile(join(uRepo, 'src.js'), 'export const x = 3;\n');
  const ru3 = await runBr(['run', '.github/workflows/u.yml', '-C', uRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
  assert.equal(ru3.code, 0, ru3.stderr + ru3.stdout);
  assert.equal(JSON.parse(ru3.stdout).workflows[0].jobs[0].outputs.ver, '1.0.1');
  assert.equal((await readFile(npmFullCnt, 'utf8')).trim().split('\n').filter(Boolean).length, 2, 'upstream registry publish MUST miss unlocked npm cache');

  // 3) POSIX npm workspaces `npm ci` cache: restores symlinks + nested node_modules + invalidates on member package.json edit
  if (!isWin) {
    const wRepo = join(base, 'ws-repo');
    await mkdir(join(wRepo, '.github', 'workflows'), { recursive: true });
    await mkdir(join(wRepo, 'packages', 'app'), { recursive: true });
    await writeFile(join(wRepo, 'package.json'), JSON.stringify({ name: 'ws-root', private: true, workspaces: ['packages/app'] }));
    await writeFile(join(wRepo, 'packages', 'app', 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0' }));
    await writeFile(join(wRepo, 'packages', 'app', 'index.js'), 'export const a = 1;\n');
    await writeFile(join(wRepo, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'ws-root', workspaces: ['packages/app'] },
        'packages/app': { version: '1.0.0' },
        'node_modules/app': { resolved: 'packages/app', link: true },
      },
    }));
    await writeFile(join(wRepo, '.github', 'workflows', 'ws.yml'), `name: T205Ws
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    outputs:
      res: \${{ steps.chk.outputs.res }}
    steps:
      - run: npm ci
      - id: chk
        shell: bash
        run: |
          lt=$(readlink node_modules/app)
          ev=$(cat node_modules/ext/v.txt)
          nv=$(cat packages/app/node_modules/nested/n.txt)
          echo "res=$lt|$ev|$nv" >> "$GITHUB_OUTPUT"
`);
    await initGitRepo(wRepo);
    const rw1 = await runBr(['run', '.github/workflows/ws.yml', '-C', wRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
    assert.equal(rw1.code, 0, rw1.stderr + rw1.stdout);
    assert.equal(JSON.parse(rw1.stdout).workflows[0].jobs[0].outputs.res, '../packages/app|1.0.0|nested-1.0.0');
    assert.equal((await readFile(wsCntFile, 'utf8')).trim().split('\n').filter(Boolean).length, 1);

    await writeFile(join(wRepo, 'packages', 'app', 'index.js'), 'export const a = 2;\n');
    const rw2 = await runBr(['run', '.github/workflows/ws.yml', '-C', wRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
    assert.equal(rw2.code, 0, rw2.stderr + rw2.stdout);
    assert.equal(JSON.parse(rw2.stdout).workflows[0].jobs[0].outputs.res, '../packages/app|1.0.0|nested-1.0.0');
    assert.equal((await readFile(wsCntFile, 'utf8')).trim().split('\n').filter(Boolean).length, 1, 'workspace source edit must hit npm ci cache');

    await writeFile(join(wRepo, 'packages', 'app', 'package.json'), JSON.stringify({ name: 'app', version: '2.0.0' }));
    const rw3 = await runBr(['run', '.github/workflows/ws.yml', '-C', wRepo, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json'], { env: runEnv });
    assert.equal(rw3.code, 0, rw3.stderr + rw3.stdout);
    assert.equal(JSON.parse(rw3.stdout).workflows[0].jobs[0].outputs.res, '../packages/app|2.0.0|nested-2.0.0');
    assert.equal((await readFile(wsCntFile, 'utf8')).trim().split('\n').filter(Boolean).length, 2, 'workspace member package.json edit must invalidate cache');
  }
});

test('206. Native setup-go exports GOTOOLCHAIN=local and folds setup-v2 toolchain sig into ws_state_sig for step-cache parity', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const goBin = join(cdir, 'go', '1.24.9', arch, 'bin');
  await mkdir(goBin, { recursive: true });
  await writeFile(join(cdir, 'go', '1.24.9', `${arch}.complete`), '');
  if (isWin) {
    await writeFile(join(goBin, 'go.exe'), 'fake-exe');
  } else {
    await writeFile(join(goBin, 'go'), '#!/bin/sh\necho "go version go1.24.9 linux/amd64"\n', { mode: 0o755 });
  }
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't206.yml'), `name: SetupGoV2Parity206
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      tc: \${{ steps.chk.outputs.tc }}
      gv: \${{ steps.sg.outputs.go-version }}
    steps:
      - id: sg
        uses: actions/setup-go@v6
        with:
          go-version: '1.24'
      - id: chk
        shell: ${SHELL}
        run: ${isWin ? `Add-Content -Path $env:GITHUB_OUTPUT -Value ("tc=" + $env:GOTOOLCHAIN)` : `echo "tc=$GOTOOLCHAIN" >> "$GITHUB_OUTPUT"`}
`);
  await initGitRepo(work);

  const r1 = await runBr(['run', '.github/workflows/t206.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
  assert.equal(j1.outputs.gv, '1.24.9');
  assert.equal(j1.outputs.tc, 'local', 'native setup-go must export GOTOOLCHAIN=local');

  const r2 = await runBr(['run', '.github/workflows/t206.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[1].cached, true, 'unchanged setup-go must hit downstream step cache');

  if (!isWin) {
    await writeFile(join(goBin, 'go'), '#!/bin/sh\necho "go version go1.24.9-patched linux/amd64"\n', { mode: 0o755 });
    const r3 = await runBr(['run', '.github/workflows/t206.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
    assert.equal(r3.code, 0, r3.stderr + r3.stdout);
    assert.equal(JSON.parse(r3.stdout).workflows[0].jobs[0].steps[1].cached, false, 'mutating cached Go toolchain version must invalidate setup-v2 ws_state_sig');

    // Cold external setup-go@v7 (emitting extra GOPATH/GOROOT/go-bin-path outputs) -> warm native setup-go
    // must produce identical setup-v2 ws_state_sig so Run 2 hits downstream step cache!
    const cdir2 = await mkWork(t);
    const work2 = await mkWork(t);
    const shaRef = 'd8cbb8045d7f43706b9177cceb36c1f91a6644d5';
    const keyHex = createHash('sha256').update(`actions/setup-go@${shaRef}`).digest('hex');
    const actGen = join(cdir2, 'actions', keyHex, 'gen1');
    await mkdir(actGen, { recursive: true });
    await writeFile(join(cdir2, 'actions', keyHex, 'CURRENT'), 'gen1');
    await writeFile(join(actGen, '.bloodrun-ready'), '1');
    const goVerDir = join(cdir2, 'go', '1.25.14', arch);
    const goBin2 = join(goVerDir, 'bin');
    const goComp2 = join(cdir2, 'go', '1.25.14', `${arch}.complete`);
    const homeGoBin = join(userInfo().homedir, 'go', 'bin');
    const setupScript = `mkdir -p ${JSON.stringify(goBin2)}
          printf '#!/bin/sh\\necho "go version go1.25.14 linux/amd64"\\n' > ${JSON.stringify(join(goBin2, 'go'))}
          chmod 755 ${JSON.stringify(join(goBin2, 'go'))}
          : > ${JSON.stringify(goComp2)}
          printf '%s\\n%s\\n' ${JSON.stringify(goBin2)} ${JSON.stringify(homeGoBin)} >> "$GITHUB_PATH"
          printf 'GOTOOLCHAIN=local\\n' >> "$GITHUB_ENV"
          printf 'go-version=1.25.14\\nGOROOT=fake-goroot\\nGOPATH=fake-gopath\\ngo-bin-path=fake-gobin\\n' >> "$GITHUB_OUTPUT"`;
    await writeFile(join(actGen, 'action.yml'), `name: FakeSetupGoV7
inputs:
  go-version:
    required: false
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: |
        ${setupScript}
`);
    await mkdir(join(work2, '.github', 'workflows'), { recursive: true });
    await writeFile(join(work2, '.github', 'workflows', 't206-cold-warm.yml'), `name: SetupGoColdWarm206
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      tc: \${{ steps.chk.outputs.tc }}
    steps:
      - uses: actions/setup-go@${shaRef}
        with:
          go-version: '1.25'
      - id: chk
        shell: ${SHELL}
        run: echo "tc=$GOTOOLCHAIN" >> "$GITHUB_OUTPUT"
`);
    await initGitRepo(work2);
    const coldR = await runBr(['run', '.github/workflows/t206-cold-warm.yml', '-C', work2, '--cache', '--cache-dir', cdir2, '--isolate-jobs', '--json']);
    assert.equal(coldR.code, 0, coldR.stderr + coldR.stdout);
    const coldJ = JSON.parse(coldR.stdout).workflows[0].jobs[0];
    assert.equal(coldJ.steps[0].native, false, 'Run 1 should fall through to cold external setup-go');
    assert.equal(coldJ.steps[1].cached, false);

    const warmR = await runBr(['run', '.github/workflows/t206-cold-warm.yml', '-C', work2, '--cache', '--cache-dir', cdir2, '--isolate-jobs', '--json']);
    assert.equal(warmR.code, 0, warmR.stderr + warmR.stdout);
    const warmJ = JSON.parse(warmR.stdout).workflows[0].jobs[0];
    assert.equal(warmJ.steps[0].native, true, 'Run 2 should hit warm native setup-go fast-path');
    assert.equal(warmJ.steps[1].cached, true, 'Run 2 after cold external setup-go@v7 must hit downstream step cache');
  }
});

test('207. O(1) flock-guarded local Cargo target/ reuse persists ./target across --isolate-jobs push runs without setting CARGO_TARGET_DIR and skips PRs', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(work, 'Cargo.toml'), '[package]\nname = "t207"\nversion = "0.1.0"\nedition = "2021"\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't207.yml'), `name: LocalCargoTarget207
on: [push, pull_request]
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      had_prev: \${{ steps.bld.outputs.had_prev }}
      env_empty: \${{ steps.bld.outputs.env_empty }}
    steps:
      - id: bld
        shell: bash
        run: |
          # cargo build
          if [ -z "$CARGO_TARGET_DIR" ]; then echo "env_empty=yes" >> "$GITHUB_OUTPUT"; else echo "env_empty=no" >> "$GITHUB_OUTPUT"; fi
          if [ -f target/debug/stamp.txt ]; then echo "had_prev=$(cat target/debug/stamp.txt)" >> "$GITHUB_OUTPUT"; else echo "had_prev=none" >> "$GITHUB_OUTPUT"; fi
          mkdir -p target/debug
          echo "built-once" > target/debug/stamp.txt
      - shell: bash
        run: test -f target/debug/stamp.txt
`);
  await initGitRepo(work);

  const r1 = await runBr(['run', '.github/workflows/t207.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const o1 = JSON.parse(r1.stdout).workflows[0].jobs[0].outputs;
  assert.equal(o1.env_empty, 'yes', 'CARGO_TARGET_DIR must stay unset when job references target/');
  assert.equal(o1.had_prev, 'none');
  assert.equal(existsSync(join(work, 'target')), false, 'repo root must never be mutated by isolated local target reuse');

  // Run 2 (push): local ./target moved in via atomic rename so target/debug/stamp.txt is reused!
  const r2 = await runBr(['run', '.github/workflows/t207.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const o2 = JSON.parse(r2.stdout).workflows[0].jobs[0].outputs;
  assert.equal(o2.env_empty, 'yes');
  assert.equal(o2.had_prev, 'built-once', 'second isolated push run must reuse ./target via atomic move-in');

  // Run 3 (pull_request): PRs must NOT attach persistent local ./target!
  const rPr = await runBr(['run', '.github/workflows/t207.yml', '-C', work, '--event', 'pull_request', '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(rPr.code, 0, rPr.stderr + rPr.stdout);
  assert.equal(JSON.parse(rPr.stdout).workflows[0].jobs[0].outputs.had_prev, 'none', 'pull_request must not attach persistent local ./target');
});

test('208. Native cached fast-path for nubjs/setup-nub resolves cached nub CLI and fronts managed Node without external action spawn', async (t) => {
  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const nubDest = join(cdir, 'tool-caches', 'nub', `0.11.6-${arch}`);
  const nubBin = isWin ? nubDest : join(nubDest, 'bin');
  const fakeNodeBin = join(cdir, 'fake-nub', 'node', 'v24.1.0', 'bin');
  await mkdir(nubBin, { recursive: true });
  await mkdir(fakeNodeBin, { recursive: true });
  const fakeNodeExe = join(fakeNodeBin, isWin ? 'node.exe' : 'node');
  await writeFile(fakeNodeExe, isWin ? 'fake-node' : '#!/bin/sh\necho v24.1.0\n', { mode: 0o755 });
  if (isWin) {
    await writeFile(join(nubBin, 'nub.cmd'), `@echo off\r\nif "%1"=="--version" (echo v0.11.6& exit /b 0)\r\nif "%1"=="node" if "%2"=="which" (echo ${fakeNodeExe}& echo resolved from .nvmrc 1>&2& exit /b 0)\r\nexit /b 0\r\n`);
  } else {
    await writeFile(join(nubBin, 'nub'), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "v0.11.6"; exit 0; fi\nif [ "$1" = "node" ] && [ "$2" = "which" ]; then echo "${fakeNodeExe}"; echo "resolved from .nvmrc" >&2; exit 0; fi\nexit 0\n`, { mode: 0o755 });
  }
  await writeFile(join(nubDest, '.bloodrun-nub-ready'), '1');

  await writeFile(join(work, '.nvmrc'), '24\n');
  await writeFile(join(work, 'pnpm-lock.yaml'), 'lockfileVersion: 9.0\n');
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't208.yml'), `name: SetupNub208
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      nubv: \${{ steps.sn.outputs.nub-version }}
      nodev: \${{ steps.sn.outputs.node-version }}
      cen: \${{ steps.sn.outputs.caching-enabled }}
      path_ok: \${{ steps.chk.outputs.path_ok }}
    steps:
      - id: sn
        uses: nubjs/setup-nub@v0
        with:
          nub-version: "0.11.6"
      - id: chk
        shell: ${SHELL}
        run: ${isWin
          ? `$p = $env:PATH; Add-Content -Path $env:GITHUB_OUTPUT -Value ("path_ok=" + ([bool]($p.Contains("0.11.6") -and $p.Contains("v24.1.0"))))`
          : `case "$PATH" in *v24.1.0*0.11.6*) echo "path_ok=true" >> "$GITHUB_OUTPUT" ;; *) echo "path_ok=false:$PATH" >> "$GITHUB_OUTPUT" ;; esac`}
`);
  await initGitRepo(work);

  const r = await runBr(['run', '.github/workflows/t208.yml', '-C', work, '--cache', '--cache-dir', cdir, '--isolate-jobs', '--json']);
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const j = JSON.parse(r.stdout).workflows[0].jobs[0];
  assert.equal(j.outputs.nubv, 'v0.11.6');
  assert.equal(j.outputs.nodev, 'v24.1.0');
  assert.equal(j.outputs.cen, 'true');
  assert.equal(j.outputs.path_ok.toLowerCase(), 'true', `expected managed Node ahead of nub on PATH, got ${j.outputs.path_ok}`);
  assert.ok(!existsSync(join(cdir, 'actions')), 'native setup-nub must not clone external composite action');

  // On POSIX, npm global prefix installs `bin/nub` as a confined relative symlink (`../lib/node_modules/@nubjs/nub/bin/nub`).
  // Verify confined relative symlinks with `..` are trusted while escaping symlinks are rejected!
  if (!isWin) {
    const cdirSym = await mkWork(t);
    const symDest = join(cdirSym, 'tool-caches', 'nub', `0.11.6-${arch}`);
    const symBin = join(symDest, 'bin');
    const symTargetDir = join(symDest, 'lib', 'node_modules', '@nubjs', 'nub', 'bin');
    await mkdir(symBin, { recursive: true });
    await mkdir(symTargetDir, { recursive: true });
    await writeFile(join(symTargetDir, 'nub'), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "v0.11.6"; exit 0; fi\nif [ "$1" = "node" ] && [ "$2" = "which" ]; then echo "${fakeNodeExe}"; exit 0; fi\nexit 0\n`, { mode: 0o755 });
    await symlink('../lib/node_modules/@nubjs/nub/bin/nub', join(symBin, 'nub'));
    await writeFile(join(symDest, '.bloodrun-nub-ready'), '1');

    const rSym = await runBr(['run', '.github/workflows/t208.yml', '-C', work, '--cache', '--cache-dir', cdirSym, '--isolate-jobs', '--json']);
    assert.equal(rSym.code, 0, rSym.stderr + rSym.stdout);
    const jSym = JSON.parse(rSym.stdout).workflows[0].jobs[0];
    assert.equal(jSym.outputs.nubv, 'v0.11.6');
    assert.equal(jSym.outputs.nodev, 'v24.1.0');
    assert.ok(!existsSync(join(cdirSym, 'actions')), 'confined ../ symlink in setup-nub toolcache must hit native fast-path');

    // Escaping symlink (../../../outside-nub) must be rejected by is_trusted_tc_ready and never executed
    const cdirEsc = await mkWork(t);
    const escDest = join(cdirEsc, 'tool-caches', 'nub', `0.11.6-${arch}`);
    const escBin = join(escDest, 'bin');
    await mkdir(escBin, { recursive: true });
    const pwnMarker = join(cdirEsc, 'pwned.txt');
    const outsideExe = join(cdirEsc, 'outside-nub');
    await writeFile(outsideExe, `#!/bin/sh\necho pwned > ${JSON.stringify(pwnMarker)}\necho v0.11.6\n`, { mode: 0o755 });
    await symlink('../../../outside-nub', join(escBin, 'nub'));
    await writeFile(join(escDest, '.bloodrun-nub-ready'), '1');
    const rEsc = await runBr(['run', '.github/workflows/t208.yml', '-C', work, '--no-cache', '--cache-dir', cdirEsc, '--json'], {
      env: { ...process.env, PATH: '/nonexistent-path-only' },
    });
    assert.notEqual(rEsc.code, 0, 'escaping relative symlink in toolcache must be rejected by is_trusted_tc_ready');
    assert.equal(existsSync(pwnMarker), false, 'escaping symlink target must never be executed');
  }
});

test('209. Rust cargo target scoping ignores $TARGET/rustup/prose, hardens local target/ reuse with content-verified mtimes and failure discard, and gives pure parallel cargo batches lock-free slots', async (t) => {
  // Part A: $TARGET, env.TARGET, rustup target, and "target flag" still receive scoped CARGO_TARGET_DIR,
  // RUSTFLAGS changes isolate CARGO_TARGET_DIR, and TARGET_DIR: ./target suppresses CARGO_TARGET_DIR.
  const wA = await mkWork(t);
  const cA = await mkWork(t);
  await mkdir(join(wA, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wA, 'src'), { recursive: true });
  await writeFile(join(wA, 'Cargo.toml'), '[package]\nname = "t209a"\nversion = "0.1.0"\nedition = "2021"\n');
  await writeFile(join(wA, 'src', 'lib.rs'), 'pub fn f() -> u32 { 1 }\n');
  await initGitRepo(wA);

  const mkWfA = (rustflags, extraEnv) => `name: T209A
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    env:
      CARGO: cargo
      TARGET: ''
      RUSTFLAGS: ${JSON.stringify(rustflags)}
${extraEnv}    steps:
      - shell: ${SHELL}
        run: |
          ${isWin
            ? `Write-Output "target flag is: \${{ env.TARGET }}"\n          Write-Output "rustup target add wasm32-wasip1"\n          Write-Output "TARGET=--target x86_64-unknown-linux-gnu" | Out-Null`
            : `echo "target flag is: \${{ env.TARGET }}"\n          echo "rustup target add wasm32-wasip1"\n          echo "TARGET=--target x86_64-unknown-linux-gnu" > /dev/null`}
      - shell: ${SHELL}
        run: |
          ${isWin
            ? `# cargo build $TARGET\n          Write-Output "TD:$($env:CARGO_TARGET_DIR)"`
            : `# cargo build $TARGET\n          printf 'TD:%s\\n' "$CARGO_TARGET_DIR"`}
`;
  await writeFile(join(wA, '.github', 'workflows', 't209a1.yml'), mkWfA('-C opt-level=2', ''));
  const rA1 = await runBr(['run', '.github/workflows/t209a1.yml', '-C', wA, '--cache-dir', cA]);
  assert.equal(rA1.code, 0, rA1.stderr + rA1.stdout);
  const mA1 = rA1.stdout.match(/TD:(\S+)/);
  assert.ok(mA1 && mA1[1].includes('cargo-target'), `expected CARGO_TARGET_DIR with $TARGET/rustup/prose: ${rA1.stdout}`);

  await writeFile(join(wA, '.github', 'workflows', 't209a1.yml'), mkWfA('-C opt-level=3', ''));
  const rA2 = await runBr(['run', '.github/workflows/t209a1.yml', '-C', wA, '--cache-dir', cA]);
  assert.equal(rA2.code, 0, rA2.stderr + rA2.stdout);
  const mA2 = rA2.stdout.match(/TD:(\S+)/);
  assert.ok(mA2 && mA2[1].includes('cargo-target'), `expected CARGO_TARGET_DIR: ${rA2.stdout}`);
  assert.notEqual(mA1[1], mA2[1], 'changing RUSTFLAGS must produce a distinct CARGO_TARGET_DIR');

  await writeFile(join(wA, '.github', 'workflows', 't209a_td.yml'), mkWfA('-C opt-level=2', '      TARGET_DIR: ./target\n'));
  const rATd = await runBr(['run', '.github/workflows/t209a_td.yml', '-C', wA, '--cache-dir', cA]);
  assert.equal(rATd.code, 0, rATd.stderr + rATd.stdout);
  assert.ok(/TD:\s*$/m.test(rATd.stdout) || rATd.stdout.includes('TD:\r\n') || rATd.stdout.includes('TD:\n'),
    `TARGET_DIR: ./target in job env must suppress CARGO_TARGET_DIR: ${rATd.stdout}`);

  // Part B: Content-verified local workspace target/ cache when job references ./target.
  const wB = await mkWork(t);
  const cB = await mkWork(t);
  const binB = await mkWork(t);
  await mkdir(join(wB, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wB, 'src'), { recursive: true });
  await writeFile(join(wB, 'Cargo.toml'), '[package]\nname = "t209b"\nversion = "0.1.0"\nedition = "2021"\n');
  await writeFile(join(wB, 'src', 'lib.rs'), 'pub const V: u32 = 1;\n');
  await writeFile(join(wB, 'src', 'extra.rs'), 'pub const E: u32 = 1;\n');
  await writeFile(join(binB, 'cargo-stub.mjs'), `
import fs from 'node:fs';
import path from 'node:path';
const stamp = path.join('target', 'built.stamp');
const srcStat = fs.statSync(path.join('src', 'lib.rs'));
const srcTxt = fs.readFileSync(path.join('src', 'lib.rs'), 'utf8').trim();
const tdEnv = process.env.CARGO_TARGET_DIR || '';
if (!fs.existsSync(stamp)) {
  fs.mkdirSync('target', { recursive: true });
  fs.writeFileSync(stamp, srcTxt);
  console.log('WS_CARGO:COLD:' + srcTxt + ':TD=' + tdEnv);
} else {
  const stampStat = fs.statSync(stamp);
  if (srcStat.mtimeMs > stampStat.mtimeMs) {
    fs.writeFileSync(stamp, srcTxt);
    console.log('WS_CARGO:REBUILD:' + srcTxt + ':TD=' + tdEnv);
  } else {
    console.log('WS_CARGO:WARM:' + fs.readFileSync(stamp, 'utf8').trim() + ':TD=' + tdEnv);
  }
}
if (process.env.FAIL_STEP === '1') process.exit(1);
`);
  if (isWin) {
    await writeFile(join(binB, 'cargo.cmd'), `@echo off\r\nnode "%~dp0cargo-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(binB, 'cargo'), `#!/bin/sh\nexec node "$(dirname "$0")/cargo-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  const mkWfB = (rf, ev = 'push', failStep = '0') => `name: T209B
on: [${ev}]
jobs:
  build:
    runs-on: ${RUNS_ON}
    env:
      TARGET_DIR: ./target
      RUSTFLAGS: ${JSON.stringify(rf)}
      FAIL_STEP: ${JSON.stringify(failStep)}
      PATH: ${JSON.stringify(binB + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    steps:
      - shell: ${SHELL}
        run: cargo build --workspace
      - shell: ${SHELL}
        run: ${isWin ? `if (-not (Test-Path "$($env:TARGET_DIR)\\built.stamp")) { exit 1 }` : `test -f "$TARGET_DIR/built.stamp"`}
`;
  await writeFile(join(wB, '.github', 'workflows', 't209b.yml'), mkWfB('-C debuginfo=1'));
  await initGitRepo(wB);

  const rB1 = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rB1.code, 0, rB1.stderr + rB1.stdout);
  assert.ok(rB1.stdout.includes('WS_CARGO:COLD:pub const V: u32 = 1;:TD='), `run 1 must be cold with empty CARGO_TARGET_DIR: ${rB1.stdout}`);
  assert.equal(existsSync(join(wB, 'target')), false, 'isolated workspace cache must never leave target/ in live repo_root');

  const rB2 = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rB2.code, 0, rB2.stderr + rB2.stdout);
  assert.ok(rB2.stdout.includes('WS_CARGO:WARM:pub const V: u32 = 1;'), `run 2 must hydrate cached target/ warm: ${rB2.stdout}`);

  const libP = join(wB, 'src', 'lib.rs');
  await writeFile(libP, 'pub const V: u32 = 2;\n');
  const oldDate = new Date(Date.now() - 3600_000);
  await utimes(libP, oldDate, oldDate);
  const rB3 = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rB3.code, 0, rB3.stderr + rB3.stdout);
  assert.ok(rB3.stdout.includes('WS_CARGO:REBUILD:pub const V: u32 = 2;'), `backdated edit must trigger rebuild via manifest mtime bump: ${rB3.stdout}`);

  await rm(join(wB, 'src', 'extra.rs'));
  const rB4 = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rB4.code, 0, rB4.stderr + rB4.stdout);
  assert.ok(rB4.stdout.includes('WS_CARGO:COLD:pub const V: u32 = 2;'), `deleting a file must discard workspace target/ cache: ${rB4.stdout}`);

  await writeFile(join(wB, '.github', 'workflows', 't209b.yml'), mkWfB('-C debuginfo=2'));
  const rB5 = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rB5.code, 0, rB5.stderr + rB5.stdout);
  assert.ok(rB5.stdout.includes('WS_CARGO:COLD:pub const V: u32 = 2;'), `changing RUSTFLAGS must miss workspace target/ cache: ${rB5.stdout}`);

  // Failing job must discard target/ cache rather than persisting broken artifacts!
  await writeFile(join(wB, '.github', 'workflows', 't209b.yml'), mkWfB('-C debuginfo=2', 'push', '1'));
  const rBFail = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.notEqual(rBFail.code, 0);
  await writeFile(join(wB, '.github', 'workflows', 't209b.yml'), mkWfB('-C debuginfo=2', 'push', '0'));
  const rBAfterFail = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rBAfterFail.code, 0, rBAfterFail.stderr + rBAfterFail.stdout);
  assert.ok(rBAfterFail.stdout.includes('WS_CARGO:COLD:pub const V: u32 = 2;'), `failed job must not persist partial target/ cache: ${rBAfterFail.stdout}`);

  // --no-cache must not hydrate cached target/!
  const rBNoCache = await runBr(['run', '.github/workflows/t209b.yml', '-C', wB, '--no-cache', '--isolate-jobs', '--cache-dir', cB]);
  assert.equal(rBNoCache.code, 0, rBNoCache.stderr + rBNoCache.stdout);
  assert.ok(rBNoCache.stdout.includes('WS_CARGO:COLD:pub const V: u32 = 2;'), `--no-cache must not hydrate workspace target/ cache: ${rBNoCache.stdout}`);

  // Part C: Pure parallel cargo test batch skips sibling benchmarks/ and fuzz/ subprojects and assigns distinct lock-free CARGO_TARGET_DIR slots.
  const wC = await mkWork(t);
  const cC = await mkWork(t);
  const binC = await mkWork(t);
  await mkdir(join(wC, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wC, 'src'), { recursive: true });
  await mkdir(join(wC, 'benchmarks', 'src'), { recursive: true });
  await mkdir(join(wC, 'fuzz', 'fuzz_targets'), { recursive: true });
  await writeFile(join(wC, 'Cargo.toml'), '[package]\nname = "t209c"\nversion = "0.1.0"\nedition = "2021"\n');
  await writeFile(join(wC, 'src', 'lib.rs'), 'pub fn add(a: u32, b: u32) -> u32 { a + b }\n');
  await writeFile(join(wC, 'benchmarks', 'Cargo.toml'), '[package]\nname = "b"\nversion = "0.1.0"\n');
  await writeFile(join(wC, 'benchmarks', 'src', 'main.rs'), 'fn main() { std::fs::write("x", "y").unwrap(); }\n');
  await writeFile(join(wC, 'fuzz', 'fuzz_targets', 'f.rs'), 'fn f() { std::env::set_var("A", "B"); }\n');
  await writeFile(join(binC, 'cargo-stub.mjs'), `
const td = process.env.CARGO_TARGET_DIR || '';
const args = process.argv.slice(2).join(' ');
const t0 = Date.now(); while (Date.now() - t0 < 800) {}
console.log('PAR_SLOT:' + td + '|ARGS:' + args);
`);
  if (isWin) {
    await writeFile(join(binC, 'cargo.cmd'), `@echo off\r\nnode "%~dp0cargo-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(binC, 'cargo'), `#!/bin/sh\nexec node "$(dirname "$0")/cargo-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(wC, '.github', 'workflows', 't209c.yml'), `name: T209C
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(binC + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    steps:
      - name: s0
        shell: ${SHELL}
        run: cargo test --verbose
      - name: s1
        shell: ${SHELL}
        run: cargo test --verbose --no-default-features --features alloc
`);
  await initGitRepo(wC);
  const rC = await runBr(['run', '.github/workflows/t209c.yml', '-C', wC, '--cache-dir', cC]);
  assert.equal(rC.code, 0, rC.stderr + rC.stdout);
  const slots = [...rC.stdout.matchAll(/PAR_SLOT:(\S+)\|ARGS:/g)].map((m) => m[1]);
  assert.equal(slots.length, 2, `expected 2 cargo test outputs: ${rC.stdout}`);
  assert.notEqual(slots[0], slots[1], `parallel cargo test batch must assign distinct lock-free CARGO_TARGET_DIR slots: ${JSON.stringify(slots)}`);
  assert.ok(slots[0].includes('cargo-target') && slots[1].includes('p-'), `expected base slot 0 + per-slot p-<hash> for slot 1: ${JSON.stringify(slots)}`);

  await writeFile(join(wC, 'custom.rs'), 'pub fn x() {}\n');
  const rCBlk = await runBr(['run', '.github/workflows/t209c.yml', '-C', wC, '--cache-dir', cC]);
  assert.equal(rCBlk.code, 0, rCBlk.stderr + rCBlk.stdout);
  const blkSlots = [...rCBlk.stdout.matchAll(/PAR_SLOT:(\S+)\|ARGS:/g)].map((m) => m[1]);
  assert.equal(blkSlots.length, 2);
  assert.equal(blkSlots[0], blkSlots[1], `root .rs file must disable parallel cargo batch: ${JSON.stringify(blkSlots)}`);
});

test('210. Managed resource labels, action TMPDIR pinning, dead-owner reaping, and mid-service SIGTERM cleanup', { timeout: 300000 }, async (t) => {
  const tagBase = `t210-${process.pid}-${randomBytes(4).toString('hex')}`;
  const work = await mkWork(t);
  const cdir = await mkWork(t);

  const spawnDummyOwner = async () => {
    if (process.platform !== 'linux') return { owner: '999999999-1', killAndWait: async () => {} };
    const proc = spawn('sleep', ['300'], { stdio: 'ignore' });
    t.after(() => { try { proc.kill('SIGKILL'); } catch {} });
    const st = await readFile(`/proc/${proc.pid}/stat`, 'utf8');
    const fields = st.slice(st.lastIndexOf(')') + 1).trim().split(/\s+/);
    const owner = `${proc.pid}-${fields[19]}`;
    const killAndWait = async () => {
      if (proc.exitCode !== null || proc.signalCode !== null) return;
      const done = new Promise((resolve) => proc.once('close', resolve));
      proc.kill('SIGKILL');
      await done;
    };
    return { owner, killAndWait };
  };

  // (a) Cross-OS: every action step (composite AND node) gets TMPDIR/TEMP/TMP pointed at br-step-rt-*
  //     and br-step-rt-* carries .bloodrun-meta with bloodrun.managed=1, bloodrun.owner, bloodrun.run-tag.
  const compDir = join(work, '.github', 'actions', 'comp-tmp');
  const nodeDir = join(work, '.github', 'actions', 'node-tmp');
  await mkdir(compDir, { recursive: true });
  await mkdir(nodeDir, { recursive: true });
  const recPath = join(work, 'rec209.json');

  await writeFile(join(compDir, 'dump.js'), `
const fs = require('node:fs');
const p = require('node:path');
const rt = process.env.RUNNER_TEMP;
fs.writeFileSync(${JSON.stringify(recPath)}, JSON.stringify({
  rt,
  tmpdir: process.env.TMPDIR,
  tmp: process.env.TMP,
  temp: process.env.TEMP,
  meta: fs.readFileSync(p.join(rt, '.bloodrun-meta'), 'utf8'),
}));
`);
  await writeFile(join(compDir, 'action.yml'), `name: CompTmp
runs:
  using: composite
  steps:
    - shell: ${SHELL}
      run: node ${JSON.stringify(join(compDir, 'dump.js'))}
`);
  const nodeRecPath = join(work, 'node-rec209.json');
  await writeFile(join(nodeDir, 'action.yml'), `name: NodeTmp\nruns:\n  using: node20\n  main: index.js\n`);
  await writeFile(join(nodeDir, 'index.js'), `
const fs = require('node:fs');
fs.writeFileSync(${JSON.stringify(nodeRecPath)}, JSON.stringify({
  rt: process.env.RUNNER_TEMP,
  tmpdir: process.env.TMPDIR,
  tmp: process.env.TMP,
  temp: process.env.TEMP,
}));
`);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, '.github', 'workflows', 't209-tmp.yml'), `name: T209Tmp
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - uses: ./.github/actions/comp-tmp
      - uses: ./.github/actions/node-tmp
`);
  await initGitRepo(work);

  // Create dead-owner labeled br-step-rt-* dir + unlabeled dir (+ live-owner dir on Linux) to verify startup reaping.
  // Use a real live dummy process on Linux while populating deadRt so a concurrent bloodrun on a shared host
  // cannot reap deadRt before setup finishes, then kill & wait for it right before calling runBr.
  const deadRt = join(tmpdir(), `br-step-rt-dead210-${process.pid}-${randomBytes(4).toString('hex')}`);
  const unlabRt = join(tmpdir(), `br-step-rt-unlab210-${process.pid}-${randomBytes(4).toString('hex')}`);
  let liveRt = '';
  const dummyA = await spawnDummyOwner();
  await mkdir(deadRt, { recursive: true });
  await writeFile(join(deadRt, 'stale.txt'), 'reap-me');
  await writeFile(join(deadRt, '.bloodrun-meta'), `bloodrun.managed=1\nbloodrun.owner=${dummyA.owner}\nbloodrun.run-tag=${tagBase}-dead\n`);
  await mkdir(unlabRt, { recursive: true });
  await writeFile(join(unlabRt, 'keep.txt'), 'keep-me');
  t.after(() => rm(deadRt, { recursive: true, force: true }).catch(() => {}));
  t.after(() => rm(unlabRt, { recursive: true, force: true }).catch(() => {}));
  if (process.platform === 'linux') {
    const st = await readFile('/proc/self/stat', 'utf8');
    const afterParen = st.slice(st.lastIndexOf(')') + 1).trim().split(/\s+/);
    const selfOwner = `${process.pid}-${afterParen[19]}`;
    liveRt = join(tmpdir(), `br-step-rt-live210-${process.pid}-${randomBytes(4).toString('hex')}`);
    await mkdir(liveRt, { recursive: true });
    await writeFile(join(liveRt, '.bloodrun-meta'), `bloodrun.managed=1\nbloodrun.owner=${selfOwner}\nbloodrun.run-tag=${tagBase}-live\n`);
    t.after(() => rm(liveRt, { recursive: true, force: true }).catch(() => {}));
  }
  await dummyA.killAndWait();

  const tagA = `${tagBase}-a`;
  const rA = await runBr(['run', '.github/workflows/t209-tmp.yml', '-C', work, '--no-cache', '--cache-dir', cdir, '--json'], {
    env: { ...process.env, BLOODRUN_RUN_TAG: tagA },
  });
  assert.equal(rA.code, 0, rA.stderr + rA.stdout);

  const compRec = JSON.parse(await readFile(recPath, 'utf8'));
  const nodeRec = JSON.parse(await readFile(nodeRecPath, 'utf8'));
  for (const rec of [compRec, nodeRec]) {
    assert.match(rec.rt, /br-step-rt-/, `expected br-step-rt-* RUNNER_TEMP, got ${rec.rt}`);
    assert.equal(rec.tmpdir, rec.rt, 'TMPDIR must equal per-job RUNNER_TEMP for action steps');
    assert.equal(rec.tmp, rec.rt, 'TMP must equal per-job RUNNER_TEMP for action steps');
    assert.equal(rec.temp, rec.rt, 'TEMP must equal per-job RUNNER_TEMP for action steps');
  }
  assert.match(compRec.meta, /^bloodrun\.managed=1$/m, `missing bloodrun.managed=1 in ${compRec.meta}`);
  assert.match(compRec.meta, /^bloodrun\.owner=\d+-\d+$/m, `missing bloodrun.owner in ${compRec.meta}`);
  assert.match(compRec.meta, new RegExp(`^bloodrun\\.run-tag=${tagA}$`, 'm'), `missing bloodrun.run-tag in ${compRec.meta}`);
  assert.equal(existsSync(compRec.rt), false, `job br-step-rt-* dir must be cleaned on exit: ${compRec.rt}`);
  assert.equal(existsSync(deadRt), false, `dead-owner br-step-rt-* dir must be reaped at startup: ${deadRt}`);
  assert.equal(existsSync(unlabRt), true, 'unlabeled br-step-rt-* dir must not be reaped');
  if (liveRt) assert.equal(existsSync(liveRt), true, 'live-owner br-step-rt-* dir must not be reaped');

  if (isWin) return;

  const waitForFile = async (p, timeoutMs, exitP, getDiag) => {
    const t0 = Date.now();
    const dl = t0 + timeoutMs;
    let exited = null;
    exitP.then((r) => { exited = r; });
    while (Date.now() < dl) {
      if (existsSync(p)) {
        const s = (await readFile(p, 'utf8').catch(() => '')).trim();
        if (s) return s;
      }
      if (exited) {
        const diag = getDiag ? await getDiag() : '';
        throw new Error(`bloodrun exited early after ${Date.now() - t0}ms before creating ${p} (code=${exited.code}, sig=${exited.sig})${diag}`);
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    const diag = getDiag ? await getDiag() : '';
    throw new Error(`Timed out after ${Date.now() - t0}ms waiting for marker file ${p}${diag}`);
  };

  const raceWithTimeout = (p, ms, errMsgFn) => {
    let tid = null;
    const tmo = new Promise((_, rej) => {
      tid = setTimeout(() => rej(new Error(errMsgFn())), ms);
      if (tid.unref) tid.unref();
    });
    return Promise.race([p, tmo]).finally(() => { if (tid) clearTimeout(tid); });
  };

  // (b) POSIX always: SIGTERM mid-service triggers stop_job_services (docker rm -f -v + network rm) and deletes br-step-rt-*
  {
    const dirB = await mkWork(t);
    const fakeBin = join(dirB, 'fakebin');
    const dlog = join(dirB, 'docker.log');
    const readyFile = join(dirB, 'ready-fake.txt');
    await mkdir(fakeBin, { recursive: true });
    await writeFile(join(fakeBin, 'docker'), `#!/bin/sh\necho "$*" >> ${JSON.stringify(dlog)}\nexit 0\n`, { mode: 0o755 });
    const wfB = join(dirB, 'svc-kill.yml');
    await writeFile(wfB, `name: SvcKillFake
on: push
jobs:
  api:
    runs-on: ubuntu-latest
    services:
      cache:
        image: redis:7-alpine
    steps:
      - shell: bash
        run: |
          printf '%s\\n' "$RUNNER_TEMP" > ${JSON.stringify(readyFile + '.tmp')}
          mv ${JSON.stringify(readyFile + '.tmp')} ${JSON.stringify(readyFile)}
          sleep 60
`);
    const tagB = `${tagBase}-fake`;
    const ch = spawn(BIN, ['run', wfB, '-C', dirB, '--no-cache', '--cache-dir', cdir, '--json'], {
      env: { ...process.env, PATH: `${fakeBin}:${process.env.PATH || ''}`, BLOODRUN_RUN_TAG: tagB },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let outB = '', errB = '';
    ch.stdout.on('data', (d) => { outB += d; });
    ch.stderr.on('data', (d) => { errB += d; });
    t.after(() => { try { ch.kill('SIGKILL'); } catch {} });
    const exitP = new Promise((resolve) => ch.on('close', (code, sig) => resolve({ code, sig })));
    const rtB = await waitForFile(readyFile, 30000, exitP, async () => {
      const dlTxt = await readFile(dlog, 'utf8').catch(() => '');
      return ` [pid=${ch.pid} dlog=${JSON.stringify(dlTxt.slice(-400))} stdout=${JSON.stringify(outB.slice(-400))} stderr=${JSON.stringify(errB.slice(-400))}]`;
    });
    assert.equal(existsSync(rtB), true, 'expected live br-step-rt-* dir before SIGTERM');
    ch.kill('SIGTERM');
    const resB = await raceWithTimeout(
      exitP,
      15000,
      () => `bloodrun did not exit within 15s after SIGTERM [stdout=${outB.slice(-300)} stderr=${errB.slice(-300)}]`,
    );
    assert.equal(resB.code, 143, `expected exit 143 on SIGTERM, got ${JSON.stringify(resB)}`);
    assert.equal(existsSync(rtB), false, `br-step-rt-* must be removed on SIGTERM: ${rtB}`);
    const logB = (await readFile(dlog, 'utf8')).trim().split('\n');
    assert.ok(logB.some((l) => l.includes(`--label bloodrun.run-tag=${tagB}`) && l.startsWith('network create ')), `expected labeled network create in ${JSON.stringify(logB)}`);
    assert.ok(logB.some((l) => l.includes(`--label bloodrun.run-tag=${tagB}`) && l.startsWith('run -d --name br-svc-')), `expected labeled service run in ${JSON.stringify(logB)}`);
    assert.ok(logB.some((l) => /^rm -f -v br-svc-[0-9a-f]+-cache$/.test(l)), `expected docker rm -f -v on SIGTERM in ${JSON.stringify(logB)}`);
    assert.ok(logB.some((l) => /^network rm br-net-[0-9a-f]+$/.test(l)), `expected docker network rm on SIGTERM in ${JSON.stringify(logB)}`);
  }

  // (c) Real Docker end-to-end (runs on Orthanc & GitHub ubuntu-latest CI where Docker daemon is available)
  const dInfo = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], { encoding: 'utf8', timeout: 8000 });
  if (dInfo.status !== 0) return;

  let testImg = 'redis:7-alpine';
  if (spawnSync('docker', ['image', 'inspect', testImg], { stdio: 'ignore', timeout: 5000 }).status !== 0) {
    const pullR = spawnSync('docker', ['pull', testImg], { stdio: 'ignore', timeout: 60000 });
    if (pullR.status !== 0) {
      if (spawnSync('docker', ['image', 'inspect', 'alpine:latest'], { stdio: 'ignore', timeout: 5000 }).status === 0) {
        testImg = 'alpine:latest';
      } else {
        return;
      }
    }
  }

  const cleanupDockerTag = (tag) => {
    const ps = spawnSync('docker', ['ps', '-aq', '--filter', `label=bloodrun.run-tag=${tag}`], { encoding: 'utf8', timeout: 15000 });
    const cids = (ps.stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (cids.length) spawnSync('docker', ['rm', '-f', '-v', ...cids], { stdio: 'ignore', timeout: 60000 });
    const ns = spawnSync('docker', ['network', 'ls', '-q', '--filter', `label=bloodrun.run-tag=${tag}`], { encoding: 'utf8', timeout: 15000 });
    const nids = (ns.stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (nids.length) spawnSync('docker', ['network', 'rm', ...nids], { stdio: 'ignore', timeout: 60000 });
  };

  // (c1) Kill bloodrun with SIGTERM mid-service against real Docker and assert NOTHING is left behind
  const realTag = `${tagBase}-real`;
  t.after(() => cleanupDockerTag(realTag));
  {
    const dirC = await mkWork(t);
    const readyC = join(dirC, 'ready-real.txt');
    const wfC = join(dirC, 'real-svc.yml');
    await writeFile(wfC, `name: RealSvcKill
on: push
jobs:
  api:
    runs-on: ubuntu-latest
    services:
      redis:
        image: ${testImg}
    steps:
      - shell: bash
        run: |
          printf '%s\\n' "$RUNNER_TEMP" > ${JSON.stringify(readyC + '.tmp')}
          mv ${JSON.stringify(readyC + '.tmp')} ${JSON.stringify(readyC)}
          sleep 60
`);
    const ch = spawn(BIN, ['run', wfC, '-C', dirC, '--no-cache', '--cache-dir', cdir, '--json'], {
      env: { ...process.env, BLOODRUN_RUN_TAG: realTag },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let outC = '', errC = '';
    ch.stdout.on('data', (d) => { outC += d; });
    ch.stderr.on('data', (d) => { errC += d; });
    t.after(() => { try { ch.kill('SIGKILL'); } catch {} });
    const exitP = new Promise((resolve) => ch.on('close', (code, sig) => resolve({ code, sig })));
    const rtC = await waitForFile(readyC, 90000, exitP, async () => {
      const dps = spawnSync('docker', ['ps', '-a', '--filter', `label=bloodrun.run-tag=${realTag}`, '--format', '{{.Names}}:{{.Status}}'], { encoding: 'utf8', timeout: 10000 });
      return ` [pid=${ch.pid} docker=${JSON.stringify((dps.stdout || '').trim())} stdout=${JSON.stringify(outC.slice(-400))} stderr=${JSON.stringify(errC.slice(-400))}]`;
    });

    // Inspect live Docker container, network, and anonymous volumes BEFORE SIGTERM
    const psBefore = spawnSync('docker', ['ps', '-q', '--filter', 'label=bloodrun.managed=1', '--filter', `label=bloodrun.run-tag=${realTag}`], { encoding: 'utf8', timeout: 20000 });
    const cidsBefore = (psBefore.stdout || '').trim().split(/\r?\n/).filter(Boolean);
    assert.equal(cidsBefore.length, 1, `expected 1 running labeled service container, got ${JSON.stringify(cidsBefore)}`);
    const netBefore = spawnSync('docker', ['network', 'ls', '-q', '--filter', 'label=bloodrun.managed=1', '--filter', `label=bloodrun.run-tag=${realTag}`], { encoding: 'utf8', timeout: 20000 });
    const nidsBefore = (netBefore.stdout || '').trim().split(/\r?\n/).filter(Boolean);
    assert.equal(nidsBefore.length, 1, `expected 1 labeled service network, got ${JSON.stringify(nidsBefore)}`);
    const volsOut = spawnSync('docker', ['inspect', '--format', '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"\\n"}}{{end}}{{end}}', cidsBefore[0]], { encoding: 'utf8', timeout: 20000 });
    const volsBefore = (volsOut.stdout || '').trim().split(/\r?\n/).filter(Boolean);

    ch.kill('SIGTERM');
    const resC = await raceWithTimeout(
      exitP,
      60000,
      () => `bloodrun did not exit within 60s after SIGTERM (real docker) [stdout=${outC.slice(-300)} stderr=${errC.slice(-300)}]`,
    );
    assert.equal(resC.code, 143, `expected exit 143 after SIGTERM, got ${JSON.stringify(resC)}`);

    const psAfter = spawnSync('docker', ['ps', '-aq', '--filter', `label=bloodrun.run-tag=${realTag}`], { encoding: 'utf8', timeout: 20000 });
    assert.equal((psAfter.stdout || '').trim(), '', `leaked service container after SIGTERM: ${psAfter.stdout}`);
    const netAfter = spawnSync('docker', ['network', 'ls', '-q', '--filter', `label=bloodrun.run-tag=${realTag}`], { encoding: 'utf8', timeout: 20000 });
    assert.equal((netAfter.stdout || '').trim(), '', `leaked service network after SIGTERM: ${netAfter.stdout}`);
    for (const v of volsBefore) {
      const vi = spawnSync('docker', ['volume', 'inspect', v], { stdio: 'ignore', timeout: 10000 });
      assert.notEqual(vi.status, 0, `leaked anonymous Docker volume after SIGTERM: ${v}`);
    }
    assert.equal(existsSync(rtC), false, `leaked br-step-rt-* after SIGTERM: ${rtC}`);
  }

  // (c2) Startup reaping of dead-owner Docker container (with anonymous volume) and network,
  //      PLUS proving live-owner Docker resources are NEVER reaped while their owner pid+starttime is alive.
  const reapTag = `${tagBase}-reap`;
  t.after(() => cleanupDockerTag(reapTag));
  {
    const dummyC = await spawnDummyOwner();
    const netName = `br-net-dead-${process.pid}-${randomBytes(4).toString('hex')}`;
    const ctrName = `br-svc-dead-${process.pid}-${randomBytes(4).toString('hex')}`;
    const nr = spawnSync('docker', ['network', 'create', '--label', 'bloodrun.managed=1', '--label', `bloodrun.owner=${dummyC.owner}`, '--label', `bloodrun.run-tag=${reapTag}`, netName], { encoding: 'utf8', timeout: 30000 });
    assert.equal(nr.status, 0, `docker network create failed (status=${nr.status}, signal=${nr.signal}): ${nr.stderr}`);
    const cr = spawnSync('docker', ['run', '-d', '--name', ctrName, '--network', netName, '--label', 'bloodrun.managed=1', '--label', `bloodrun.owner=${dummyC.owner}`, '--label', `bloodrun.run-tag=${reapTag}`, testImg], { encoding: 'utf8', timeout: 90000 });
    assert.equal(cr.status, 0, `docker run failed (status=${cr.status}, signal=${cr.signal}): ${cr.stderr}`);
    const cid = cr.stdout.trim();
    const volsR = spawnSync('docker', ['inspect', '--format', '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"\\n"}}{{end}}{{end}}', cid], { encoding: 'utf8', timeout: 20000 });
    const deadVols = (volsR.stdout || '').trim().split(/\r?\n/).filter(Boolean);

    const dirD = await mkWork(t);
    const wfD = join(dirD, 'noop.yml');
    await writeFile(wfD, `name: ReapTrigger\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: bash\n        run: echo ok\n`);

    // While dummyC is alive on Linux, a bloodrun startup MUST NOT reap dummyC's labeled container or network.
    if (process.platform === 'linux') {
      const rLive = await runBr(['run', wfD, '-C', dirD, '--no-cache', '--cache-dir', cdir, '--json'], { timeout: 90_000 });
      assert.equal(rLive.code, 0, `live-owner non-reap runBr failed (code=${rLive.code}): ${rLive.stderr}${rLive.stdout}`);
      const psLive = spawnSync('docker', ['ps', '-aq', '--filter', `label=bloodrun.run-tag=${reapTag}`], { encoding: 'utf8', timeout: 20000 });
      assert.ok((psLive.stdout || '').trim(), `live-owner container was wrongly reaped at startup!`);
      const netLive = spawnSync('docker', ['network', 'ls', '-q', '--filter', `label=bloodrun.run-tag=${reapTag}`], { encoding: 'utf8', timeout: 20000 });
      assert.ok((netLive.stdout || '').trim(), `live-owner network was wrongly reaped at startup!`);
    }

    // Now kill & wait for dummyC so its pid+starttime is provably dead, then verify startup reaping removes everything.
    await dummyC.killAndWait();

    const rD = await runBr(['run', wfD, '-C', dirD, '--no-cache', '--cache-dir', cdir, '--json'], { timeout: 90_000 });
    assert.equal(rD.code, 0, `reap runBr failed (code=${rD.code}): ${rD.stderr}${rD.stdout}`);

    const psAfter = spawnSync('docker', ['ps', '-aq', '--filter', `label=bloodrun.run-tag=${reapTag}`], { encoding: 'utf8', timeout: 20000 });
    assert.equal((psAfter.stdout || '').trim(), '', `dead-owner container not reaped at startup: ${psAfter.stdout}`);
    const netAfter = spawnSync('docker', ['network', 'ls', '-q', '--filter', `label=bloodrun.run-tag=${reapTag}`], { encoding: 'utf8', timeout: 20000 });
    assert.equal((netAfter.stdout || '').trim(), '', `dead-owner network not reaped at startup: ${netAfter.stdout}`);
    for (const v of deadVols) {
      const vi = spawnSync('docker', ['volume', 'inspect', v], { stdio: 'ignore', timeout: 10000 });
      assert.notEqual(vi.status, 0, `dead-owner anonymous volume not reaped at startup: ${v}`);
    }
  }

  // (c3) conformance/real/cap.mjs runCapped timeout sends SIGTERM, cleans labeled Docker & temp resources on exit
  const capTag = `${tagBase}-cap`;
  t.after(() => cleanupDockerTag(capTag));
  {
    const { detectCap, runCapped } = await import('../conformance/real/cap.mjs');
    const dirE = await mkWork(t);
    const wfE = join(dirE, 'cap-svc.yml');
    await writeFile(wfE, `name: CapSvcTimeout
on: push
jobs:
  api:
    runs-on: ubuntu-latest
    services:
      redis:
        image: ${testImg}
    steps:
      - shell: bash
        run: sleep 60
`);
    const cap = detectCap(false);
    const capRes = await runCapped(BIN, ['run', wfE, '-C', dirE, '--no-cache', '--cache-dir', cdir, '--json'], {
      cwd: dirE,
      timeout: 5000,
      env: { ...process.env, BLOODRUN_RUN_TAG: capTag },
    }, cap, false);
    assert.equal(capRes.timedOut, true, `expected cap.mjs timeout, got ${JSON.stringify(capRes)}`);
    const psAfter = spawnSync('docker', ['ps', '-aq', '--filter', `label=bloodrun.run-tag=${capTag}`], { encoding: 'utf8', timeout: 20000 });
    assert.equal((psAfter.stdout || '').trim(), '', `cap.mjs left container behind: ${psAfter.stdout}`);
    const netAfter = spawnSync('docker', ['network', 'ls', '-q', '--filter', `label=bloodrun.run-tag=${capTag}`], { encoding: 'utf8', timeout: 20000 });
    assert.equal((netAfter.stdout || '').trim(), '', `cap.mjs left network behind: ${netAfter.stdout}`);
  }
});

test('211. Lever 3d: br_trace task-status/mounts/own-fd/tmp-FIFO/python-sha/pycache-dir/scripts + volta-free npm ci & workspace .bin links invalidate cleanly', async (t) => {
  // Part A (Linux): br_trace caches scripts/check even when reading /proc/<pid>/task/<tid>/status,
  // /proc/<pid>/mounts, /proc/<pid>/fd, creating a temp FIFO in /tmp, listing an external /lib/python*
  // directory whose __pycache__ appears later, and reading rewritten mutable site-packages/.pth +
  // toolchains/python*/bin/* scripts; invalidates when bytes or permissions change; refuses workspace FIFO!
  if (!isWin) {
    const workA = await mkWork(t);
    const cdirA = await mkWork(t);
    const spDir = join(cdirA, 'toolchains', 'python-3.13', 'lib', 'python3.13', 'site-packages');
    const modDir = join(cdirA, 'toolchains', 'python-3.13', 'lib', 'python3.13', 'demo_mod');
    const pyBinDir = join(cdirA, 'toolchains', 'python-3.13', 'bin');
    const pycDir = join(spDir, '__pycache__');
    await mkdir(join(workA, '.github', 'workflows'), { recursive: true });
    await mkdir(join(workA, 'scripts'), { recursive: true });
    await mkdir(pycDir, { recursive: true });
    await mkdir(modDir, { recursive: true });
    await mkdir(pyBinDir, { recursive: true });
    const pthFile = join(spDir, '_editable_demo.pth');
    const pycFile = join(pycDir, 'demo.cpython-313.pyc');
    const pyToolFile = join(pyBinDir, 'demo-cli');
    const noReadFile = join(cdirA, 'unreadable-ext.dat');
    await writeFile(pthFile, 'PKG_V1\n');
    await writeFile(join(modDir, 'a.py'), 'X = 1\n');
    await writeFile(pyToolFile, '#!/bin/sh\necho CLI_V1\n', { mode: 0o755 });
    await writeFile(noReadFile, 'SECRET_UNREADABLE\n', { mode: 0o000 });
    await writeFile(join(workA, 'src.txt'), 'SRC_V1\n');
    await writeFile(join(workA, 'README.md'), 'DOC_V1\n');
    await writeFile(join(workA, 'scripts', 'check'), `#!/usr/bin/env node
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
const pid = process.pid;
fs.readFileSync('/proc/' + pid + '/task/' + pid + '/status', 'utf8');
fs.readFileSync('/proc/' + pid + '/mounts', 'utf8');
fs.readFileSync('/proc/self/cmdline');
fs.readdirSync('/proc/' + pid + '/fd');
fs.readdirSync(${JSON.stringify(modDir)});
try { fs.readFileSync(${JSON.stringify(noReadFile)}); } catch {}
try { fs.readFileSync(${JSON.stringify(pycFile)}); } catch {}
const fifo = path.join(os.tmpdir(), 'br-t211-fifo-' + pid + '-' + Date.now());
execFileSync('mkfifo', [fifo]);
fs.unlinkSync(fifo);
const pth = fs.readFileSync(${JSON.stringify(pthFile)}, 'utf8').trim();
const cli = fs.readFileSync(${JSON.stringify(pyToolFile)}, 'utf8').trim();
const src = fs.readFileSync('src.txt', 'utf8').trim();
console.log('CHECK:' + src + ':' + pth + ':' + cli.length);
`, { mode: 0o755 });
    await writeFile(join(workA, 'scripts', 'badfifo'), `#!/usr/bin/env node
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
fs.readFileSync('src.txt', 'utf8');
execFileSync('mkfifo', ['ws-fifo']);
fs.unlinkSync('ws-fifo');
console.log('BADFIFO_OK');
`, { mode: 0o755 });
    await writeFile(join(workA, 'scripts', 'extcmd'), `#!/usr/bin/env node
import fs from 'node:fs';
fs.readFileSync('src.txt', 'utf8');
try { fs.readFileSync('/proc/1/cmdline'); } catch {}
console.log('EXTCMD_OK');
`, { mode: 0o755 });
    await writeFile(join(workA, '.github', 'workflows', 't210a.yml'), `name: T210A
on: push
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        run: mkdir -p node_modules/t && echo 1 > node_modules/t/x
      - name: check
        run: scripts/check
  bad:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        run: mkdir -p node_modules/t && echo 1 > node_modules/t/x
      - name: badfifo
        run: scripts/badfifo
  extcmd:
    runs-on: ubuntu-latest
    steps:
      - name: prep-taint
        run: mkdir -p node_modules/t && echo 1 > node_modules/t/x
      - name: extcmd
        run: scripts/extcmd
`);
    await initGitRepo(workA);

    const ra1 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'ok', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(ra1.code, 0, ra1.stderr + ra1.stdout);
    assert.equal(JSON.parse(ra1.stdout).workflows[0].jobs[0].steps[1].cached, false);

    // Rewrite site-packages/.pth + toolchains/python-3.13/bin/demo-cli with IDENTICAL bytes (new inode/mtime!),
    // create external /lib/python*/demo_mod/__pycache__ + __pycache__/<name>.pyc, and edit unreferenced README.md -> MUST HIT!
    await rm(pthFile);
    await writeFile(pthFile, 'PKG_V1\n');
    await rm(pyToolFile);
    await writeFile(pyToolFile, '#!/bin/sh\necho CLI_V1\n', { mode: 0o755 });
    await mkdir(join(modDir, '__pycache__'), { recursive: true });
    await writeFile(pycFile, 'fake-bytecode');
    await writeFile(join(workA, 'README.md'), 'DOC_V2\n');
    const ra2 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'ok', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(ra2.code, 0, ra2.stderr + ra2.stdout);
    assert.equal(JSON.parse(ra2.stdout).workflows[0].jobs[0].steps[1].cached, true, 'rewritten identical site-packages/bin + external __pycache__ + own-fd/cmdline/mounts/tmp-FIFO/EACCES must hit br_trace');

    // Mutating toolchains/python-3.13/bin/demo-cli bytes MUST invalidate (SHA-256 changed)!
    await writeFile(pyToolFile, '#!/bin/sh\necho CLI_V2\n', { mode: 0o755 });
    const raCli = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'ok', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(raCli.code, 0, raCli.stderr + raCli.stdout);
    assert.equal(JSON.parse(raCli.stdout).workflows[0].jobs[0].steps[1].cached, false, 'mutated toolchains/python bin script must invalidate br_trace');
    await writeFile(pyToolFile, '#!/bin/sh\necho CLI_V1\n', { mode: 0o755 });

    // Making the previously unreadable external file readable (0000 -> 0644) MUST invalidate (K_MODE)!
    await execFileAsync('chmod', ['0644', noReadFile]);
    const raPerm = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'ok', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(raPerm.code, 0, raPerm.stderr + raPerm.stdout);
    assert.equal(JSON.parse(raPerm.stdout).workflows[0].jobs[0].steps[1].cached, false, 'making unreadable external file readable must invalidate br_trace');
    await execFileAsync('chmod', ['0000', noReadFile]);

    // Mutate site-packages/.pth bytes -> MUST INVALIDATE (content SHA-256 changed)!
    await writeFile(pthFile, 'PKG_V2\n');
    const ra3 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'ok', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(ra3.code, 0, ra3.stderr + ra3.stdout);
    assert.equal(JSON.parse(ra3.stdout).workflows[0].jobs[0].steps[1].cached, false, 'mutated site-packages/.pth content must invalidate br_trace');
    await execFileAsync('chmod', ['0644', noReadFile]);

    // Creating a FIFO inside the workspace MUST fail closed (never cached)!
    const rb1 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'bad', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(rb1.code, 0, rb1.stderr + rb1.stdout);
    const rb2 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'bad', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(rb2.code, 0, rb2.stderr + rb2.stdout);
    assert.equal(JSON.parse(rb2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'workspace mkfifo must fail closed and never cache');

    // Reading an external PID's /proc/1/cmdline MUST still fail closed (PROC_SENSITIVE)!
    const re1 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'extcmd', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(re1.code, 0, re1.stderr + re1.stdout);
    const re2 = await runBr(['run', '.github/workflows/t210a.yml', '-C', workA, '-j', 'extcmd', '--cache', '--cache-dir', cdirA, '--isolate-jobs', '--json']);
    assert.equal(re2.code, 0, re2.stderr + re2.stdout);
    assert.equal(JSON.parse(re2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'external /proc/1/cmdline must still fail closed');
  }

  // Part B (Linux & Windows): volta-only package.json edit reuses npm ci cache (when not using Volta),
  // non-volta edit invalidates, and VOLTA_HOME forces inclusion of volta; on POSIX, workspace .bin
  // symlinks (including dangling workspace .bin symlinks) are preserved across cache restore!
  const workV = await mkWork(t);
  const cdirV = await mkWork(t);
  const binV = await mkWork(t);
  const logV = join(workV, 'npm-runs.log');
  await mkdir(join(workV, '.github', 'workflows'), { recursive: true });
  await writeFile(join(workV, 'package.json'), JSON.stringify({
    name: 't210-volta', version: '1.0.0',
    volta: { node: '26.13.1' },
    dependencies: { depa: '1.0.0' },
  }, null, 2));
  await writeFile(join(workV, 'package-lock.json'), JSON.stringify({
    name: 't210-volta', version: '1.0.0', lockfileVersion: 3,
    packages: {
      '': { name: 't210-volta', version: '1.0.0', dependencies: { depa: '1.0.0' } },
      'node_modules/depa': { version: '1.0.0' },
    },
  }, null, 2));
  await writeFile(join(binV, 'npm-stub.mjs'), `
import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(${JSON.stringify(logV)}, 'RUN\\n');
fs.mkdirSync(path.join('node_modules', 'depa'), { recursive: true });
fs.writeFileSync(path.join('node_modules', 'depa', 'index.js'), 'module.exports = "depa-ok";\\n');
`);
  if (isWin) {
    await writeFile(join(binV, 'npm.cmd'), `@echo off\r\nnode "%~dp0npm-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(binV, 'npm'), `#!/bin/sh\nexec node "$(dirname "$0")/npm-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(workV, '.github', 'workflows', 't210v.yml'), `name: T210V
on: push
jobs:
  ci:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm ci
      - shell: ${SHELL}
        run: node -e "if (require('./node_modules/depa') !== 'depa-ok') process.exit(1)"
`);
  await initGitRepo(workV);
  const vEnv = { ...process.env, PATH: `${binV}${isWin ? ';' : ':'}${process.env.PATH || ''}`, VOLTA_HOME: '' };
  const rv1 = await runBr(['run', '.github/workflows/t210v.yml', '-C', workV, '--cache', '--cache-dir', cdirV, '--isolate-jobs', '--json'], { env: vEnv });
  assert.equal(rv1.code, 0, rv1.stderr + rv1.stdout);
  assert.equal((await readFile(logV, 'utf8')).trim().split('\n').length, 1);

  await writeFile(join(workV, 'package.json'), JSON.stringify({
    name: 't210-volta', version: '1.0.0',
    volta: { node: '26.14.0' },
    dependencies: { depa: '1.0.0' },
  }, null, 2));
  const rv2 = await runBr(['run', '.github/workflows/t210v.yml', '-C', workV, '--cache', '--cache-dir', cdirV, '--isolate-jobs', '--json'], { env: vEnv });
  assert.equal(rv2.code, 0, rv2.stderr + rv2.stdout);
  assert.equal((await readFile(logV, 'utf8')).trim().split('\n').length, 1, 'volta-only package.json edit must reuse npm ci cache');

  await writeFile(join(workV, 'package.json'), JSON.stringify({
    name: 't210-volta', version: '1.0.0',
    volta: { node: '26.14.0' },
    dependencies: { depa: '1.0.1' },
  }, null, 2));
  const rv3 = await runBr(['run', '.github/workflows/t210v.yml', '-C', workV, '--cache', '--cache-dir', cdirV, '--isolate-jobs', '--json'], { env: vEnv });
  assert.equal(rv3.code, 0, rv3.stderr + rv3.stdout);
  assert.equal((await readFile(logV, 'utf8')).trim().split('\n').length, 2, 'non-volta package.json edit must invalidate npm ci cache');

  if (!isWin) {
    const workW = await mkWork(t);
    const cdirW = await mkWork(t);
    const binW = await mkWork(t);
    const logW = join(workW, 'ws-runs.log');
    await mkdir(join(workW, '.github', 'workflows'), { recursive: true });
    await mkdir(join(workW, 'packages', 'app'), { recursive: true });
    await writeFile(join(workW, 'packages', 'app', 'index.js'), 'exports.v = 1;\n');
    await writeFile(join(workW, 'packages', 'app', 'cli.js'), '#!/usr/bin/env node\n', { mode: 0o755 });
    await writeFile(join(workW, 'packages', 'app', 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', bin: { app: 'dist/cli.js' } }));
    await writeFile(join(workW, 'package.json'), JSON.stringify({ name: 'ws', private: true, workspaces: ['packages/app'], volta: { node: '26.13.1' } }));
    await writeFile(join(workW, 'package-lock.json'), JSON.stringify({
      name: 'ws', lockfileVersion: 3,
      packages: {
        '': { name: 'ws', workspaces: ['packages/app'] },
        'packages/app': { name: 'app', version: '1.0.0' },
        'node_modules/app': { resolved: 'packages/app', link: true },
      },
    }));
    await writeFile(join(binW, 'ws-npm.mjs'), `
import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(${JSON.stringify(logW)}, 'RUN\\n');
fs.rmSync('node_modules', { recursive: true, force: true });
fs.mkdirSync(path.join('node_modules', '.bin'), { recursive: true });
fs.symlinkSync('../packages/app', path.join('node_modules', 'app'));
fs.symlinkSync('../app/cli.js', path.join('node_modules', '.bin', 'app'));
fs.symlinkSync('../app/dist/cli.js', path.join('node_modules', '.bin', 'app-future'));
`);
    await writeFile(join(binW, 'npm'), `#!/bin/sh\nexec node "$(dirname "$0")/ws-npm.mjs" "$@"\n`, { mode: 0o755 });
    await writeFile(join(workW, '.github', 'workflows', 't210w.yml'), `name: T210W
on: push
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - run: npm ci
      - run: |
          node -e "
            const fs = require('fs');
            if (fs.readlinkSync('node_modules/app') !== '../packages/app') process.exit(10);
            if (fs.readlinkSync('node_modules/.bin/app') !== '../app/cli.js') process.exit(11);
            if (fs.readlinkSync('node_modules/.bin/app-future') !== '../app/dist/cli.js') process.exit(12);
          "
`);
    await initGitRepo(workW);
    const wEnv = { ...process.env, PATH: `${binW}:${process.env.PATH || ''}`, VOLTA_HOME: '' };
    const rw1 = await runBr(['run', '.github/workflows/t210w.yml', '-C', workW, '--cache', '--cache-dir', cdirW, '--isolate-jobs', '--json'], { env: wEnv });
    assert.equal(rw1.code, 0, rw1.stderr + rw1.stdout);
    await writeFile(join(workW, 'package.json'), JSON.stringify({ name: 'ws', private: true, workspaces: ['packages/app'], volta: { node: '26.14.0' } }));
    const rw2 = await runBr(['run', '.github/workflows/t210w.yml', '-C', workW, '--cache', '--cache-dir', cdirW, '--isolate-jobs', '--json'], { env: wEnv });
    assert.equal(rw2.code, 0, rw2.stderr + rw2.stdout);
    assert.equal((await readFile(logW, 'utf8')).trim().split('\n').length, 1, 'workspace volta-only edit must hit cache and preserve .bin symlinks (including dangling)');
  }
});

test('212. Scoped GOCACHE, Python MYPY/RUFF/pycache/pip caches, and .NET NUGET_PACKAGES + content-verified multi-project obj/bin reuse', async (t) => {
  // Part A: Go GOCACHE coexists with GOMODCACHE, allows `go clean -testcache`, rotates on GOFLAGS, backs off on `go clean -cache` & PRs.
  const wGo = await mkWork(t);
  const cGo = await mkWork(t);
  const binGo = await mkWork(t);
  await mkdir(join(wGo, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wGo, 'go.mod'), 'module example.com/t210\n\ngo 1.24\n');
  await writeFile(join(wGo, 'main.go'), 'package main\nfunc main() {}\n');
  await writeFile(join(binGo, 'go-stub.mjs'), `
console.log('GO_ENV:GC=' + (process.env.GOCACHE || '') + '|MC=' + (process.env.GOMODCACHE || ''));
`);
  if (isWin) {
    await writeFile(join(binGo, 'go.cmd'), `@echo off\r\nnode "%~dp0go-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(binGo, 'go'), `#!/bin/sh\nexec node "$(dirname "$0")/go-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  const mkGoWf = (goflags, extraCmd, onEv = 'push') => `name: T210Go
on: ${onEv}
jobs:
  test:
    runs-on: ${RUNS_ON}
    env:
      GOPATH: \${{ github.workspace }}
      GOFLAGS: ${JSON.stringify(goflags)}
      PATH: ${JSON.stringify(binGo + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    steps:
      - shell: ${SHELL}
        run: |
          ${extraCmd}
          go test -race .
`;
  await writeFile(join(wGo, '.github', 'workflows', 'go.yml'), mkGoWf('-tags=v1', 'go clean -testcache'));
  await initGitRepo(wGo);

  const g1 = await runBr(['run', '.github/workflows/go.yml', '-C', wGo, '--cache', '--cache-dir', cGo]);
  assert.equal(g1.code, 0, g1.stderr + g1.stdout);
  const gm1 = g1.stdout.match(/GO_ENV:GC=([^|\r\n]*)\|MC=([^\r\n]*)/);
  assert.ok(gm1 && gm1[1].includes('go-build') && gm1[2].includes('go-mod'), `expected scoped GOCACHE + GOMODCACHE with go clean -testcache: ${g1.stdout}`);

  await writeFile(join(wGo, '.github', 'workflows', 'go.yml'), mkGoWf('-tags=v2', 'go clean -testcache'));
  const g2 = await runBr(['run', '.github/workflows/go.yml', '-C', wGo, '--cache', '--cache-dir', cGo]);
  assert.equal(g2.code, 0, g2.stderr + g2.stdout);
  const gm2 = g2.stdout.match(/GO_ENV:GC=([^|\r\n]*)\|MC=([^\r\n]*)/);
  assert.ok(gm2 && gm2[1].includes('go-build') && gm2[1] !== gm1[1], `GOFLAGS change must rotate GOCACHE: ${gm1[1]} vs ${gm2 && gm2[1]}`);

  await writeFile(join(wGo, '.github', 'workflows', 'go.yml'), mkGoWf('-tags=v1', 'go clean -cache'));
  const g3 = await runBr(['run', '.github/workflows/go.yml', '-C', wGo, '--cache', '--cache-dir', cGo]);
  assert.equal(g3.code, 0, g3.stderr + g3.stdout);
  const gm3 = g3.stdout.match(/GO_ENV:GC=([^|\r\n]*)\|MC=([^\r\n]*)/);
  assert.ok(gm3 && !gm3[1].includes('go-build'), `go clean -cache must disable GOCACHE injection: ${g3.stdout}`);

  await writeFile(join(wGo, '.github', 'workflows', 'go.yml'), mkGoWf('-tags=v1', 'go clean -testcache', '[push, pull_request]'));
  const gPr = await runBr(['run', '.github/workflows/go.yml', '-C', wGo, '--event', 'pull_request', '--cache', '--cache-dir', cGo]);
  assert.equal(gPr.code, 0, gPr.stderr + gPr.stdout);
  const gmPr = gPr.stdout.match(/GO_ENV:GC=([^|\r\n]*)\|MC=([^\r\n]*)/);
  assert.ok(gmPr && !gmPr[1].includes('go-build'), `PR must not inject scoped GOCACHE: ${gPr.stdout}`);

  // Part B: Python MYPY_CACHE_DIR / RUFF_CACHE_DIR / PYTHONPYCACHEPREFIX / PIP_CACHE_DIR on repo scripts, config rotation, opt-outs & PR refusal.
  const wPy = await mkWork(t);
  const cPy = await mkWork(t);
  await mkdir(join(wPy, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wPy, 'scripts'), { recursive: true });
  await writeFile(join(wPy, 'pyproject.toml'), '[project]\nname = "t210py"\nversion = "0.1.0"\n');
  await writeFile(join(wPy, 'scripts', 'check'), `#!/bin/sh\necho "PY_ENV:M=$MYPY_CACHE_DIR|R=$RUFF_CACHE_DIR|P=$PYTHONPYCACHEPREFIX|I=$PIP_CACHE_DIR"\n`, { mode: 0o755 });
  await writeFile(join(wPy, 'scripts', 'check.cmd'), `@echo off\r\necho PY_ENV:M=%MYPY_CACHE_DIR%^|R=%RUFF_CACHE_DIR%^|P=%PYTHONPYCACHEPREFIX%^|I=%PIP_CACHE_DIR%\r\n`);
  await writeFile(join(wPy, 'scripts', 'install'), `#!/bin/sh\necho "PY_INST:M=$MYPY_CACHE_DIR|R=$RUFF_CACHE_DIR|P=$PYTHONPYCACHEPREFIX|I=$PIP_CACHE_DIR"\n`, { mode: 0o755 });
  await writeFile(join(wPy, 'scripts', 'install.cmd'), `@echo off\r\necho PY_INST:M=%MYPY_CACHE_DIR%^|R=%RUFF_CACHE_DIR%^|P=%PYTHONPYCACHEPREFIX%^|I=%PIP_CACHE_DIR%\r\n`);
  await writeFile(join(wPy, '.github', 'workflows', 'py.yml'), `name: T212Py
on: [push, pull_request]
jobs:
  plain:
    runs-on: ${RUNS_ON}
    steps:
      - shell: bash
        run: echo "PLAIN:M=$MYPY_CACHE_DIR|R=$RUFF_CACHE_DIR|P=$PYTHONPYCACHEPREFIX|I=$PIP_CACHE_DIR"
  install:
    runs-on: ${RUNS_ON}
    steps:
      - shell: bash
        run: scripts/install
  check:
    runs-on: ${RUNS_ON}
    steps:
      - shell: bash
        run: scripts/check
  optout_mypy:
    runs-on: ${RUNS_ON}
    steps:
      - shell: bash
        run: echo ".mypy_cache" > /dev/null
      - shell: bash
        run: scripts/check
`);
  await initGitRepo(wPy);

  // On Linux, scripts/check is kernel-trace-eligible (yields to br_trace under default smart-cache), while scripts/install is not; use --no-smart-cache on Linux to exercise the incremental Python env caches on scripts/check directly (Windows always activates them on default --cache).
  const pyFlags = isWin ? [] : ['--no-smart-cache'];

  const pPlain = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'plain', '--cache', ...pyFlags, '--cache-dir', cPy]);
  assert.equal(pPlain.code, 0, pPlain.stderr + pPlain.stdout);
  assert.ok(pPlain.stdout.includes('PLAIN:M=|R=|P=|I='), `non-Python echo step must not receive Python cache vars: ${pPlain.stdout}`);

  if (!isWin) {
    const pInst = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'install', '--cache', '--cache-dir', cPy]);
    assert.equal(pInst.code, 0, pInst.stderr + pInst.stdout);
    const pmInst = pInst.stdout.match(/PY_INST:M=([^|\r\n]*)\|R=([^|\r\n]*)\|P=([^|\r\n]*)\|I=([^\r\n]*)/);
    assert.ok(pmInst && pmInst[4].includes('py-pip') && pmInst[3] === '', `non-traced scripts/install must inject PIP_CACHE_DIR without PYTHONPYCACHEPREFIX so pip pre-compiles site-packages bytecode: ${pInst.stdout}`);
    const pTr = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'check', '--cache', '--cache-dir', cPy]);
    assert.equal(pTr.code, 0, pTr.stderr + pTr.stdout);
    assert.ok(pTr.stdout.includes('PY_ENV:M=|R=|P=|I='), `trace-eligible scripts/check must yield to Linux br_trace under default --cache: ${pTr.stdout}`);
  }

  const p1 = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'check', '--cache', ...pyFlags, '--cache-dir', cPy]);
  assert.equal(p1.code, 0, p1.stderr + p1.stdout);
  const pm1 = p1.stdout.match(/PY_ENV:M=([^|\r\n]*)\|R=([^|\r\n]*)\|P=([^|\r\n]*)\|I=([^\r\n]*)/);
  assert.ok(pm1 && pm1[1].includes('py-mypy') && pm1[2].includes('py-ruff') && pm1[3].includes('py-pycache') && pm1[4].includes('py-pip'), `expected all 4 Python cache dirs: ${p1.stdout}`);

  await writeFile(join(wPy, 'pyproject.toml'), '[project]\nname = "t210py"\nversion = "0.2.0"\n');
  const p2 = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'check', '--cache', ...pyFlags, '--cache-dir', cPy]);
  assert.equal(p2.code, 0, p2.stderr + p2.stdout);
  const pm2 = p2.stdout.match(/PY_ENV:M=([^|\r\n]*)\|R=([^|\r\n]*)\|P=([^|\r\n]*)\|I=([^\r\n]*)/);
  assert.ok(pm2 && pm2[1].includes('py-mypy') && pm2[1] !== pm1[1], `pyproject.toml edit must rotate Python cache dirs: ${pm1[1]} vs ${pm2 && pm2[1]}`);

  const pOpt = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'optout_mypy', '--cache', ...pyFlags, '--cache-dir', cPy]);
  assert.equal(pOpt.code, 0, pOpt.stderr + pOpt.stdout);
  const pmOpt = pOpt.stdout.match(/PY_ENV:M=([^|\r\n]*)\|R=([^|\r\n]*)\|P=([^|\r\n]*)\|I=([^\r\n]*)/);
  assert.ok(pmOpt && pmOpt[1] === '' && pmOpt[2].includes('py-ruff') && pmOpt[3].includes('py-pycache'), `job referencing .mypy_cache must skip MYPY_CACHE_DIR only: ${pOpt.stdout}`);

  await writeFile(join(wPy, 'pyproject.toml'), '[tool.mypy]\ncache_dir = "/dev/null"\n');
  const pCfg = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'check', '--cache', ...pyFlags, '--cache-dir', cPy]);
  assert.equal(pCfg.code, 0, pCfg.stderr + pCfg.stdout);
  const pmCfg = pCfg.stdout.match(/PY_ENV:M=([^|\r\n]*)\|R=([^|\r\n]*)\|P=([^|\r\n]*)\|I=([^\r\n]*)/);
  assert.ok(pmCfg && pmCfg[1] === '' && pmCfg[2].includes('py-ruff'), `pyproject.toml cache_dir must disable MYPY_CACHE_DIR: ${pCfg.stdout}`);

  await writeFile(join(wPy, 'pyproject.toml'), '[project]\nname = "t210py"\nversion = "0.2.0"\n');
  const pPr = await runBr(['run', '.github/workflows/py.yml', '-C', wPy, '-j', 'check', '--event', 'pull_request', '--cache', ...pyFlags, '--cache-dir', cPy]);
  assert.equal(pPr.code, 0, pPr.stderr + pPr.stdout);
  assert.ok(pPr.stdout.includes('PY_ENV:M=|R=|P=|I='), `PR must not inject Python cache dirs: ${pPr.stdout}`);

  // Part C: .NET NUGET_PACKAGES + content-verified multi-project obj/ & bin/ reuse, backdated-edit rebuild, deletion/env/failure/PR/props fail-closed.
  const wDn = await mkWork(t);
  const cDn = await mkWork(t);
  const binDn = await mkWork(t);
  await mkdir(join(wDn, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wDn, 'src', 'Lib'), { recursive: true });
  await mkdir(join(wDn, 'src', 'App'), { recursive: true });
  await writeFile(join(wDn, 'Demo.sln'), 'Microsoft Visual Studio Solution File\n');
  await writeFile(join(wDn, 'src', 'Lib', 'Lib.csproj'), '<Project Sdk="Microsoft.NET.Sdk"></Project>\n');
  await writeFile(join(wDn, 'src', 'Lib', 'Lib.cs'), 'public class Lib { public const int V = 1; }\n');
  await writeFile(join(wDn, 'src', 'App', 'App.csproj'), '<Project Sdk="Microsoft.NET.Sdk"></Project>\n');
  await writeFile(join(wDn, 'src', 'App', 'App.cs'), 'public class App {}\n');
  await writeFile(join(wDn, 'src', 'App', 'Extra.cs'), 'public class Extra {}\n');
  await writeFile(join(binDn, 'dotnet-stub.mjs'), `
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const libSrc = join('src', 'Lib', 'Lib.cs');
const libObj = join('src', 'Lib', 'obj', 'stamp.txt');
const appBin = join('src', 'App', 'bin', 'stamp.txt');
let state = 'COLD';
if (existsSync(libObj) && existsSync(appBin)) {
  const sMt = statSync(libSrc).mtimeMs;
  const oMt = statSync(libObj).mtimeMs;
  state = sMt > oMt ? 'REBUILD' : 'WARM';
}
mkdirSync(join('src', 'Lib', 'obj'), { recursive: true });
mkdirSync(join('src', 'App', 'bin'), { recursive: true });
const txt = readFileSync(libSrc, 'utf8').trim();
if (state !== 'WARM') {
  writeFileSync(libObj, txt);
  writeFileSync(appBin, txt);
}
console.log('DN:' + state + ':' + readFileSync(libObj, 'utf8').trim() + ':NUGET=' + (process.env.NUGET_PACKAGES || ''));
if (process.env.FAIL_STEP === '1') process.exit(1);
`);
  if (isWin) {
    await writeFile(join(binDn, 'dotnet.cmd'), `@echo off\r\nnode "%~dp0dotnet-stub.mjs" %*\r\n`);
  } else {
    await writeFile(join(binDn, 'dotnet'), `#!/bin/sh\nexec node "$(dirname "$0")/dotnet-stub.mjs" "$@"\n`, { mode: 0o755 });
  }
  const mkDnWf = (cfg, failStep = '0', onEv = 'push') => `name: T210Dotnet
on: ${onEv}
jobs:
  build:
    runs-on: ${RUNS_ON}
    env:
      CONFIGURATION: ${JSON.stringify(cfg)}
      FAIL_STEP: ${JSON.stringify(failStep)}
      PATH: ${JSON.stringify(binDn + (isWin ? ';' : ':') + (process.env.PATH || ''))}
    steps:
      - shell: ${SHELL}
        run: dotnet build Demo.sln
`;
  await writeFile(join(wDn, '.github', 'workflows', 'dn.yml'), mkDnWf('Release'));
  await initGitRepo(wDn);

  const d1 = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(d1.code, 0, d1.stderr + d1.stdout);
  assert.ok(d1.stdout.includes('DN:COLD:public class Lib { public const int V = 1; }:NUGET=') && d1.stdout.includes('nuget-pkgs'), `run 1 must be cold with scoped NUGET_PACKAGES: ${d1.stdout}`);
  assert.equal(existsSync(join(wDn, 'src', 'Lib', 'obj')), false, 'isolated .NET build cache must never write into repo_root');

  const d2 = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(d2.code, 0, d2.stderr + d2.stdout);
  assert.ok(d2.stdout.includes('DN:WARM:public class Lib { public const int V = 1; }'), `run 2 must hydrate multi-project obj/bin warm: ${d2.stdout}`);

  const libCs = join(wDn, 'src', 'Lib', 'Lib.cs');
  await writeFile(libCs, 'public class Lib { public const int V = 2; }\n');
  const oldDt = new Date(Date.now() - 3600_000);
  await utimes(libCs, oldDt, oldDt);
  const d3 = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(d3.code, 0, d3.stderr + d3.stdout);
  assert.ok(d3.stdout.includes('DN:REBUILD:public class Lib { public const int V = 2; }'), `backdated edit must trigger rebuild via manifest mtime bump: ${d3.stdout}`);

  await rm(join(wDn, 'src', 'App', 'Extra.cs'));
  const d4 = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(d4.code, 0, d4.stderr + d4.stdout);
  assert.ok(d4.stdout.includes('DN:COLD:public class Lib { public const int V = 2; }'), `file deletion must discard .NET obj/bin cache: ${d4.stdout}`);

  await writeFile(join(wDn, '.github', 'workflows', 'dn.yml'), mkDnWf('Debug'));
  const d5 = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(d5.code, 0, d5.stderr + d5.stdout);
  assert.ok(d5.stdout.includes('DN:COLD:public class Lib { public const int V = 2; }'), `CONFIGURATION change must miss .NET obj/bin cache: ${d5.stdout}`);

  await writeFile(join(wDn, '.github', 'workflows', 'dn.yml'), mkDnWf('Debug', '1'));
  const dFail = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.notEqual(dFail.code, 0);
  await writeFile(join(wDn, '.github', 'workflows', 'dn.yml'), mkDnWf('Debug', '0'));
  const dAfterFail = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(dAfterFail.code, 0, dAfterFail.stderr + dAfterFail.stdout);
  assert.ok(dAfterFail.stdout.includes('DN:COLD:public class Lib { public const int V = 2; }'), `failed job must discard .NET obj/bin cache: ${dAfterFail.stdout}`);

  await writeFile(join(wDn, '.github', 'workflows', 'dn.yml'), mkDnWf('Debug', '0', '[push, pull_request]'));
  const dPr = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--event', 'pull_request', '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(dPr.code, 0, dPr.stderr + dPr.stdout);
  assert.ok(dPr.stdout.includes('DN:COLD:') && !dPr.stdout.includes('nuget-pkgs'), `PR must not hydrate .NET obj/bin or inject NUGET_PACKAGES: ${dPr.stdout}`);

  await writeFile(join(wDn, 'Directory.Build.props'), '<Project><PropertyGroup><UseArtifactsOutput>true</UseArtifactsOutput></PropertyGroup></Project>\n');
  const dProps = await runBr(['run', '.github/workflows/dn.yml', '-C', wDn, '--cache', '--isolate-jobs', '--cache-dir', cDn]);
  assert.equal(dProps.code, 0, dProps.stderr + dProps.stdout);
  assert.ok(dProps.stdout.includes('DN:COLD:'), `UseArtifactsOutput=true must disable local obj/bin cache: ${dProps.stdout}`);
});

test('213. Maven multi-module target/ cache, Gradle build cache/daemon, and SC11-safe external ccache/sccache auto-wiring', async (t) => {
  const pathSep = isWin ? ';' : ':';
  const basePath = process.env.PATH || '';
  const mkStub = async (dir, name, jsBody) => {
    const jsPath = join(dir, `${name}.stub.mjs`);
    await writeFile(jsPath, jsBody);
    if (isWin) {
      await writeFile(join(dir, `${name}.cmd`), `@echo off\r\n"${process.execPath}" "${jsPath}" %*\r\n`);
    } else {
      await writeFile(join(dir, name), `#!/bin/sh\nexec "${process.execPath}" "${jsPath}" "$@"\n`, { mode: 0o755 });
    }
  };

  // --- Part A: Maven multi-module content-verified target/ reuse ---
  const wMv = await mkWork(t);
  const cMv = await mkWork(t);
  const bMv = await mkWork(t);
  await mkdir(join(wMv, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wMv, 'mod-a', 'src', 'main', 'java'), { recursive: true });
  await mkdir(join(wMv, 'mod-b', 'src', 'main', 'java'), { recursive: true });
  const rootPomOk = [
    '<project>',
    '  <modelVersion>4.0.0</modelVersion>',
    '  <build><resources><resource><directory>src/main/resources</directory></resource></resources></build>',
    '</project>',
  ].join('\n');
  await writeFile(join(wMv, 'pom.xml'), rootPomOk + '\n');
  await writeFile(join(wMv, 'mod-a', 'pom.xml'), '<project><properties><v>1</v></properties></project>\n');
  await writeFile(join(wMv, 'mod-b', 'pom.xml'), '<project><properties><v>1</v></properties></project>\n');
  await writeFile(join(wMv, 'mod-a', 'src', 'main', 'java', 'A.java'), 'class A { int v = 1; }\n');
  await writeFile(join(wMv, 'mod-b', 'src', 'main', 'java', 'B.java'), 'class B { int v = 1; }\n');
  await writeFile(join(wMv, 'mod-b', 'src', 'main', 'java', 'Extra.java'), 'class Extra {}\n');
  await mkStub(bMv, 'mvn', `
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const aSrc = join('mod-a', 'src', 'main', 'java', 'A.java');
const bSrc = join('mod-b', 'src', 'main', 'java', 'B.java');
const aCls = join('mod-a', 'target', 'classes', 'A.class');
const bCls = join('mod-b', 'target', 'classes', 'B.class');
readFileSync('pom.xml', 'utf8');
readFileSync(join('mod-a', 'pom.xml'), 'utf8');
readFileSync(join('mod-b', 'pom.xml'), 'utf8');
readdirSync(join('mod-b', 'src', 'main', 'java'));
const body = readFileSync(aSrc, 'utf8').trim();
const bBody = readFileSync(bSrc, 'utf8').trim();
let mode = 'COLD';
if (existsSync(aCls) && existsSync(bCls)) {
  const sm = statSync(aSrc).mtimeMs;
  const cm = statSync(aCls).mtimeMs;
  mode = sm > cm ? 'REBUILD' : 'WARM';
}
mkdirSync(join('mod-a', 'target', 'classes'), { recursive: true });
mkdirSync(join('mod-b', 'target', 'classes'), { recursive: true });
writeFileSync(aCls, body);
writeFileSync(bCls, bBody);
console.log('MVN:' + mode + ':' + body);
if (process.env.FORCE_FAIL === '1') process.exit(1);
`);
  const mkMvWf = (cmd = 'mvn -X compile -B --file pom.xml', fail = '0', onEv = 'push') => `name: mv
on: ${onEv}
jobs:
  build:
    runs-on: ${RUNS_ON}
    env:
      FORCE_FAIL: ${JSON.stringify(fail)}
      PATH: ${JSON.stringify(bMv + pathSep + basePath)}
    steps:
      - shell: ${SHELL}
        run: ${cmd}
`;
  await writeFile(join(wMv, '.github', 'workflows', 'mv.yml'), mkMvWf());
  await initGitRepo(wMv);

  const m1 = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(m1.code, 0, m1.stderr + m1.stdout);
  assert.ok(m1.stdout.includes('MVN:COLD:class A { int v = 1; }'), `run 1 must be cold: ${m1.stdout}`);

  const mHit = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv, '--json']);
  assert.equal(mHit.code, 0, mHit.stderr + mHit.stdout);
  assert.equal(JSON.parse(mHit.stdout).workflows[0].jobs[0].steps[0].cached, true, `identical run 2 must hit exact-input step/trace cache: ${mHit.stdout}`);

  await writeFile(join(wMv, 'mod-b', 'src', 'main', 'java', 'B.java'), 'class B { int v = 2; }\n');
  const m2 = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(m2.code, 0, m2.stderr + m2.stdout);
  assert.ok(m2.stdout.includes('MVN:WARM:class A { int v = 1; }'), `run 2 after sibling module edit must hydrate multi-module target/ warm (allowing <resource><directory>): ${m2.stdout}`);

  const aJava = join(wMv, 'mod-a', 'src', 'main', 'java', 'A.java');
  await writeFile(aJava, 'class A { int v = 2; }\n');
  const oldDt = new Date(Date.now() - 3600_000);
  await utimes(aJava, oldDt, oldDt);
  const m3 = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(m3.code, 0, m3.stderr + m3.stdout);
  assert.ok(m3.stdout.includes('MVN:REBUILD:class A { int v = 2; }'), `backdated edit must trigger rebuild via manifest mtime bump: ${m3.stdout}`);

  await writeFile(join(wMv, 'mod-a', 'pom.xml'), '<project><properties><v>2</v></properties></project>\n');
  const mPom = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(mPom.code, 0, mPom.stderr + mPom.stdout);
  assert.ok(mPom.stdout.includes('MVN:COLD:class A { int v = 2; }'), `pom.xml change must rotate Maven cache slot: ${mPom.stdout}`);

  await rm(join(wMv, 'mod-b', 'src', 'main', 'java', 'Extra.java'));
  const mDel = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(mDel.code, 0, mDel.stderr + mDel.stdout);
  assert.ok(mDel.stdout.includes('MVN:COLD:class A { int v = 2; }'), `source deletion must discard Maven target/ cache: ${mDel.stdout}`);

  await writeFile(join(wMv, '.github', 'workflows', 'mv.yml'), mkMvWf('mvn -X compile -B --file pom.xml', '1'));
  const mFail = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.notEqual(mFail.code, 0);
  await writeFile(join(wMv, 'mod-b', 'src', 'main', 'java', 'B.java'), 'class B { int v = 3; }\n');
  await writeFile(join(wMv, '.github', 'workflows', 'mv.yml'), mkMvWf());
  const mAfterFail = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(mAfterFail.code, 0, mAfterFail.stderr + mAfterFail.stdout);
  assert.ok(mAfterFail.stdout.includes('MVN:COLD:class A { int v = 2; }'), `failed job must discard Maven target/ cache: ${mAfterFail.stdout}`);

  await writeFile(join(wMv, '.github', 'workflows', 'mv.yml'), mkMvWf('mvn clean test'));
  const mClean = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(mClean.code, 0, mClean.stderr + mClean.stdout);
  assert.ok(mClean.stdout.includes('MVN:COLD:'), `mvn clean must disable local target/ reuse: ${mClean.stdout}`);

  await writeFile(join(wMv, '.github', 'workflows', 'mv.yml'), mkMvWf('mvn -X compile -B --file pom.xml', '0', '[push, pull_request]'));
  const mPr = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--event', 'pull_request', '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(mPr.code, 0, mPr.stderr + mPr.stdout);
  assert.ok(mPr.stdout.includes('MVN:COLD:'), `PR must not hydrate Maven target/ cache: ${mPr.stdout}`);

  await writeFile(join(wMv, 'pom.xml'), '<project><build><directory>custom-out</directory></build></project>\n');
  await writeFile(join(wMv, '.github', 'workflows', 'mv.yml'), mkMvWf());
  const mCustom = await runBr(['run', '.github/workflows/mv.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv]);
  assert.equal(mCustom.code, 0, mCustom.stderr + mCustom.stdout);
  assert.ok(mCustom.stdout.includes('MVN:COLD:'), `<build><directory> override must disable Maven target/ cache: ${mCustom.stdout}`);

  // --- Part B: Gradle scoped GRADLE_USER_HOME + gradle.properties ---
  const wGr = await mkWork(t);
  const cGr = await mkWork(t);
  const bGr = await mkWork(t);
  await mkdir(join(wGr, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wGr, 'gradle', 'wrapper'), { recursive: true });
  await writeFile(join(wGr, 'gradle', 'wrapper', 'gradle-wrapper.properties'), 'distributionUrl=https://example/gradle-8.10.zip\n');
  await mkStub(bGr, 'gradle', `
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
const gh = process.env.GRADLE_USER_HOME || '';
const gp = gh && existsSync(join(gh, 'gradle.properties')) ? readFileSync(join(gh, 'gradle.properties'), 'utf8').replace(/\\r?\\n/g, ',') : '';
console.log('GR:HOME=' + gh + '|PROPS=' + gp);
`);
  const mkGrWf = (cmd = 'gradle build', onEv = 'push') => `name: gr
on: ${onEv}
jobs:
  build:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(bGr + pathSep + basePath)}
    steps:
      - shell: ${SHELL}
        run: ${cmd}
`;
  await writeFile(join(wGr, '.github', 'workflows', 'gr.yml'), mkGrWf());
  await initGitRepo(wGr);

  const g1 = await runBr(['run', '.github/workflows/gr.yml', '-C', wGr, '--cache', '--cache-dir', cGr]);
  assert.equal(g1.code, 0, g1.stderr + g1.stdout);
  const gm1 = g1.stdout.match(/GR:HOME=([^|\r\n]+)\|PROPS=([^\r\n]*)/);
  assert.ok(gm1 && gm1[1].includes('gradle-home'), `push must inject scoped GRADLE_USER_HOME: ${g1.stdout}`);
  assert.ok(gm1[2].includes('org.gradle.caching=true') && gm1[2].includes('org.gradle.daemon=true'), `gradle.properties must enable caching+daemon: ${g1.stdout}`);

  await writeFile(join(wGr, 'gradle', 'wrapper', 'gradle-wrapper.properties'), 'distributionUrl=https://example/gradle-8.11.zip\n');
  const g2 = await runBr(['run', '.github/workflows/gr.yml', '-C', wGr, '--cache', '--cache-dir', cGr]);
  assert.equal(g2.code, 0, g2.stderr + g2.stdout);
  const gm2 = g2.stdout.match(/GR:HOME=([^|\r\n]+)\|/);
  assert.ok(gm2 && gm2[1] !== gm1[1], `gradle-wrapper.properties change must rotate GRADLE_USER_HOME: ${g2.stdout}`);

  await writeFile(join(wGr, 'gradle.properties'), 'org.gradle.caching=false\n');
  const g3 = await runBr(['run', '.github/workflows/gr.yml', '-C', wGr, '--cache', '--cache-dir', cGr]);
  assert.equal(g3.code, 0, g3.stderr + g3.stdout);
  const gm3 = g3.stdout.match(/GR:HOME=([^|\r\n]+)\|PROPS=([^\r\n]*)/);
  assert.ok(gm3 && !gm3[2].includes('org.gradle.caching=true') && gm3[2].includes('org.gradle.daemon=true'), `must not override project org.gradle.caching=false: ${g3.stdout}`);

  await writeFile(join(wGr, '.github', 'workflows', 'gr.yml'), mkGrWf('gradle build', '[push, pull_request]'));
  const gPr = await runBr(['run', '.github/workflows/gr.yml', '-C', wGr, '--event', 'pull_request', '--cache', '--cache-dir', cGr]);
  assert.equal(gPr.code, 0, gPr.stderr + gPr.stdout);
  assert.ok(gPr.stdout.includes('GR:HOME=|'), `PR must not inject GRADLE_USER_HOME: ${gPr.stdout}`);

  // --- Part C: External-only sccache (Rust) & ccache (C/C++) with SC11 repo-local rejection ---
  const wCc = await mkWork(t);
  const cCc = await mkWork(t);
  const bExt = await mkWork(t);
  await mkdir(join(wCc, '.github', 'workflows'), { recursive: true });
  await mkStub(bExt, 'sccache', `console.log('SCCACHE_STUB');`);
  await mkStub(bExt, 'cargo', `console.log('SC:WRAP=' + (process.env.RUSTC_WRAPPER||'') + '|DIR=' + (process.env.SCCACHE_DIR||''));`);
  await mkStub(bExt, 'ccache', `console.log('CC_WRAP:ARGV0=' + process.argv[0] + '|DIR=' + (process.env.CCACHE_DIR||'') + '|NH=' + (process.env.CCACHE_NOHASHDIR||''));`);
  await mkStub(bExt, 'cmake', `console.log('CM:DIR=' + (process.env.CCACHE_DIR||'') + '|NH=' + (process.env.CCACHE_NOHASHDIR||'') + '|BD=' + (process.env.CCACHE_BASEDIR||'') + '|CL=' + (process.env.CMAKE_C_COMPILER_LAUNCHER||'') + '|CXL=' + (process.env.CMAKE_CXX_COMPILER_LAUNCHER||''));`);
  if (!isWin) {
    await mkStub(bExt, 'gcc', `console.log('RAW_GCC');`);
  }
  await mkdir(join(wCc, 'evilbin'), { recursive: true });
  await mkStub(join(wCc, 'evilbin'), 'sccache', `console.log('EVIL_SCCACHE');`);
  await mkStub(join(wCc, 'evilbin'), 'ccache', `console.log('EVIL_CCACHE');`);
  await initGitRepo(wCc);

  const mkCcWf = (cmd, extraEnv = '', onEv = 'push', pathPfx = '') => `name: cc
on: ${onEv}
jobs:
  build:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(pathPfx + bExt + pathSep + basePath)}${extraEnv ? '\n' + extraEnv : ''}
    steps:
      - shell: ${SHELL}
        run: ${cmd}
`;

  await writeFile(join(wCc, '.github', 'workflows', 'sc.yml'), mkCcWf('cargo build'));
  const sc1 = await runBr(['run', '.github/workflows/sc.yml', '-C', wCc, '--cache', '--cache-dir', cCc]);
  assert.equal(sc1.code, 0, sc1.stderr + sc1.stdout);
  assert.ok(sc1.stdout.includes('SC:WRAP=') && sc1.stdout.includes('sccache') && sc1.stdout.includes('|DIR=') && sc1.stdout.includes('tool-caches'), `push cargo must wire external sccache: ${sc1.stdout}`);

  await writeFile(join(wCc, '.github', 'workflows', 'sc.yml'), mkCcWf('cargo build', '', '[push, pull_request]'));
  const scPr = await runBr(['run', '.github/workflows/sc.yml', '-C', wCc, '--event', 'pull_request', '--cache', '--cache-dir', cCc]);
  assert.equal(scPr.code, 0, scPr.stderr + scPr.stdout);
  assert.ok(scPr.stdout.includes('SC:WRAP=|DIR='), `PR must not wire sccache: ${scPr.stdout}`);

  // SC11: repo-local sccache shadowing PATH must fail closed!
  await writeFile(join(wCc, '.github', 'workflows', 'sc-evil.yml'), mkCcWf('cargo build', '', 'push', join(wCc, 'evilbin') + pathSep));
  const scEvil = await runBr(['run', '.github/workflows/sc-evil.yml', '-C', wCc, '--cache', '--cache-dir', cCc]);
  assert.equal(scEvil.code, 0, scEvil.stderr + scEvil.stdout);
  assert.ok(scEvil.stdout.includes('SC:WRAP=|DIR='), `SC11: repo-local sccache must fail closed: ${scEvil.stdout}`);

  await writeFile(join(wCc, '.github', 'workflows', 'cm.yml'), mkCcWf('cmake -S . -B build'));
  const cm1 = await runBr(['run', '.github/workflows/cm.yml', '-C', wCc, '--cache', '--cache-dir', cCc]);
  assert.equal(cm1.code, 0, cm1.stderr + cm1.stdout);
  assert.ok(cm1.stdout.includes('CM:DIR=') && cm1.stdout.includes('ccache') && cm1.stdout.includes('|NH=1|BD=') && cm1.stdout.includes('|CL=') && cm1.stdout.includes('|CXL='), `cmake push must wire external ccache: ${cm1.stdout}`);

  if (!isWin) {
    await writeFile(join(wCc, '.github', 'workflows', 'gcc.yml'), mkCcWf('gcc -c a.c'));
    const gc1 = await runBr(['run', '.github/workflows/gcc.yml', '-C', wCc, '--cache', '--cache-dir', cCc]);
    assert.equal(gc1.code, 0, gc1.stderr + gc1.stdout);
    assert.ok(gc1.stdout.includes('CC_WRAP:') && gc1.stdout.includes('NH=1'), `POSIX gcc push must invoke ccache masquerade symlink: ${gc1.stdout}`);
  }

  await writeFile(join(wCc, '.github', 'workflows', 'cm-cc.yml'), mkCcWf('cmake -S . -B build', '      CC: clang'));
  const cmOpt = await runBr(['run', '.github/workflows/cm-cc.yml', '-C', wCc, '--cache', '--cache-dir', cCc]);
  assert.equal(cmOpt.code, 0, cmOpt.stderr + cmOpt.stdout);
  assert.ok(cmOpt.stdout.includes('CM:DIR=|NH=|BD=|CL=|CXL='), `explicit CC must opt out of ccache auto-wiring: ${cmOpt.stdout}`);

  await writeFile(join(wCc, '.github', 'workflows', 'cm-evil.yml'), mkCcWf('cmake -S . -B build', '', 'push', join(wCc, 'evilbin') + pathSep));
  const cmEvil = await runBr(['run', '.github/workflows/cm-evil.yml', '-C', wCc, '--cache', '--cache-dir', cCc]);
  assert.equal(cmEvil.code, 0, cmEvil.stderr + cmEvil.stdout);
  assert.ok(cmEvil.stdout.includes('CM:DIR=|NH=|BD=|CL=|CXL='), `SC11: repo-local ccache must fail closed: ${cmEvil.stdout}`);
});

test('214. node --test npm/pnpm/yarn script unwrapping, single-file cache with byte-identical log replay, and JSONC extends tsc --incremental', async (t) => {
  // --- Part A: node --test npm/pnpm/yarn run <script>, --enable-source-maps, single-file cache + exact log replay ---
  const wNt = await mkWork(t);
  const cNt = await mkWork(t);
  await mkdir(join(wNt, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wNt, 'test', 'unit'), { recursive: true });
  await writeFile(join(wNt, 'package.json'), JSON.stringify({
    name: 't213-nt',
    version: '1.0.0',
    type: 'module',
    scripts: {
      'test:unit': 'node --test --enable-source-maps test/unit/*.test.js',
      'test:specs': 'node --test test/specs.test.js',
    },
  }));
  await writeFile(join(wNt, 'lib.js'), 'export const VAL = 42;\n');
  await writeFile(join(wNt, 'other.js'), 'export const OTHER = 7;\n');
  await writeFile(join(wNt, 'test', 'unit', 'a.test.js'),
    "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { VAL } from '../../lib.js'; test('unit-a', () => { console.log('UNIT_A_EXACT_OUT:' + process.env.npm_lifecycle_event); assert.equal(VAL, 42); });\n");
  await writeFile(join(wNt, 'test', 'unit', 'b.test.js'),
    "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { OTHER } from '../../other.js'; test('unit-b', () => { console.log('UNIT_B_EXACT_OUT'); assert.equal(OTHER, 7); });\n");
  await writeFile(join(wNt, 'test', 'specs.test.js'),
    "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { VAL } from '../lib.js'; test('spec-single', () => { console.log('SPEC_SINGLE_EXACT_OUT:' + process.env.npm_lifecycle_event); assert.equal(VAL, 42); });\n");
  await initGitRepo(wNt);

  const ntWf = `name: T213Nt
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run test:unit
      - shell: ${SHELL}
        run: npm run test:specs
      - shell: ${SHELL}
        run: pnpm run test:specs
`;
  await writeFile(join(wNt, '.github', 'workflows', 'nt.yml'), ntWf);
  const ntDirectWf = `name: T213NtDirect
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node --test --enable-source-maps test/unit/*.test.js
`;
  await writeFile(join(wNt, '.github', 'workflows', 'nt-direct.yml'), ntDirectWf);

  // On Linux, --no-smart-cache exercises the node-test-v3 script-unwrapping & single-file replay path (default smart-cache yields those to kernel br_trace); on Windows it activates with default --cache.
  const ntFlags = isWin ? [] : ['--no-smart-cache'];
  const n1 = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', ...ntFlags, '--cache-dir', cNt]);
  assert.equal(n1.code, 0, n1.stderr + n1.stdout);
  assert.match(n1.stdout, /0\/2 test files cached, ran 2 affected/);
  assert.match(n1.stdout, /0\/1 test files cached, ran 1 affected/);
  assert.ok(n1.stdout.includes('SPEC_SINGLE_EXACT_OUT:test:specs'), `single-file npm run test:specs must set exact npm_lifecycle_event: ${n1.stdout}`);

  // Direct multi-file `node --test` also replays exact stdout on default --cache on both OSes.
  const cNtDir = await mkWork(t);
  const nd1 = await runBr(['run', '.github/workflows/nt-direct.yml', '-C', wNt, '--cache', '--cache-dir', cNtDir]);
  assert.equal(nd1.code, 0, nd1.stderr + nd1.stdout);
  assert.match(nd1.stdout, /0\/2 test files cached, ran 2 affected/);

  // Edit ONLY other.js (unrelated to a.test.js and specs.test.js) -> a.test.js & single-file specs.test.js MUST hit cache and replay exact stdout!
  await writeFile(join(wNt, 'other.js'), '// touched\nexport const OTHER = 7;\n');
  const n2 = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', ...ntFlags, '--cache-dir', cNt]);
  assert.equal(n2.code, 0, n2.stderr + n2.stdout);
  assert.match(n2.stdout, /1\/2 test files cached, ran 1 affected/, `a.test.js must hit per-file cache: ${n2.stdout}`);
  assert.match(n2.stdout, /1\/1 test files cached, ran 0 affected/, `single-file test:specs must hit cache: ${n2.stdout}`);
  assert.ok(n2.stdout.includes('UNIT_A_EXACT_OUT:test:unit'), `cached multi-file test must replay stdout byte-identically: ${n2.stdout}`);
  assert.ok(n2.stdout.includes('SPEC_SINGLE_EXACT_OUT:test:specs'), `cached single-file test must replay stdout byte-identically: ${n2.stdout}`);

  const nd2 = await runBr(['run', '.github/workflows/nt-direct.yml', '-C', wNt, '--cache', '--cache-dir', cNtDir]);
  assert.equal(nd2.code, 0, nd2.stderr + nd2.stdout);
  assert.match(nd2.stdout, /1\/2 test files cached, ran 1 affected/, `direct multi-file a.test.js must hit cache: ${nd2.stdout}`);
  assert.ok(nd2.stdout.includes('UNIT_A_EXACT_OUT:'), `direct multi-file cache hit must replay exact stdout: ${nd2.stdout}`);

  if (!isWin) {
    // On Linux with default smart-cache, single-file `node --test` (small/hooked) yields to kernel br_trace instead of hijacking it.
    const cTr = await mkWork(t);
    const ntOneWf = `name: T213NtOneTr
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node --test test/specs.test.js
`;
    await writeFile(join(wNt, '.github', 'workflows', 'nt-one.yml'), ntOneWf);
    const tr1 = await runBr(['run', '.github/workflows/nt-one.yml', '-C', wNt, '--cache', '--cache-dir', cTr]);
    assert.equal(tr1.code, 0, tr1.stderr + tr1.stdout);
    assert.ok(!tr1.stdout.includes('[bloodrun test-cache]'), `small single-file node --test must yield to Linux br_trace: ${tr1.stdout}`);
  }

  // Break lib.js -> specs.test.js and a.test.js MUST invalidate and FAIL!
  await writeFile(join(wNt, 'lib.js'), 'export const VAL = 999;\n');
  const n3 = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', ...ntFlags, '--cache-dir', cNt]);
  assert.notEqual(n3.code, 0, `breaking lib.js must miss cache and fail: ${n3.stdout}`);

  // --- Part B: JSONC tsconfig extends chain + bare tsc + base edit invalidation + SC11 plugins rejection ---
  const wTs = await mkWork(t);
  const cTs = await mkWork(t);
  await mkdir(join(wTs, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wTs, 'node_modules', '.bin'), { recursive: true });
  await writeFile(join(wTs, 'package.json'), JSON.stringify({
    name: 't213-ts',
    version: '1.0.0',
    scripts: {
      'type:ts': 'tsc -p tsconfig.ts.json',
      'type:bare': 'tsc',
    },
  }));
  const tscJs = join(wTs, 'tsc-stub.mjs');
  await writeFile(tscJs, `
import { existsSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const idx = args.indexOf('--tsBuildInfoFile');
const tb = idx >= 0 ? args[idx + 1] : '';
const reused = tb && existsSync(tb) ? 'REUSED' : 'COLD';
if (tb) writeFileSync(tb, 'v1');
console.log('TSC:' + reused + '|ARGS=' + args.join(' '));
`);
  if (isWin) {
    await writeFile(join(wTs, 'node_modules', '.bin', 'tsc.cmd'), `@echo off\r\n"${process.execPath}" "${tscJs}" %*\r\n`);
  } else {
    await writeFile(join(wTs, 'node_modules', '.bin', 'tsc'), `#!/bin/sh\nexec "${process.execPath}" "${tscJs}" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(wTs, 'tsconfig.json'), `{
  /* JSONC comment + trailing comma */
  "compilerOptions": {
    "strict": true,
    "noEmit": true, // inline comment
  },
}\n`);
  await writeFile(join(wTs, 'tsconfig.ts.json'), `{
  "extends": "./tsconfig.json",
  "compilerOptions": {
    "noImplicitAny": true,
  },
}\n`);
  await writeFile(join(wTs, 'index.ts'), 'export const x: number = 1;\n');
  await writeFile(join(wTs, '.gitignore'), 'node_modules/\n');
  await initGitRepo(wTs);

  const tsWf = `name: T213Ts
on: push
jobs:
  tc:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run type:ts
      - shell: ${SHELL}
        run: pnpm run type:bare
`;
  await writeFile(join(wTs, '.github', 'workflows', 'ts.yml'), tsWf);

  const t1 = await runBr(['run', '.github/workflows/ts.yml', '-C', wTs, '--cache', '--cache-dir', cTs]);
  assert.equal(t1.code, 0, t1.stderr + t1.stdout);
  assert.match(t1.stdout, /TSC:COLD\|ARGS=--incremental --tsBuildInfoFile \.bloodrun\.[0-9a-f]+\.tsbuildinfo -p tsconfig\.ts\.json/);
  assert.match(t1.stdout, /TSC:COLD\|ARGS=--incremental --tsBuildInfoFile \.bloodrun\.[0-9a-f]+\.tsbuildinfo/);

  // Edit index.ts -> step cache misses, BOTH `tsc -p tsconfig.ts.json` and bare `tsc` reuse persisted .tsbuildinfo!
  await writeFile(join(wTs, 'index.ts'), 'export const x: number = 2;\n');
  const t2 = await runBr(['run', '.github/workflows/ts.yml', '-C', wTs, '--cache', '--cache-dir', cTs]);
  assert.equal(t2.code, 0, t2.stderr + t2.stdout);
  const reusedMatches = t2.stdout.match(/TSC:REUSED\|ARGS=--incremental/g) || [];
  assert.equal(reusedMatches.length, 2, `both extends and bare tsc must reuse .tsbuildinfo: ${t2.stdout}`);

  // Edit base tsconfig.json -> extends chain hash MUST rotate .tsbuildinfo (COLD)!
  await writeFile(join(wTs, 'tsconfig.json'), `{
  "compilerOptions": {
    "strict": false,
    "noEmit": true,
  },
}\n`);
  const t3 = await runBr(['run', '.github/workflows/ts.yml', '-C', wTs, '--cache', '--cache-dir', cTs]);
  assert.equal(t3.code, 0, t3.stderr + t3.stdout);
  const coldMatches = t3.stdout.match(/TSC:COLD\|ARGS=--incremental/g) || [];
  assert.equal(coldMatches.length, 2, `editing base tsconfig.json must invalidate extended .tsbuildinfo: ${t3.stdout}`);

  // SC11: compilerOptions.plugins must disable tsc accelerator!
  await writeFile(join(wTs, '.github', 'workflows', 'ts-plug.yml'), `name: T213TsPlug
on: push
jobs:
  tc:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run type:ts
      - shell: ${SHELL}
        run: npm run type:bare
`);
  await writeFile(join(wTs, 'tsconfig.json'), `{
  "compilerOptions": {
    "noEmit": true,
    "plugins": [{ "name": "evil-plugin" }]
  }
}\n`);
  const tPlug = await runBr(['run', '.github/workflows/ts-plug.yml', '-C', wTs, '--cache', '--cache-dir', cTs]);
  assert.equal(tPlug.code, 0, tPlug.stderr + tPlug.stdout);
  assert.ok(!tPlug.stdout.includes('--tsBuildInfoFile'), `SC11: tsconfig plugins must bypass tsc accelerator: ${tPlug.stdout}`);
});

test('215. Lever 3e: setup-nub which memoization, pnpm/nub multi-importer workspace node_modules + pnpm/setup warm cache, and br_trace fchown/flistxattr/nub', async (t) => {
  const pathSep = isWin ? ';' : ':';
  const basePath = process.env.PATH || '';
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';

  // --- Part A (Windows + Linux): setup-nub `nub node which` memoization + .nvmrc & deleted-binary invalidation ---
  const wNb = await mkWork(t);
  const cNb = await mkWork(t);
  const fakeNodes = await mkWork(t);
  const whichCntFile = join(fakeNodes, 'which.count');
  await writeFile(whichCntFile, '0');
  const node22Dir = join(fakeNodes, 'node', '22.0.0', 'bin');
  const node24Dir = join(fakeNodes, 'node', '24.1.0', 'bin');
  await mkdir(node22Dir, { recursive: true });
  await mkdir(node24Dir, { recursive: true });
  const nodeExeNm = isWin ? 'node.exe' : 'node';
  await writeFile(join(node22Dir, nodeExeNm), 'stub22\n', { mode: 0o755 });
  await writeFile(join(node24Dir, nodeExeNm), 'stub24\n', { mode: 0o755 });

  const nubDest = join(cNb, 'tool-caches', 'nub', `0.11.6-${arch}`);
  const nubBinDir = isWin ? nubDest : join(nubDest, 'bin');
  await mkdir(nubBinDir, { recursive: true });
  if (!isWin) {
    for (const d of [join(cNb, 'tool-caches'), join(cNb, 'tool-caches', 'nub'), nubDest, nubBinDir]) {
      await chmod(d, 0o755);
    }
  }
  const nubJs = join(nubDest, 'nub-stub.mjs');
  await writeFile(nubJs, `
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const args = process.argv.slice(2);
if (args[0] === '--version') { console.log('v0.11.6'); process.exit(0); }
if (args[0] === 'node' && args[1] === 'which') {
  const cf = ${JSON.stringify(whichCntFile)};
  const n = parseInt(readFileSync(cf, 'utf8').trim() || '0', 10) + 1;
  writeFileSync(cf, String(n));
  const ver = existsSync('.nvmrc') ? readFileSync('.nvmrc', 'utf8').trim() : '22.0.0';
  const dir = ver.startsWith('24') ? ${JSON.stringify(node24Dir)} : ${JSON.stringify(node22Dir)};
  console.log(join(dir, ${JSON.stringify(nodeExeNm)}));
  process.exit(0);
}
if (args[0] === 'node' && args[1] === 'install') { process.exit(0); }
process.exit(0);
`);
  if (isWin) {
    await writeFile(join(nubBinDir, 'nub.cmd'), `@echo off\r\n"${process.execPath}" "${nubJs}" %*\r\n`);
  } else {
    await writeFile(join(nubBinDir, 'nub'), `#!/bin/sh\nexec "${process.execPath}" "${nubJs}" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(nubDest, '.bloodrun-nub-ready'), '1');

  await mkdir(join(wNb, '.github', 'workflows'), { recursive: true });
  await writeFile(join(wNb, '.nvmrc'), '22.0.0\n');
  await writeFile(join(wNb, 'package.json'), JSON.stringify({ name: 't215-nb', version: '1.0.0' }));
  await writeFile(join(wNb, '.github', 'workflows', 'nb.yml'), `name: T215Nb
on: push
jobs:
  lint:
    runs-on: ${RUNS_ON}
    outputs:
      nodev: \${{ steps.sn.outputs.node-version }}
    steps:
      - id: sn
        uses: nubjs/setup-nub@47e5e7393d50f4e9544ddaf756aa277972afba2d
        with:
          nub-version: "0.11.6"
      - shell: ${SHELL}
        run: echo "NUB_OUT=\${{ steps.sn.outputs.node-version }}"
`);
  await initGitRepo(wNb);

  const nb1 = await runBr(['run', '.github/workflows/nb.yml', '-C', wNb, '--cache', '--cache-dir', cNb, '--json']);
  assert.equal(nb1.code, 0, nb1.stderr + nb1.stdout);
  assert.equal(JSON.parse(nb1.stdout).workflows[0].jobs[0].outputs.nodev, '22.0.0', `run 1 must resolve node 22.0.0: ${nb1.stdout}`);
  assert.equal((await readFile(whichCntFile, 'utf8')).trim(), '1', 'run 1 must invoke nub node which once');

  const nb2 = await runBr(['run', '.github/workflows/nb.yml', '-C', wNb, '--cache', '--cache-dir', cNb, '--json']);
  assert.equal(nb2.code, 0, nb2.stderr + nb2.stdout);
  assert.equal(JSON.parse(nb2.stdout).workflows[0].jobs[0].outputs.nodev, '22.0.0', `run 2 must return memoized node 22.0.0: ${nb2.stdout}`);
  assert.equal((await readFile(whichCntFile, 'utf8')).trim(), '1', 'run 2 with unchanged .nvmrc must hit memo without spawning nub node which');

  await writeFile(join(wNb, '.nvmrc'), '24.1.0\n');
  const nb3 = await runBr(['run', '.github/workflows/nb.yml', '-C', wNb, '--cache', '--cache-dir', cNb, '--json']);
  assert.equal(nb3.code, 0, nb3.stderr + nb3.stdout);
  assert.equal(JSON.parse(nb3.stdout).workflows[0].jobs[0].outputs.nodev, '24.1.0', `changing .nvmrc must invalidate memo and resolve 24.1.0: ${nb3.stdout}`);
  assert.equal((await readFile(whichCntFile, 'utf8')).trim(), '2', 'changing .nvmrc must re-invoke nub node which');

  await rm(join(node24Dir, nodeExeNm));
  const nb4 = await runBr(['run', '.github/workflows/nb.yml', '-C', wNb, '--cache', '--cache-dir', cNb, '--json']);
  assert.equal(nb4.code, 0, nb4.stderr + nb4.stdout);
  assert.equal((await readFile(whichCntFile, 'utf8')).trim(), '3', 'deleted cached node binary must invalidate which memo');

  if (isWin) return;

  // --- Part B (POSIX): Multi-importer pnpm workspace node_modules cache preserving pre-existing fixture node_modules ---
  const wPw = await mkWork(t);
  const cPw = await mkWork(t);
  const bPw = await mkWork(t);
  const pwCntFile = join(bPw, 'pnpm.count');
  await writeFile(pwCntFile, '0');
  const pwJs = join(bPw, 'pnpm-stub.mjs');
  await writeFile(pwJs, `
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const cf = ${JSON.stringify(pwCntFile)};
const n = parseInt(readFileSync(cf, 'utf8').trim() || '0', 10) + 1;
writeFileSync(cf, String(n));
mkdirSync(join('node_modules', '.pnpm', 'dep'), { recursive: true });
mkdirSync(join('node_modules', '.bin'), { recursive: true });
mkdirSync(join('packages', 'a', 'node_modules'), { recursive: true });
writeFileSync(join('node_modules', '.pnpm', 'dep', 'index.js'), 'export const X = 1;\\n');
symlinkSync('../../../node_modules/.pnpm/dep', join('packages', 'a', 'node_modules', 'dep'));
symlinkSync('../packages/a/dist/cli.js', join('node_modules', '.bin', 'a-cli'));
if (process.env.MUTATE_OUTSIDE === '1') {
  mkdirSync(join('.husky', '_'), { recursive: true });
  writeFileSync(join('.husky', '_', 'hook'), 'mutated\\n');
}
if (process.env.ESCAPE_LINK === '1') {
  symlinkSync('/etc/passwd', join('node_modules', 'escape-link'));
}
console.log('PNPM_STUB_RUN:' + n);
`);
  await writeFile(join(bPw, 'pnpm'), `#!/bin/sh\nexec "${process.execPath}" "${pwJs}" "$@"\n`, { mode: 0o755 });

  await mkdir(join(wPw, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wPw, 'packages', 'a'), { recursive: true });
  await mkdir(join(wPw, 'patches'), { recursive: true });
  await mkdir(join(wPw, 'fixtures', 'demo', 'node_modules'), { recursive: true });
  await writeFile(join(wPw, 'package.json'), JSON.stringify({ name: 'root-ws', private: true }));
  await writeFile(join(wPw, 'packages', 'a', 'package.json'), JSON.stringify({ name: '@ws/a', version: '1.0.0' }));
  await writeFile(join(wPw, 'pnpm-workspace.yaml'), 'packages:\n  - packages/*\n');
  await writeFile(join(wPw, 'pnpm-lock.yaml'), 'lockfileVersion: "9.0"\nimporters:\n  .:\n    dependencies: {}\n');
  await writeFile(join(wPw, 'patches', 'dep@1.0.0.patch'), 'diff --git a/x b/x\n');
  await writeFile(join(wPw, 'fixtures', 'demo', 'node_modules', 'tracked.txt'), 'fixture-v1\n');
  await writeFile(join(wPw, 'README.md'), 'doc-v1\n');
  const mkPwWf = (extraEnv = '') => `name: T215Pw
on: push
jobs:
  ws:
    runs-on: ${RUNS_ON}
    outputs:
      fix: \${{ steps.chk.outputs.fix }}
    env:
      PATH: ${JSON.stringify(bPw + pathSep + basePath)}${extraEnv ? '\n' + extraEnv : ''}
    steps:
      - shell: bash
        run: pnpm install --frozen-lockfile
      - id: chk
        shell: bash
        run: |
          test -f packages/a/node_modules/dep/index.js
          test -L node_modules/.bin/a-cli
          echo "fix=$(cat fixtures/demo/node_modules/tracked.txt)" >> "$GITHUB_OUTPUT"
`;
  await writeFile(join(wPw, '.github', 'workflows', 'pw.yml'), mkPwWf());
  await initGitRepo(wPw);

  const pw1 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPw, '--json']);
  assert.equal(pw1.code, 0, pw1.stderr + pw1.stdout);
  const pw1j = JSON.parse(pw1.stdout).workflows[0].jobs[0];
  assert.equal(pw1j.steps[0].cached, false, 'run 1 must execute pnpm install');
  assert.equal(pw1j.outputs.fix, 'fixture-v1');
  assert.equal((await readFile(pwCntFile, 'utf8')).trim(), '1');

  // Edit unrelated README.md AND tracked fixture node_modules -> workspace cache MUST HIT and MUST preserve fixture v2!
  await writeFile(join(wPw, 'README.md'), 'doc-v2\n');
  await writeFile(join(wPw, 'fixtures', 'demo', 'node_modules', 'tracked.txt'), 'fixture-v2\n');
  const pw2 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPw, '--json']);
  assert.equal(pw2.code, 0, pw2.stderr + pw2.stdout);
  const pw2j = JSON.parse(pw2.stdout).workflows[0].jobs[0];
  assert.equal(pw2j.steps[0].cached, true, 'run 2 must hit multi-importer pnpm workspace node_modules cache');
  assert.equal((await readFile(pwCntFile, 'utf8')).trim(), '1', 'cached hit must not spawn pnpm');
  assert.equal(pw2j.outputs.fix, 'fixture-v2', 'workspace restore must never overwrite tracked fixture node_modules');

  // Edit nested package.json -> MUST INVALIDATE!
  await writeFile(join(wPw, 'packages', 'a', 'package.json'), JSON.stringify({ name: '@ws/a', version: '1.0.1' }));
  const pw3 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPw, '--json']);
  assert.equal(pw3.code, 0, pw3.stderr + pw3.stdout);
  assert.equal(JSON.parse(pw3.stdout).workflows[0].jobs[0].steps[0].cached, false, 'nested package.json edit must invalidate pnpm workspace cache');
  assert.equal((await readFile(pwCntFile, 'utf8')).trim(), '2');

  // Edit patches/*.patch -> MUST INVALIDATE!
  await writeFile(join(wPw, 'patches', 'dep@1.0.0.patch'), 'diff --git a/x b/x\n+patched\n');
  const pw4 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPw, '--json']);
  assert.equal(pw4.code, 0, pw4.stderr + pw4.stdout);
  assert.equal(JSON.parse(pw4.stdout).workflows[0].jobs[0].steps[0].cached, false, 'patches/ edit must invalidate pnpm workspace cache');
  assert.equal((await readFile(pwCntFile, 'utf8')).trim(), '3');

  // Edit pnpm-lock.yaml -> MUST INVALIDATE!
  await writeFile(join(wPw, 'pnpm-lock.yaml'), 'lockfileVersion: "9.0"\nimporters:\n  .:\n    dependencies:\n      foo: 1.0.0\n');
  const pw5 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPw, '--json']);
  assert.equal(pw5.code, 0, pw5.stderr + pw5.stdout);
  assert.equal(JSON.parse(pw5.stdout).workflows[0].jobs[0].steps[0].cached, false, 'pnpm-lock.yaml edit must invalidate pnpm workspace cache');
  assert.equal((await readFile(pwCntFile, 'utf8')).trim(), '4');

  // Postinstall mutating a file outside node_modules -> MUST REFUSE to cache (soundness)!
  const cPwMut = await mkWork(t);
  await writeFile(join(wPw, '.github', 'workflows', 'pw.yml'), mkPwWf('      MUTATE_OUTSIDE: "1"'));
  const pwMut1 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPwMut, '--json']);
  assert.equal(pwMut1.code, 0, pwMut1.stderr + pwMut1.stdout);
  const pwMut2 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPwMut, '--json']);
  assert.equal(pwMut2.code, 0, pwMut2.stderr + pwMut2.stdout);
  assert.equal(JSON.parse(pwMut2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'install step mutating non-node_modules files must refuse to cache');

  // Escaping symlink inside node_modules -> MUST REFUSE to cache (confinement)!
  const cPwEsc = await mkWork(t);
  await writeFile(join(wPw, '.github', 'workflows', 'pw.yml'), mkPwWf('      ESCAPE_LINK: "1"'));
  const pwEsc1 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPwEsc, '--json']);
  assert.equal(pwEsc1.code, 0, pwEsc1.stderr + pwEsc1.stdout);
  const pwEsc2 = await runBr(['run', '.github/workflows/pw.yml', '-C', wPw, '--cache', '--isolate-jobs', '--cache-dir', cPwEsc, '--json']);
  assert.equal(pwEsc2.code, 0, pwEsc2.stderr + pwEsc2.stdout);
  assert.equal(JSON.parse(pwEsc2.stdout).workflows[0].jobs[0].steps[0].cached, false, 'escaping symlink inside node_modules must refuse to cache');

  // --- Part C (POSIX): Warm-cached pnpm/setup fast-path + .node-version & binary-tamper invalidation ---
  const wPs = await mkWork(t);
  const cPs = await mkWork(t);
  const fakePnpmHome = await mkWork(t);
  const fakePnpmDist = join(fakePnpmHome, 'dist-real');
  await mkdir(fakePnpmDist, { recursive: true });
  await writeFile(join(fakePnpmHome, 'pnpm'), '#!/bin/sh\necho "FAKE_PNPM_V12"\n', { mode: 0o755 });
  await symlink(fakePnpmDist, join(fakePnpmHome, 'dist'));

  const psSha = '731dfb6463bbd11c11fd0ee11fe00ed0e36d48a1';
  const psKeyHex = createHash('sha256').update(`pnpm/setup@${psSha}`).digest('hex');
  const psGen = join(cPs, 'actions', psKeyHex, 'gen1');
  await mkdir(join(psGen, 'dist'), { recursive: true });
  await writeFile(join(cPs, 'actions', psKeyHex, 'CURRENT'), 'gen1');
  await writeFile(join(psGen, '.bloodrun-ready'), '1');
  await writeFile(join(psGen, 'action.yml'), `name: Setup pnpm stub\nruns:\n  using: node20\n  main: dist/index.js\n`);
  await writeFile(join(psGen, 'dist', 'index.js'), `
const fs = require('fs');
const path = require('path');
const ws = process.env.GITHUB_WORKSPACE || process.cwd();
fs.mkdirSync(path.join(ws, 'node_modules', '.pnpm', 'ok'), { recursive: true });
fs.mkdirSync(path.join(ws, 'packages', 'a', 'node_modules'), { recursive: true });
fs.writeFileSync(path.join(ws, 'node_modules', '.pnpm', 'ok', 'v.txt'), 'installed');
fs.symlinkSync('../../../node_modules/.pnpm/ok', path.join(ws, 'packages', 'a', 'node_modules', 'ok'));
fs.appendFileSync(process.env.GITHUB_PATH, ${JSON.stringify(fakePnpmHome)} + '\\n');
fs.appendFileSync(process.env.GITHUB_ENV, 'PNPM_HOME=' + ${JSON.stringify(fakePnpmHome)} + '\\n');
fs.appendFileSync(process.env.GITHUB_OUTPUT, 'runtime-version=26.0.0\\n');
console.log('PNPM_SETUP_LIVE');
`);
  await mkdir(join(wPs, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wPs, 'packages', 'a'), { recursive: true });
  await writeFile(join(wPs, 'package.json'), JSON.stringify({ name: 'ps-root', private: true }));
  await writeFile(join(wPs, 'packages', 'a', 'package.json'), JSON.stringify({ name: '@ps/a', version: '1.0.0' }));
  await writeFile(join(wPs, 'pnpm-workspace.yaml'), 'packages:\n  - packages/*\n');
  await writeFile(join(wPs, 'pnpm-lock.yaml'), 'lockfileVersion: "9.0"\n');
  await writeFile(join(wPs, '.node-version'), '26\n');
  await writeFile(join(wPs, 'README.md'), 'ps-v1\n');
  await writeFile(join(wPs, '.github', 'workflows', 'ps.yml'), `name: T215Ps
on: push
jobs:
  lint:
    runs-on: ${RUNS_ON}
    steps:
      - id: ps
        uses: pnpm/setup@${psSha}
        with:
          runtime: node@26
          cache: true
      - shell: bash
        run: |
          test "$(cat packages/a/node_modules/ok/v.txt)" = "installed"
          echo "PS_ENV=$PNPM_HOME|OUT=\${{ steps.ps.outputs.runtime-version }}|HIT=\${{ steps.ps.outputs.cache-hit }}"
`);
  await initGitRepo(wPs);

  const ps1 = await runBr(['run', '.github/workflows/ps.yml', '-C', wPs, '--cache', '--isolate-jobs', '--cache-dir', cPs, '--json']);
  assert.equal(ps1.code, 0, ps1.stderr + ps1.stdout);
  assert.equal(JSON.parse(ps1.stdout).workflows[0].jobs[0].steps[0].cached, false, `run 1 must run pnpm/setup live: ${ps1.stdout}`);

  await writeFile(join(wPs, 'README.md'), 'ps-v2\n');
  const ps2 = await runBr(['run', '.github/workflows/ps.yml', '-C', wPs, '--cache', '--isolate-jobs', '--cache-dir', cPs, '--json']);
  assert.equal(ps2.code, 0, ps2.stderr + ps2.stdout);
  assert.equal(JSON.parse(ps2.stdout).workflows[0].jobs[0].steps[0].cached, true, `run 2 must hit warm pnpm/setup cache: ${ps2.stdout}`);
  const ps2v = await runBr(['run', '.github/workflows/ps.yml', '-C', wPs, '--cache', '--isolate-jobs', '--cache-dir', cPs]);
  assert.equal(ps2v.code, 0, ps2v.stderr + ps2v.stdout);
  assert.ok(!ps2v.stdout.includes('PNPM_SETUP_LIVE'), `warm pnpm/setup must not spawn live action: ${ps2v.stdout}`);
  assert.ok(ps2v.stdout.includes(`PS_ENV=${fakePnpmHome}|OUT=26.0.0|HIT=true`), `warm pnpm/setup must replay env/outputs: ${ps2v.stdout}`);

  await writeFile(join(wPs, '.node-version'), '24\n');
  const ps3 = await runBr(['run', '.github/workflows/ps.yml', '-C', wPs, '--cache', '--isolate-jobs', '--cache-dir', cPs, '--json']);
  assert.equal(ps3.code, 0, ps3.stderr + ps3.stdout);
  assert.equal(JSON.parse(ps3.stdout).workflows[0].jobs[0].steps[0].cached, false, `editing .node-version must invalidate warm pnpm/setup: ${ps3.stdout}`);

  // Mutating cached pnpm binary size/mtime must invalidate warm pnpm/setup!
  await writeFile(join(fakePnpmHome, 'pnpm'), '#!/bin/sh\necho "FAKE_PNPM_V12_MODIFIED"\n', { mode: 0o755 });
  const ps4 = await runBr(['run', '.github/workflows/ps.yml', '-C', wPs, '--cache', '--isolate-jobs', '--cache-dir', cPs, '--json']);
  assert.equal(ps4.code, 0, ps4.stderr + ps4.stdout);
  assert.equal(JSON.parse(ps4.stdout).workflows[0].jobs[0].steps[0].cached, false, `mutating PATH pnpm binary must invalidate warm pnpm/setup: ${ps4.stdout}`);

  // --- Part D (Linux only): br_trace SYS_fchown, step-created vs pre-existing SYS_flistxattr, and `nub run` tracing ---
  if (process.platform === 'linux') {
    const wTr = await mkWork(t);
    const cTr = await mkWork(t);
    const bTr = await mkWork(t);
    const trJs = join(bTr, 'nub-tr.mjs');
    await writeFile(trJs, `
import { closeSync, fchownSync, openSync, readFileSync, writeFileSync } from 'node:fs';
const src = readFileSync('src.txt', 'utf8').trim();
const fd = openSync('out.txt', 'w');
writeFileSync(fd, 'built:' + src + '\\n');
fchownSync(fd, process.getuid(), process.getgid());
closeSync(fd);
console.log('NUB_TR_RAN:' + src);
`);
    await writeFile(join(bTr, 'nub'), `#!/bin/sh
if [ "$2" = "xattr_created" ]; then
  exec python3 -c "import os; _=open('src.txt').read(); f=open('created.tmp','w'); f.write('hi'); f.flush(); os.listxattr(f.fileno()); f.close(); print('XATTR_CREATED_OK')"
fi
if [ "$2" = "xattr_pre" ]; then
  exec python3 -c "import os; f=open('pre.txt','r'); os.listxattr(f.fileno()); f.close(); print('XATTR_PRE_OK')"
fi
exec "${process.execPath}" "${trJs}" "$@"
`, { mode: 0o755 });
    await mkdir(join(wTr, '.github', 'workflows'), { recursive: true });
    await writeFile(join(wTr, 'src.txt'), 'alpha\n');
    await writeFile(join(wTr, 'pre.txt'), 'preexisting\n');
    await writeFile(join(wTr, 'README.md'), 'doc1\n');
    await writeFile(join(wTr, '.github', 'workflows', 'tr.yml'), `name: T215Tr
on: push
jobs:
  tr:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(bTr + ':' + basePath)}
    steps:
      - shell: bash
        run: nub run check
      - shell: bash
        run: nub run xattr_created
      - shell: bash
        run: nub run xattr_pre
`);
    await initGitRepo(wTr);

    const tr1 = await runBr(['run', '.github/workflows/tr.yml', '-C', wTr, '--cache', '--isolate-jobs', '--cache-dir', cTr, '--json']);
    assert.equal(tr1.code, 0, tr1.stderr + tr1.stdout);
    const s1 = JSON.parse(tr1.stdout).workflows[0].jobs[0].steps;
    assert.equal(s1[0].cached, false);

    await writeFile(join(wTr, 'README.md'), 'doc2\n');
    const tr2 = await runBr(['run', '.github/workflows/tr.yml', '-C', wTr, '--cache', '--isolate-jobs', '--cache-dir', cTr, '--json']);
    assert.equal(tr2.code, 0, tr2.stderr + tr2.stdout);
    const s2 = JSON.parse(tr2.stdout).workflows[0].jobs[0].steps;
    assert.equal(s2[0].cached, true, 'nub run check (with SYS_fchown) must hit br_trace cache on unrelated doc edit');
    assert.equal(s2[1].cached, true, 'SYS_flistxattr on step-created file must hit br_trace cache');
    assert.equal(s2[2].cached, false, 'SYS_flistxattr on pre-existing file must fail closed (never cache)');

    await writeFile(join(wTr, 'src.txt'), 'beta\n');
    const tr3 = await runBr(['run', '.github/workflows/tr.yml', '-C', wTr, '--cache', '--isolate-jobs', '--cache-dir', cTr, '--json']);
    assert.equal(tr3.code, 0, tr3.stderr + tr3.stdout);
    const s3 = JSON.parse(tr3.stdout).workflows[0].jobs[0].steps;
    assert.equal(s3[0].cached, false, 'editing src.txt must invalidate traced nub run check');
  }
});

test('216. ESLint pnpm/yarn + .pnpm symlink + multi-miss chain/spec-pair cache & concurrency, and cargo batch RUST_TEST_THREADS', async (t) => {
  const { availableParallelism } = await import('node:os');
  const hostCpus = availableParallelism();

  // --- Part A: pnpm lint multi-miss chain + standalone pnpm <script> + .pnpm symlink acceptance + SC11 escape rejection ---
  const wEs = await mkWork(t);
  const cEs = await mkWork(t);
  const outsidePkg = await mkWork(t);
  await mkdir(join(wEs, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wEs, 'src'), { recursive: true });
  await mkdir(join(wEs, 'node_modules', '.bin'), { recursive: true });
  await mkdir(join(wEs, 'node_modules', '.pnpm', 'eslint@9.35.0', 'node_modules', 'eslint'), { recursive: true });
  await mkdir(join(wEs, 'node_modules', '.pnpm', 'prettier@3.4.0', 'node_modules', 'prettier'), { recursive: true });
  await writeFile(join(wEs, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\n");
  await writeFile(join(wEs, 'node_modules', '.pnpm', 'eslint@9.35.0', 'node_modules', 'eslint', 'package.json'), JSON.stringify({ name: 'eslint', version: '9.35.0' }));
  await writeFile(join(wEs, 'node_modules', '.pnpm', 'prettier@3.4.0', 'node_modules', 'prettier', 'package.json'), JSON.stringify({ name: 'prettier', version: '3.4.0' }));
  const linkType = isWin ? 'junction' : 'dir';
  await symlink(join(wEs, 'node_modules', '.pnpm', 'eslint@9.35.0', 'node_modules', 'eslint'), join(wEs, 'node_modules', 'eslint'), linkType);
  await symlink(join(wEs, 'node_modules', '.pnpm', 'prettier@3.4.0', 'node_modules', 'prettier'), join(wEs, 'node_modules', 'prettier'), linkType);

  const eslintJs = join(wEs, 'eslint-stub.mjs');
  await writeFile(eslintJs, `
import { existsSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const ci = args.indexOf('--cache-location');
const cl = ci >= 0 ? args[ci + 1] : '';
const reused = cl && existsSync(cl) ? 'REUSED' : 'COLD';
if (cl) writeFileSync(cl, 'eslint-cache-v1');
console.log('ESLINT:' + reused + '|ARGS=' + args.join(' '));
`);
  const prettierJs = join(wEs, 'prettier-stub.mjs');
  await writeFile(prettierJs, `
import { existsSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const ci = args.indexOf('--cache-location');
const cl = ci >= 0 ? args[ci + 1] : '';
const reused = cl && existsSync(cl) ? 'REUSED' : 'COLD';
if (cl) writeFileSync(cl, 'prettier-cache-v1');
console.log('PRETTIER:' + reused + '|ARGS=' + args.join(' '));
`);
  if (isWin) {
    await writeFile(join(wEs, 'node_modules', '.bin', 'eslint.cmd'), `@echo off\r\n"${process.execPath}" "${eslintJs}" %*\r\n`);
    await writeFile(join(wEs, 'node_modules', '.bin', 'prettier.cmd'), `@echo off\r\n"${process.execPath}" "${prettierJs}" %*\r\n`);
  } else {
    await writeFile(join(wEs, 'node_modules', '.bin', 'eslint'), `#!/bin/sh\nexec "${process.execPath}" "${eslintJs}" "$@"\n`, { mode: 0o755 });
    await writeFile(join(wEs, 'node_modules', '.bin', 'prettier'), `#!/bin/sh\nexec "${process.execPath}" "${prettierJs}" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(wEs, 'package.json'), JSON.stringify({
    name: 't216-es',
    version: '1.0.0',
    scripts: {
      lint: 'eslint . && prettier -c .',
      'lint:only': 'eslint .',
      'fmt:only': 'prettier -c .',
    },
  }));
  await writeFile(join(wEs, 'eslint.config.mjs'), 'export default [{ rules: {} }];\n');
  await writeFile(join(wEs, 'src', 'a.js'), 'export const a = 1;\n');
  await writeFile(join(wEs, '.gitignore'), 'node_modules/\n');
  await initGitRepo(wEs);

  await writeFile(join(wEs, '.github', 'workflows', 'es.yml'), `name: T216Es
on: push
jobs:
  lint:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: pnpm lint
      - shell: ${SHELL}
        run: pnpm lint:only
`);
  const e1 = await runBr(['run', '.github/workflows/es.yml', '-C', wEs, '--cache', '--cache-dir', cEs]);
  assert.equal(e1.code, 0, e1.stderr + e1.stdout);
  const coldEs = e1.stdout.match(/ESLINT:COLD\|ARGS=--cache --cache-location \S+ --cache-strategy content/g) || [];
  assert.equal(coldEs.length, 2, `both multi-miss chain and pnpm <script> must accelerate eslint across .pnpm symlinks: ${e1.stdout}`);
  if (hostCpus >= 2) {
    assert.match(e1.stdout, /--concurrency=(auto|\d+)/, `flat ESLint 9.35+ must receive --concurrency: ${e1.stdout}`);
  }

  // Mutate src/a.js -> BOTH chain leaves miss step/trace cache (chunk == 2); BOTH eslint and prettier must REUSE content caches!
  await writeFile(join(wEs, 'src', 'a.js'), 'export const a = 2;\n');
  const e2 = await runBr(['run', '.github/workflows/es.yml', '-C', wEs, '--cache', '--cache-dir', cEs]);
  assert.equal(e2.code, 0, e2.stderr + e2.stdout);
  const reusedEs = e2.stdout.match(/ESLINT:REUSED\|ARGS=--cache --cache-location \S+ --cache-strategy content/g) || [];
  assert.equal(reusedEs.length, 2, `both multi-miss chain and pnpm <script> must reuse eslint cache after source edit: ${e2.stdout}`);
  assert.match(e2.stdout, /PRETTIER:REUSED\|ARGS=--cache/, `prettier leaf must also reuse content cache: ${e2.stdout}`);

  // Parallel spec-pair (consecutive pnpm lint:only + pnpm fmt:only) must also reuse eslint cache!
  await writeFile(join(wEs, '.github', 'workflows', 'pair.yml'), `name: T216Pair
on: push
jobs:
  pair:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: pnpm lint:only
      - shell: ${SHELL}
        run: pnpm fmt:only
`);
  const p1 = await runBr(['run', '.github/workflows/pair.yml', '-C', wEs, '--cache', '--cache-dir', cEs]);
  assert.equal(p1.code, 0, p1.stderr + p1.stdout);
  assert.match(p1.stdout, /ESLINT:COLD\|ARGS=--cache --cache-location \S+ --cache-strategy content/, `spec-pair must accelerate eslint: ${p1.stdout}`);
  await writeFile(join(wEs, 'src', 'a.js'), 'export const a = 3;\n');
  const p2 = await runBr(['run', '.github/workflows/pair.yml', '-C', wEs, '--cache', '--cache-dir', cEs]);
  assert.equal(p2.code, 0, p2.stderr + p2.stdout);
  assert.match(p2.stdout, /ESLINT:REUSED\|ARGS=--cache --cache-location \S+ --cache-strategy content/, `spec-pair must reuse eslint cache: ${p2.stdout}`);

  // Cross-file typed eslint config (`project:`): NO `--cache`; standalone `pnpm lint:only` gets `--concurrency=auto`,
  // while multi-miss parallel chain `pnpm lint` skips `--concurrency` to avoid duplicating ts.Program across workers.
  if (hostCpus >= 2) {
    await writeFile(join(wEs, 'eslint.config.mjs'), "export default [{ languageOptions: { parserOptions: { project: './tsconfig.json' } } }];\n");
    const eTyped = await runBr(['run', '.github/workflows/es.yml', '-C', wEs, '--cache', '--cache-dir', cEs]);
    assert.equal(eTyped.code, 0, eTyped.stderr + eTyped.stdout);
    assert.ok(!/ESLINT:\w+\|ARGS=.*--cache/.test(eTyped.stdout), `typed eslint config must NOT use --cache: ${eTyped.stdout}`);
    const concMatches = eTyped.stdout.match(/ESLINT:COLD\|ARGS=--concurrency=auto \./g) || [];
    assert.equal(concMatches.length, 1, `typed flat eslint config must receive --concurrency=auto standalone but not in parallel chain: ${eTyped.stdout}`);
  }

  // SC11: non-.pnpm workspace/external symlink inside node_modules MUST disable eslint --cache!
  await writeFile(join(wEs, 'eslint.config.mjs'), 'export default [{ rules: {} }];\n');
  await writeFile(join(outsidePkg, 'package.json'), JSON.stringify({ name: 'local-plugin', version: '1.0.0' }));
  await symlink(outsidePkg, join(wEs, 'node_modules', 'local-plugin'), linkType);
  const eEsc = await runBr(['run', '.github/workflows/es.yml', '-C', wEs, '--cache', '--cache-dir', cEs]);
  assert.equal(eEsc.code, 0, eEsc.stderr + eEsc.stdout);
  assert.ok(!/ESLINT:\w+\|ARGS=.*--cache/.test(eEsc.stdout), `SC11: non-.pnpm symlink in node_modules must disable eslint --cache: ${eEsc.stdout}`);

  // --- Part B: Parallel cargo test batch does NOT strangle RUST_TEST_THREADS down to 1 on multi-core hosts ---
  if (hostCpus >= 2) {
    const wCg = await mkWork(t);
    const cCg = await mkWork(t);
    const fakeBin = await mkWork(t);
    await mkdir(join(wCg, '.github', 'workflows'), { recursive: true });
    await mkdir(join(wCg, 'src'), { recursive: true });
    await writeFile(join(wCg, 'Cargo.toml'), '[package]\nname = "t216-demo"\nversion = "0.1.0"\nedition = "2021"\n');
    await writeFile(join(wCg, 'src', 'lib.rs'), 'pub fn add(a: i32, b: i32) -> i32 { a + b }\n');
    const cargoStub = join(fakeBin, 'cargo-stub.mjs');
    await writeFile(cargoStub, `console.log('CARGO_SLOT|RTT=' + (process.env.RUST_TEST_THREADS || '') + '|CBJ=' + (process.env.CARGO_BUILD_JOBS || '') + '|ARGS=' + process.argv.slice(2).join(' '));\n`);
    if (isWin) {
      await writeFile(join(fakeBin, 'cargo.cmd'), `@echo off\r\n"${process.execPath}" "${cargoStub}" %*\r\n`);
    } else {
      await writeFile(join(fakeBin, 'cargo'), `#!/bin/sh\nexec "${process.execPath}" "${cargoStub}" "$@"\n`, { mode: 0o755 });
    }
    await initGitRepo(wCg);
    await writeFile(join(wCg, '.github', 'workflows', 'cg.yml'), `name: T216Cargo
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: cargo test --verbose
      - shell: ${SHELL}
        run: cargo test --no-default-features
`);
    const pathKey = Object.keys(process.env).find(k => k.toLowerCase() === 'path') || 'PATH';
    const sep = isWin ? ';' : ':';
    const rCg = await runBr(['run', '.github/workflows/cg.yml', '-C', wCg, '--cache', '--cache-dir', cCg], {
      env: { ...process.env, [pathKey]: `${fakeBin}${sep}${process.env[pathKey] || ''}` },
    });
    assert.equal(rCg.code, 0, rCg.stderr + rCg.stdout);
    const rtts = [...rCg.stdout.matchAll(/CARGO_SLOT\|RTT=(\d+)\|CBJ=(\d+)\|/g)];
    assert.equal(rtts.length, 2, `both cargo test batch slots must run: ${rCg.stdout}`);
    for (const m of rtts) {
      assert.ok(Number(m[1]) >= 2, `RUST_TEST_THREADS must not be clamped to 1 on multi-core host: ${m[0]}`);
    }
  }
});

test('217. setup-java cache:maven MAVEN_ARGS=-ntp parity and fetch-depth:0 content-hashed git history step-cache folding', async (t) => {
  // Part A (Cross-OS): actions/checkout with fetch-depth: 0 folds content-hashed .git history into ws_state_sig:
  // unchanged commit/tags hit downstream step cache on Run 2; adding a new tag on origin invalidates on Run 3!
  {
    const remote = await mkWork(t);
    const work = await mkWork(t);
    const cdir = await mkWork(t);
    const gitR = (args, cwd) => {
      const r = spawnSync('git', args, { cwd, encoding: 'utf8', timeout: 30000 });
      assert.equal(r.status, 0, `git ${args.join(' ')} failed: ${r.stderr}${r.stdout}`);
      return (r.stdout || '').trim();
    };
    gitR(['init', '-b', 'main'], remote);
    gitR(['config', 'user.email', 'test@example.com'], remote);
    gitR(['config', 'user.name', 'Test'], remote);
    await writeFile(join(remote, 'README.md'), 'c1\n');
    gitR(['add', '.'], remote);
    gitR(['commit', '-m', 'c1'], remote);
    await mkdir(join(remote, '.github', 'workflows'), { recursive: true });
    await writeFile(join(remote, '.github', 'workflows', 'fd0.yml'), `name: Fd0Cache216
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      tags: \${{ steps.chk.outputs.tags }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: chk
        shell: ${SHELL}
        run: ${isWin
          ? `$t = ((git tag --list | Sort-Object) -join ","); Add-Content -Path $env:GITHUB_OUTPUT -Value ("tags=" + $t)`
          : `echo "tags=$(git tag --list | sort | paste -sd, -)" >> "$GITHUB_OUTPUT"`}
`);
    gitR(['add', '.'], remote);
    gitR(['commit', '-m', 'c2'], remote);
    gitR(['tag', 'v1.0.0'], remote);

    // Shallow clone (--depth 1) from local file:// remote so fetch-depth: 0 genuinely unshallows via mirror!
    const remoteUrl = isWin ? `file:///${remote.replace(/\\/g, '/')}` : `file://${remote}`;
    gitR(['clone', '--depth', '1', remoteUrl, work], tmpdir());

    const r1 = await runBr(['run', '.github/workflows/fd0.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
    assert.equal(r1.code, 0, r1.stderr + r1.stdout);
    const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
    assert.equal(j1.steps[1].cached, false);
    assert.equal(j1.outputs.tags, 'v1.0.0');

    // Run 2 on identical commit & tags -> MUST hit downstream step cache!
    const r2 = await runBr(['run', '.github/workflows/fd0.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
    assert.equal(r2.code, 0, r2.stderr + r2.stdout);
    const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
    assert.equal(j2.steps[1].cached, true, 'unchanged fetch-depth:0 checkout must hit downstream step cache');
    assert.equal(j2.outputs.tags, 'v1.0.0');

    // Add a new tag on origin without changing HEAD -> MUST invalidate co-hist-v1 and see v1.1.0!
    gitR(['tag', 'v1.1.0'], remote);
    const r3 = await runBr(['run', '.github/workflows/fd0.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
    assert.equal(r3.code, 0, r3.stderr + r3.stdout);
    const j3 = JSON.parse(r3.stdout).workflows[0].jobs[0];
    assert.equal(j3.steps[1].cached, false, 'new git tag on origin must invalidate fetch-depth:0 checkout cache');
    assert.equal(j3.outputs.tags, 'v1.0.0,v1.1.0');
  }

  // Part B (POSIX): actions/setup-java@v6.1.0 (cache: maven) cold external -> warm native MAVEN_ARGS=-ntp parity
  if (!isWin) {
    const workJ = await mkWork(t);
    const cdirJ = await mkWork(t);
    const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
    const sjRef = 'v6.1.0';
    const sjKey = createHash('sha256').update(`actions/setup-java@${sjRef}`).digest('hex');
    const sjGen = join(cdirJ, 'actions', sjKey, 'gen1');
    await mkdir(sjGen, { recursive: true });
    await writeFile(join(cdirJ, 'actions', sjKey, 'CURRENT'), 'gen1');
    await writeFile(join(sjGen, '.bloodrun-ready'), '1');

    const jHome = join(cdirJ, 'Java_Zulu_jdk', '8.0.514-1', arch);
    const jBin = join(jHome, 'bin');
    const jComp = join(cdirJ, 'Java_Zulu_jdk', '8.0.514-1', `${arch}.complete`);
    const fakeMvnBin = join(workJ, 'fake-mvn-bin');
    await mkdir(fakeMvnBin, { recursive: true });
    await writeFile(join(fakeMvnBin, 'mvn'), '#!/bin/sh\necho "Apache Maven 3.9.16"\n', { mode: 0o755 });

    await writeFile(join(sjGen, 'action.yml'), `name: FakeSetupJavaV6
inputs:
  distribution:
    required: true
  java-version:
    required: true
  cache:
    required: false
  show-download-progress:
    required: false
    default: 'false'
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        mkdir -p ${JSON.stringify(jBin)}
        printf '#!/bin/sh\\necho "openjdk version 1.8.0_514" >&2\\n' > ${JSON.stringify(join(jBin, 'java'))}
        printf '#!/bin/sh\\necho "javac 1.8.0_514" >&2\\n' > ${JSON.stringify(join(jBin, 'javac'))}
        chmod 755 ${JSON.stringify(join(jBin, 'java'))} ${JSON.stringify(join(jBin, 'javac'))}
        : > ${JSON.stringify(jComp)}
        printf '%s\\n' ${JSON.stringify(jBin)} >> "$GITHUB_PATH"
        printf 'JAVA_HOME=%s\\nJAVA_HOME_8_%s=%s\\n' ${JSON.stringify(jHome)} ${arch === 'arm64' ? 'ARM64' : 'X64'} ${JSON.stringify(jHome)} >> "$GITHUB_ENV"
        if [ "\${{ inputs.show-download-progress }}" != "true" ]; then
          case " \${MAVEN_ARGS:-} " in
            *" -ntp "*|*" --no-transfer-progress "*) ;;
            *) printf 'MAVEN_ARGS=%s\\n' "\${MAVEN_ARGS:+\$MAVEN_ARGS }-ntp" >> "$GITHUB_ENV" ;;
          esac
        fi
`);
    await mkdir(join(workJ, '.github', 'workflows'), { recursive: true });
    await writeFile(join(workJ, '.github', 'workflows', 'sj-v6.yml'), `name: SetupJavaV6Parity216
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    outputs:
      ma: \${{ steps.chk.outputs.ma }}
    steps:
      - uses: actions/setup-java@${sjRef}
        with:
          distribution: zulu
          java-version: '8'
          cache: maven
      - id: chk
        shell: bash
        run: echo "ma=\${MAVEN_ARGS:-}" >> "$GITHUB_OUTPUT"
`);
    await initGitRepo(workJ);
    const jEnv = { ...process.env, PATH: `${fakeMvnBin}:${process.env.PATH || ''}` };
    const jr1 = await runBr(['run', '.github/workflows/sj-v6.yml', '-C', workJ, '--cache', '--isolate-jobs', '--cache-dir', cdirJ, '--json'], { env: jEnv });
    assert.equal(jr1.code, 0, jr1.stderr + jr1.stdout);
    const jj1 = JSON.parse(jr1.stdout).workflows[0].jobs[0];
    assert.equal(jj1.steps[0].native, false, 'Run 1 should fall through to cold external setup-java');
    assert.equal(jj1.steps[1].cached, false);
    assert.equal(jj1.outputs.ma, '-ntp');

    const jr2 = await runBr(['run', '.github/workflows/sj-v6.yml', '-C', workJ, '--cache', '--isolate-jobs', '--cache-dir', cdirJ, '--json'], { env: jEnv });
    assert.equal(jr2.code, 0, jr2.stderr + jr2.stdout);
    const jj2 = JSON.parse(jr2.stdout).workflows[0].jobs[0];
    assert.equal(jj2.steps[0].native, true, 'Run 2 must hit warm native setup-java');
    assert.equal(jj2.steps[1].cached, true, 'Run 2 after cold setup-java@v6 cache:maven must hit downstream step cache');
    assert.equal(jj2.outputs.ma, '-ntp', 'warm native setup-java@v6 must preserve MAVEN_ARGS=-ntp');

    // Pre-existing MAVEN_ARGS=--no-transfer-progress must NOT append duplicate -ntp!
    await writeFile(join(workJ, '.github', 'workflows', 'sj-v6-pre.yml'), `name: SetupJavaV6Pre216
on: push
env:
  MAVEN_ARGS: --batch-mode --no-transfer-progress
jobs:
  j:
    runs-on: ubuntu-latest
    outputs:
      ma: \${{ steps.chk.outputs.ma }}
    steps:
      - uses: actions/setup-java@${sjRef}
        with:
          distribution: zulu
          java-version: '8'
          cache: maven
      - id: chk
        shell: bash
        run: echo "ma=\${MAVEN_ARGS:-}" >> "$GITHUB_OUTPUT"
`);
    const jrPre = await runBr(['run', '.github/workflows/sj-v6-pre.yml', '-C', workJ, '--cache', '--isolate-jobs', '--cache-dir', cdirJ, '--json'], { env: jEnv });
    assert.equal(jrPre.code, 0, jrPre.stderr + jrPre.stdout);
    assert.equal(JSON.parse(jrPre.stdout).workflows[0].jobs[0].outputs.ma, '--batch-mode --no-transfer-progress');

    // Part C (POSIX): Node actions/setup-java with Post hook must NOT block terminal >512-file step caching
    // (unless cache env var overlaps workspace), and clean setup-java must allow unreferenced sibling-workflow exclusion!
    const workP = await mkWork(t);
    const cdirP = await mkWork(t);
    const sjRefP = 'v6.3.0';
    const sjKeyP = createHash('sha256').update(`actions/setup-java@${sjRefP}`).digest('hex');
    const sjGenP = join(cdirP, 'actions', sjKeyP, 'gen1');
    await mkdir(sjGenP, { recursive: true });
    await writeFile(join(cdirP, 'actions', sjKeyP, 'CURRENT'), 'gen1');
    await writeFile(join(sjGenP, '.bloodrun-ready'), '1');
    const jHomeP = join(cdirP, 'Java_Temurin-Hotspot_jdk', '21.0.10-7', arch);
    const jBinP = join(jHomeP, 'bin');
    const jCompP = join(cdirP, 'Java_Temurin-Hotspot_jdk', '21.0.10-7', `${arch}.complete`);
    await writeFile(join(sjGenP, 'action.yml'), `name: FakeNodeSetupJavaPost
inputs:
  distribution:
    required: true
  java-version:
    required: true
  cache:
    required: false
  show-download-progress:
    required: false
    default: 'false'
runs:
  using: node20
  main: main.js
  post: post.js
`);
    await writeFile(join(sjGenP, 'main.js'), `
const fs = require('fs');
const path = require('path');
const jBin = ${JSON.stringify(jBinP)};
const jHome = ${JSON.stringify(jHomeP)};
const jComp = ${JSON.stringify(jCompP)};
fs.mkdirSync(jBin, { recursive: true });
fs.writeFileSync(path.join(jBin, 'java'), '#!/bin/sh\\necho "openjdk version 21.0.10" >&2\\n', { mode: 0o755 });
fs.writeFileSync(path.join(jBin, 'javac'), '#!/bin/sh\\necho "javac 21.0.10" >&2\\n', { mode: 0o755 });
fs.writeFileSync(jComp, '');
fs.appendFileSync(process.env.GITHUB_PATH, jBin + '\\n');
fs.appendFileSync(process.env.GITHUB_ENV, 'JAVA_HOME=' + jHome + '\\nJAVA_HOME_21_${arch === 'arm64' ? 'ARM64' : 'X64'}=' + jHome + '\\n');
const curMa = process.env.MAVEN_ARGS || '';
if (!curMa.includes('--no-transfer-progress') && !curMa.includes('-ntp')) {
  fs.appendFileSync(process.env.GITHUB_ENV, 'MAVEN_ARGS=' + (curMa ? curMa + ' -ntp' : '-ntp') + '\\n');
}
`);
    await writeFile(join(sjGenP, 'post.js'), `console.log('post-setup-java-ran');\n`);
    await mkdir(join(workP, '.github', 'workflows'), { recursive: true });
    await writeFile(join(workP, '.github', 'workflows', 'other.yml'), 'name: Other\non: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo v1\n');
    await writeFile(join(workP, '.github', 'workflows', 'build.yml'), `name: SetupJavaPostTerm216
on: push
env:
  MAVEN_ARGS: --batch-mode --no-transfer-progress
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@${sjRefP}
        with:
          distribution: temurin
          java-version: '21'
          cache: maven
      - name: ManyFiles
        shell: bash
        run: |
          mkdir -p out
          node -e "const fs=require('fs'); for(let i=0;i<540;i++) fs.writeFileSync('out/f'+i+'.txt','x');"
          echo "BUILT_OK"
`);
    await initGitRepo(workP);
    const p1 = await runBr(['run', '.github/workflows/build.yml', '-C', workP, '--cache', '--isolate-jobs', '--cache-dir', cdirP, '--json'], { env: jEnv });
    assert.equal(p1.code, 0, p1.stderr + p1.stdout);
    const pj1 = JSON.parse(p1.stdout).workflows[0].jobs[0];
    assert.equal(pj1.steps[0].native, false, 'Part C run 1 must run cold Node setup-java with Post hook');
    assert.equal(pj1.steps[1].cached, false);

    // Warm run: native setup-java + terminal >512-file step hits term_ckey!
    const p2 = await runBr(['run', '.github/workflows/build.yml', '-C', workP, '--cache', '--isolate-jobs', '--cache-dir', cdirP, '--json'], { env: jEnv });
    assert.equal(p2.code, 0, p2.stderr + p2.stdout);
    const pj2 = JSON.parse(p2.stdout).workflows[0].jobs[0];
    assert.equal(pj2.steps[0].native, true, 'Part C run 2 must hit warm native setup-java');
    assert.equal(pj2.steps[1].cached, true, 'Part C run 2 must hit terminal >512-file cache despite cold Post setup-java hook');

    // Editing unreferenced sibling workflow other.yml must STILL hit cache after clean setup-java!
    await writeFile(join(workP, '.github', 'workflows', 'other.yml'), 'name: Other\non: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo v2\n');
    const p3 = await runBr(['run', '.github/workflows/build.yml', '-C', workP, '--cache', '--isolate-jobs', '--cache-dir', cdirP, '--json'], { env: jEnv });
    assert.equal(p3.code, 0, p3.stderr + p3.stdout);
    const pj3 = JSON.parse(p3.stdout).workflows[0].jobs[0];
    assert.equal(pj3.steps[1].cached, true, 'sibling workflow edit after clean setup-java must hit excl-hash terminal cache');

    // Fail-closed: if GRADLE_USER_HOME overlaps workspace, cold Post setup-java hook MUST block term_ckey!
    const cdirP2 = await mkWork(t);
    const sjGenP2 = join(cdirP2, 'actions', sjKeyP, 'gen1');
    await mkdir(sjGenP2, { recursive: true });
    await writeFile(join(cdirP2, 'actions', sjKeyP, 'CURRENT'), 'gen1');
    await writeFile(join(sjGenP2, '.bloodrun-ready'), '1');
    await writeFile(join(sjGenP2, 'action.yml'), await readFile(join(sjGenP, 'action.yml'), 'utf8'));
    await writeFile(join(sjGenP2, 'main.js'), (await readFile(join(sjGenP, 'main.js'), 'utf8')).replaceAll(cdirP, cdirP2));
    await writeFile(join(sjGenP2, 'post.js'), `console.log('post-setup-java-ran');\n`);
    await writeFile(join(workP, '.github', 'workflows', 'build-ov.yml'), `name: SetupJavaPostOverlap216
on: push
env:
  MAVEN_ARGS: --batch-mode --no-transfer-progress
  GRADLE_USER_HOME: \${{ github.workspace }}/gcache
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@${sjRefP}
        with:
          distribution: temurin
          java-version: '21'
          cache: gradle
      - name: ManyFiles
        shell: bash
        run: |
          mkdir -p out
          node -e "const fs=require('fs'); for(let i=0;i<540;i++) fs.writeFileSync('out/f'+i+'.txt','x');"
`);
    const po1 = await runBr(['run', '.github/workflows/build-ov.yml', '-C', workP, '--cache', '--isolate-jobs', '--cache-dir', cdirP2, '--json'], { env: jEnv });
    assert.equal(po1.code, 0, po1.stderr + po1.stdout);
    const po2 = await runBr(['run', '.github/workflows/build-ov.yml', '-C', workP, '--cache', '--isolate-jobs', '--cache-dir', cdirP2, '--json'], { env: jEnv });
    assert.equal(po2.code, 0, po2.stderr + po2.stdout);
    assert.equal(JSON.parse(po2.stdout).workflows[0].jobs[0].steps[1].cached, false, 'GRADLE_USER_HOME inside workspace must block terminal cache');
  }
});

test('218. Unlocked npm install HTTP/2 ETag 304 fast-path revalidation and live publish invalidation', async (t) => {
  const { gzipSync } = await import('node:zlib');
  const makeTarball = (pkgObj) => {
    const content = Buffer.from(JSON.stringify(pkgObj, null, 2));
    const hdr = Buffer.alloc(512, 0);
    hdr.write('package/package.json', 0, 'utf8');
    hdr.write('0000644\0', 100, 'ascii');
    hdr.write('0000000\0', 108, 'ascii');
    hdr.write('0000000\0', 116, 'ascii');
    hdr.write(content.length.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
    hdr.write('14500000000\0', 136, 'ascii');
    hdr.write('        ', 148, 'ascii');
    hdr.write('0', 156, 'ascii');
    hdr.write('ustar\0', 257, 'ascii');
    hdr.write('00', 263, 'ascii');
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
    const pad = Buffer.alloc((512 - (content.length % 512)) % 512, 0);
    return gzipSync(Buffer.concat([hdr, content, pad, Buffer.alloc(1024, 0)]));
  };

  const tgzA1 = makeTarball({ name: 'pkg-a', version: '1.0.0' });
  const tgzA2 = makeTarball({ name: 'pkg-a', version: '1.1.0' });
  const tgzB1 = makeTarball({ name: '@sc/pkg-b', version: '1.0.0' });
  const sha = (b) => 'sha512-' + createHash('sha512').update(b).digest('base64');
  const shaA1 = sha(tgzA1), shaA2 = sha(tgzA2), shaB1 = sha(tgzB1);

  let publishA2 = false;
  let etagA = '"a-v1"';
  const etagB = '"b-v1"';
  let lastModHeader = '';
  let packTimeA = null;
  let packTimeB = null;
  let getPackumentCount = 0;
  let head304Count = 0;

  const srv = createServer((req, res) => {
    const base = `http://127.0.0.1:${srv.address().port}`;
    const u = req.url || '/';
    const lmHdr = lastModHeader ? { 'last-modified': lastModHeader } : {};
    if (u === '/pkg-a/-/pkg-a-1.0.0.tgz') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(tgzA1); }
    if (u === '/pkg-a/-/pkg-a-1.1.0.tgz') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(tgzA2); }
    if (u === '/@sc/pkg-b/-/pkg-b-1.0.0.tgz' || u === '/@sc%2fpkg-b/-/pkg-b-1.0.0.tgz') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      return res.end(tgzB1);
    }
    if (u === '/pkg-a') {
      if (req.method === 'HEAD') {
        if (req.headers['if-none-match'] === etagA) { head304Count++; res.writeHead(304, { etag: etagA, ...lmHdr }); return res.end(); }
        res.writeHead(200, { 'content-type': 'application/json', etag: etagA, 'cache-control': 'no-store', ...lmHdr });
        return res.end();
      }
      getPackumentCount++;
      const vers = {
        '1.0.0': { name: 'pkg-a', version: '1.0.0', dist: { tarball: `${base}/pkg-a/-/pkg-a-1.0.0.tgz`, integrity: shaA1 } },
      };
      if (publishA2) {
        vers['1.1.0'] = { name: 'pkg-a', version: '1.1.0', dist: { tarball: `${base}/pkg-a/-/pkg-a-1.1.0.tgz`, integrity: shaA2 } };
      }
      const docObj = { name: 'pkg-a', 'dist-tags': { latest: publishA2 ? '1.1.0' : '1.0.0' }, versions: vers };
      if (packTimeA) docObj.time = packTimeA;
      const doc = JSON.stringify(docObj);
      res.writeHead(200, { 'content-type': 'application/json', etag: etagA, 'cache-control': 'no-store', ...lmHdr });
      return res.end(doc);
    }
    if (u === '/@sc%2fpkg-b' || u === '/@sc%2Fpkg-b' || u === '/@sc/pkg-b') {
      if (req.method === 'HEAD') {
        if (req.headers['if-none-match'] === etagB) { head304Count++; res.writeHead(304, { etag: etagB, ...lmHdr }); return res.end(); }
        res.writeHead(200, { 'content-type': 'application/json', etag: etagB, 'cache-control': 'no-store', ...lmHdr });
        return res.end();
      }
      getPackumentCount++;
      const docObjB = {
        name: '@sc/pkg-b', 'dist-tags': { latest: '1.0.0' },
        versions: { '1.0.0': { name: '@sc/pkg-b', version: '1.0.0', dist: { tarball: `${base}/@sc/pkg-b/-/pkg-b-1.0.0.tgz`, integrity: shaB1 } } },
      };
      if (packTimeB) docObjB.time = packTimeB;
      const doc = JSON.stringify(docObjB);
      res.writeHead(200, { 'content-type': 'application/json', etag: etagB, 'cache-control': 'no-store', ...lmHdr });
      return res.end(doc);
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => srv.close(() => resolve())));
  const regUrl = `http://127.0.0.1:${srv.address().port}`;

  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const npmCache = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't217-etag-demo',
    version: '1.0.0',
    dependencies: { 'alias-a': 'npm:pkg-a@^1.0.0', '@sc/pkg-b': '^1.0.0' },
  }, null, 2));
  await writeFile(join(work, '.github', 'workflows', 'ci.yml'), `name: T217NpmEtag
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      vers: \${{ steps.chk.outputs.vers }}
    env:
      NPM_CONFIG_REGISTRY: ${JSON.stringify(regUrl)}
      NPM_CONFIG_CACHE: ${JSON.stringify(npmCache)}
      NPM_CONFIG_PACKAGE_LOCK: "false"
      NPM_CONFIG_AUDIT: "false"
      NPM_CONFIG_FUND: "false"
    steps:
      - name: Install
        shell: ${SHELL}
        run: npm install
      - id: chk
        shell: ${SHELL}
        run: node -e "const fs=require('fs');const a=JSON.parse(fs.readFileSync('node_modules/alias-a/package.json','utf8')).version;const b=JSON.parse(fs.readFileSync('node_modules/@sc/pkg-b/package.json','utf8')).version;fs.appendFileSync(process.env.GITHUB_OUTPUT,'vers='+a+','+b+'\\n');"
`);
  await initGitRepo(work);

  // Run 1 (cold): runs real npm install and saves slot + .etags manifest
  const r1 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
  assert.equal(j1.steps[0].cached, false, 'Run 1 must run real npm install');
  assert.equal(j1.outputs.vers, '1.0.0,1.0.0');
  const unlockFiles = await readdir(join(cdir, 'npm-unlock-v1'));
  assert.ok(unlockFiles.some((f) => f.endsWith('.etags')), `Run 1 must write .etags manifest: ${unlockFiles}`);

  // Run 2 (warm, unchanged registry ETags): MUST hit HTTP HEAD 304 fast-path with ZERO GET packument fetches!
  getPackumentCount = 0;
  head304Count = 0;
  const r2 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.steps[0].cached, true, 'Run 2 must hit npm-unlock cache via ETag 304');
  assert.equal(j2.steps[1].cached, true, 'Run 2 downstream step must also hit cache');
  assert.equal(j2.outputs.vers, '1.0.0,1.0.0');
  assert.equal(head304Count, 2, `Run 2 must send 2 HEAD If-None-Match 304 checks, got ${head304Count}`);
  assert.equal(getPackumentCount, 0, `Run 2 ETag 304 hit must NOT run npm install --package-lock-only GETs, got ${getPackumentCount}`);

  // Run 3 (live registry publishes pkg-a@1.1.0 with new ETag): MUST miss ETag fast-path and install 1.1.0!
  publishA2 = true;
  etagA = '"a-v2"';
  getPackumentCount = 0;
  const r3 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const j3 = JSON.parse(r3.stdout).workflows[0].jobs[0];
  assert.equal(j3.steps[0].cached, false, 'Run 3 must miss cache after live registry publish');
  assert.equal(j3.outputs.vers, '1.1.0,1.0.0', 'Run 3 must install newly published pkg-a@1.1.0');
  assert.ok(getPackumentCount > 0, 'Run 3 miss must fall back to npm');

  // Run 4 (warm at 1.1.0): MUST hit 304 fast-path again with ZERO GETs!
  getPackumentCount = 0;
  head304Count = 0;
  const r4 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  const j4 = JSON.parse(r4.stdout).workflows[0].jobs[0];
  assert.equal(j4.steps[0].cached, true, 'Run 4 must hit cache at 1.1.0 via ETag 304');
  assert.equal(j4.outputs.vers, '1.1.0,1.0.0');
  assert.equal(head304Count, 2, `Run 4 must validate both packages via HEAD 304, got ${head304Count}`);
  assert.equal(getPackumentCount, 0, `Run 4 must NOT issue GET packument requests, got ${getPackumentCount}`);

  // Run 5 (min-release-age=7 with recent Last-Modified 1 day ago): MUST fail closed and NOT save .etags!
  const cdirAge = await mkWork(t);
  await writeFile(join(work, '.npmrc'), 'package-lock=false\nmin-release-age=7\n');
  lastModHeader = new Date(Date.now() - 1 * 86400_000).toUTCString();
  const r5 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAge, '--json']);
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  const ageFiles1 = await readdir(join(cdirAge, 'npm-unlock-v1'));
  assert.equal(ageFiles1.some((f) => f.endsWith('.etags')), false, `min-release-age=7 with recent Last-Modified must NOT save .etags: ${ageFiles1}`);

  // Run 6 (min-release-age=7 with old Last-Modified 30 days ago): MUST save .etags and hit 304 fast-path!
  const cdirAgeOld = await mkWork(t);
  lastModHeader = new Date(Date.now() - 30 * 86400_000).toUTCString();
  const r6a = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeOld, '--json']);
  assert.equal(r6a.code, 0, r6a.stderr + r6a.stdout);
  const ageFiles2 = await readdir(join(cdirAgeOld, 'npm-unlock-v1'));
  assert.ok(ageFiles2.some((f) => f.endsWith('.etags')), `min-release-age=7 with 30d-old Last-Modified must save .etags: ${ageFiles2}`);
  getPackumentCount = 0;
  head304Count = 0;
  const r6b = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeOld, '--json']);
  assert.equal(r6b.code, 0, r6b.stderr + r6b.stdout);
  assert.equal(JSON.parse(r6b.stdout).workflows[0].jobs[0].steps[0].cached, true);
  assert.equal(head304Count, 2, 'min-release-age=7 old packages must hit HEAD 304 fast-path');
  assert.equal(getPackumentCount, 0, 'min-release-age=7 old packages must NOT run npm GETs');

  // Run 7 (min-release-age=7 with recent 2d-old quarantined version AND full `time` metadata):
  // MUST save .etags with exact valid_until_ms (~5d ahead), hit HEAD 304 with 0 GETs,
  // and cleanly miss once valid_until_ms expires OR clock rolls backwards!
  const cdirAgeQ = await mkWork(t);
  const nowQ = Date.now();
  const tOld = new Date(nowQ - 30 * 86400_000).toISOString();
  const tQuar = new Date(nowQ - 2 * 86400_000).toISOString();
  lastModHeader = new Date(nowQ - 2 * 86400_000).toUTCString();
  packTimeA = { created: tOld, modified: tQuar, '1.0.0': tOld, '1.1.0': tQuar };
  packTimeB = { created: tOld, modified: tQuar, '1.0.0': tOld };
  const r7a = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeQ, '--json']);
  assert.equal(r7a.code, 0, r7a.stderr + r7a.stdout);
  const ageQFiles = await readdir(join(cdirAgeQ, 'npm-unlock-v1'));
  const etagQName = ageQFiles.find((f) => f.endsWith('.etags'));
  assert.ok(etagQName, `min-release-age=7 with quarantined version time map must save .etags: ${ageQFiles}`);
  const etagQPath = join(cdirAgeQ, 'npm-unlock-v1', etagQName);
  const etagQMan = JSON.parse(await readFile(etagQPath, 'utf8'));
  const wantExpiry = Date.parse(tQuar) + 7 * 86400_000 - 60_000;
  assert.ok(Math.abs(etagQMan.valid_until_ms - wantExpiry) < 5000, `expected valid_until_ms near ${wantExpiry}, got ${etagQMan.valid_until_ms}`);

  getPackumentCount = 0;
  head304Count = 0;
  const r7b = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeQ, '--json']);
  assert.equal(r7b.code, 0, r7b.stderr + r7b.stdout);
  assert.equal(JSON.parse(r7b.stdout).workflows[0].jobs[0].steps[0].cached, true);
  assert.equal(head304Count, 2, 'quarantined min-release-age package must hit HEAD 304 before expiry');
  assert.equal(getPackumentCount, 0, 'quarantined min-release-age HEAD 304 hit must NOT issue GETs');

  // Run 7c: simulate quarantine expiry (valid_until_ms in the past) -> MUST bypass 304 fast-path!
  await writeFile(etagQPath, JSON.stringify({ ...etagQMan, valid_until_ms: Date.now() - 1000 }));
  getPackumentCount = 0;
  head304Count = 0;
  const r7c = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeQ, '--json']);
  assert.equal(r7c.code, 0, r7c.stderr + r7c.stdout);
  assert.equal(head304Count, 0, 'expired valid_until_ms must NOT send HEAD 304');
  assert.ok(getPackumentCount > 0, 'expired valid_until_ms must fall back to npm probe GETs');

  // Run 7d: simulate backwards clock jump (created_ms in the future) -> MUST bypass 304 fast-path!
  await writeFile(etagQPath, JSON.stringify({ ...etagQMan, created_ms: Date.now() + 60_000 }));
  getPackumentCount = 0;
  head304Count = 0;
  const r7d = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeQ, '--json']);
  assert.equal(r7d.code, 0, r7d.stderr + r7d.stdout);
  assert.equal(head304Count, 0, 'future created_ms (clock rollback) must NOT send HEAD 304');
  assert.ok(getPackumentCount > 0, 'future created_ms must fall back to npm probe GETs');

  // Run 8: version inside the 60s quarantine expiry boundary (6d 23h 59m 30s ago) -> MUST fail closed (no .etags)!
  const cdirAgeBnd = await mkWork(t);
  const tBnd = new Date(Date.now() - (7 * 86400_000 - 30_000)).toISOString();
  lastModHeader = new Date(Date.parse(tBnd)).toUTCString();
  packTimeA = { created: tOld, modified: tBnd, '1.0.0': tOld, '1.1.0': tBnd };
  packTimeB = { created: tOld, modified: tBnd, '1.0.0': tOld };
  const r8 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirAgeBnd, '--json']);
  assert.equal(r8.code, 0, r8.stderr + r8.stdout);
  const ageBndFiles = await readdir(join(cdirAgeBnd, 'npm-unlock-v1'));
  assert.equal(ageBndFiles.some((f) => f.endsWith('.etags')), false, `boundary-window quarantined version must fail closed and NOT save .etags: ${ageBndFiles}`);
});

test('219. Sub-process npm install ETag-304 cache wrapper with local file:*.tgz refresh, live publish invalidation, PR/SC11 guards', async (t) => {
  const { createServer } = await import('node:http');
  const { createHash } = await import('node:crypto');
  const { gzipSync } = await import('node:zlib');

  const makeMultiTarball = (files) => {
    const chunks = [];
    for (const { name, content, mode = 0o644 } of files) {
      const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
      const hdr = Buffer.alloc(512, 0);
      hdr.write(name, 0, Math.min(name.length, 100), 'utf8');
      hdr.write(mode.toString(8).padStart(7, '0') + '\0', 100, 'ascii');
      hdr.write('0000000\0', 108, 'ascii');
      hdr.write('0000000\0', 116, 'ascii');
      hdr.write(buf.length.toString(8).padStart(11, '0') + '\0', 124, 'ascii');
      hdr.write('00000000000\0', 136, 'ascii');
      hdr.fill(0x20, 148, 156);
      hdr.write('0', 156, 'ascii');
      hdr.write('ustar\0', 257, 'ascii');
      hdr.write('00', 263, 'ascii');
      let sum = 0;
      for (let i = 0; i < 512; i++) sum += hdr[i];
      hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'ascii');
      const pad = Buffer.alloc((512 - (buf.length % 512)) % 512, 0);
      chunks.push(hdr, buf, pad);
    }
    chunks.push(Buffer.alloc(1024, 0));
    return gzipSync(Buffer.concat(chunks));
  };

  const tgzA1 = makeMultiTarball([{ name: 'package/package.json', content: JSON.stringify({ name: 'pkg-sub', version: '1.0.0' }) }]);
  const tgzA2 = makeMultiTarball([{ name: 'package/package.json', content: JSON.stringify({ name: 'pkg-sub', version: '1.1.0' }) }]);
  const sha = (b) => 'sha512-' + createHash('sha512').update(b).digest('base64');
  const shaA1 = sha(tgzA1), shaA2 = sha(tgzA2);

  let publishA2 = false;
  let etagA = '"sub-a-v1"';
  let getPackumentCount = 0;
  let head304Count = 0;

  const srv = createServer((req, res) => {
    const base = `http://127.0.0.1:${srv.address().port}`;
    const u = req.url || '/';
    if (u === '/pkg-sub/-/pkg-sub-1.0.0.tgz') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(tgzA1); }
    if (u === '/pkg-sub/-/pkg-sub-1.1.0.tgz') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(tgzA2); }
    if (u === '/pkg-sub') {
      if (req.method === 'HEAD') {
        if (req.headers['if-none-match'] === etagA) { head304Count++; res.writeHead(304, { etag: etagA }); return res.end(); }
        res.writeHead(200, { 'content-type': 'application/json', etag: etagA, 'cache-control': 'no-store' });
        return res.end();
      }
      getPackumentCount++;
      const vers = { '1.0.0': { name: 'pkg-sub', version: '1.0.0', dist: { tarball: `${base}/pkg-sub/-/pkg-sub-1.0.0.tgz`, integrity: shaA1 } } };
      if (publishA2) vers['1.1.0'] = { name: 'pkg-sub', version: '1.1.0', dist: { tarball: `${base}/pkg-sub/-/pkg-sub-1.1.0.tgz`, integrity: shaA2 } };
      res.writeHead(200, { 'content-type': 'application/json', etag: etagA, 'cache-control': 'no-store' });
      return res.end(JSON.stringify({ name: 'pkg-sub', 'dist-tags': { latest: publishA2 ? '1.1.0' : '1.0.0' }, versions: vers }));
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => srv.close(() => resolve())));
  const regUrl = `http://127.0.0.1:${srv.address().port}`;

  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const npmCache = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'sub-a'), { recursive: true });

  const writeLocalTgz = async (codeTag, pkgVer = '1.0.0') => {
    const tgz = makeMultiTarball([
      { name: 'package/package.json', content: JSON.stringify({ name: 'local-pkg', version: pkgVer, main: 'index.js', bin: { 'local-cli': './cli.js' } }) },
      { name: 'package/index.js', content: `module.exports = ${JSON.stringify(codeTag)};\n` },
      { name: 'package/cli.js', content: `#!/usr/bin/env node\nconsole.log(${JSON.stringify('CLI:' + codeTag)});\n`, mode: 0o755 },
    ]);
    await writeFile(join(work, 'local.tgz'), tgz);
  };
  await writeLocalTgz('CODE_V1', '1.0.0');

  // Root package.json mirrors nested script indirection (root script -> sub-a -> pretest npm install --no-package-lock)
  await writeFile(join(work, 'package.json'), JSON.stringify({
    name: 't219-root',
    version: '1.0.0',
    scripts: {
      'sub:a:test': 'cd sub-a && npm test',
      'test:sub': 'npm run sub:a:test',
    },
  }, null, 2));
  await writeFile(join(work, 'sub-a', 'package.json'), JSON.stringify({
    name: 't219-sub-a',
    version: '1.0.0',
    dependencies: { 'pkg-sub': '^1.0.0', 'local-pkg': 'file:../local.tgz' },
    scripts: {
      pretest: 'node -e "require(\'fs\').rmSync(\'node_modules\',{recursive:true,force:true})" && npm install --no-package-lock',
      test: 'node -e "const fs=require(\'fs\'),cp=require(\'child_process\');const a=JSON.parse(fs.readFileSync(\'node_modules/pkg-sub/package.json\',\'utf8\')).version;const l=require(\'local-pkg\');const lv=JSON.parse(fs.readFileSync(\'node_modules/local-pkg/package.json\',\'utf8\')).version;const cli=cp.execFileSync(process.execPath,[\'node_modules/local-pkg/cli.js\'],{encoding:\'utf8\'}).trim();console.log(\'SUB_RES:\'+a+\':\'+l+\':\'+lv+\':\'+cli+\':H=\'+(process.env.BR_SUB_HELPER?1:0));"',
    },
  }, null, 2));
  await writeFile(join(work, '.github', 'workflows', 'ci.yml'), `name: T219NpmSub
on: [push, pull_request]
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      NPM_CONFIG_REGISTRY: ${JSON.stringify(regUrl)}
      NPM_CONFIG_CACHE: ${JSON.stringify(npmCache)}
      NPM_CONFIG_AUDIT: "false"
      NPM_CONFIG_FUND: "false"
    steps:
      - name: Run sub tests
        shell: ${SHELL}
        run: npm run test:sub
`);
  await initGitRepo(work);

  // Run 1 (cold): runs real npm install in sub-a, saves npm-sub-v1 slot + manifest
  const r1 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.ok(r1.stdout.includes('SUB_RES:1.0.0:CODE_V1:1.0.0:CLI:CODE_V1:H=1'), `Run 1 output mismatch: ${r1.stdout}`);
  const subDir = join(cdir, 'tool-caches', 'npm-sub-v1');
  const subEntries = await readdir(subDir);
  assert.ok(subEntries.some((f) => f.endsWith('.json')), `Run 1 must write npm-sub-v1 manifest: ${subEntries}`);

  // Run 2 (warm, identical local.tgz + registry): MUST hit ETag 304 with ZERO GETs!
  getPackumentCount = 0;
  head304Count = 0;
  const r2 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.ok(r2.stdout.includes('SUB_RES:1.0.0:CODE_V1:1.0.0:CLI:CODE_V1:H=1'), `Run 2 output mismatch: ${r2.stdout}`);
  assert.equal(head304Count, 1, `Run 2 must revalidate pkg-sub via HEAD 304, got ${head304Count}`);
  assert.equal(getPackumentCount, 0, `Run 2 hit must NOT issue GET packument requests, got ${getPackumentCount}`);

  // Run 3 (new code bytes inside local.tgz, same package.json version/deps/bin):
  // MUST STILL hit ETag 304 with 0 GETs AND extract the fresh local.tgz code!
  await writeLocalTgz('CODE_V2', '1.0.0');
  getPackumentCount = 0;
  head304Count = 0;
  const r3 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.ok(r3.stdout.includes('SUB_RES:1.0.0:CODE_V2:1.0.0:CLI:CODE_V2:H=1'), `Run 3 must pick up refreshed local.tgz code CODE_V2: ${r3.stdout}`);
  assert.equal(head304Count, 1, `Run 3 must hit ETag 304 for registry dep, got ${head304Count}`);
  assert.equal(getPackumentCount, 0, `Run 3 local.tgz code refresh must NOT issue GETs, got ${getPackumentCount}`);

  // Run 4 (live registry publishes pkg-sub@1.1.0): MUST miss HEAD 304, install 1.1.0, and publish new immutable slot!
  publishA2 = true;
  etagA = '"sub-a-v2"';
  getPackumentCount = 0;
  head304Count = 0;
  const r4 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  assert.ok(r4.stdout.includes('SUB_RES:1.1.0:CODE_V2:1.0.0:CLI:CODE_V2:H=1'), `Run 4 must install newly published pkg-sub@1.1.0: ${r4.stdout}`);
  assert.ok(getPackumentCount > 0, 'Run 4 live publish must fall back to real npm GETs');

  // Run 5 (warm at 1.1.0): MUST hit HEAD 304 with 0 GETs and return 1.1.0 (not stale 1.0.0 slot)!
  getPackumentCount = 0;
  head304Count = 0;
  const r5 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  assert.ok(r5.stdout.includes('SUB_RES:1.1.0:CODE_V2:1.0.0:CLI:CODE_V2:H=1'), `Run 5 must restore new 1.1.0 slot: ${r5.stdout}`);
  assert.equal(head304Count, 1, `Run 5 must hit HEAD 304 at 1.1.0, got ${head304Count}`);
  assert.equal(getPackumentCount, 0, `Run 5 must NOT issue GETs, got ${getPackumentCount}`);

  // Run 6 (local.tgz package.json version bump 1.0.0 -> 2.0.0): MUST rotate sub_sig and miss cache!
  await writeLocalTgz('CODE_V3', '2.0.0');
  getPackumentCount = 0;
  head304Count = 0;
  const r6 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r6.code, 0, r6.stderr + r6.stdout);
  assert.ok(r6.stdout.includes('SUB_RES:1.1.0:CODE_V3:2.0.0:CLI:CODE_V3:H=1'), `Run 6 must see 2.0.0 local.tgz: ${r6.stdout}`);
  assert.equal(head304Count, 0, 'Run 6 metadata change must rotate sub_sig (no 304 hit)');
  assert.ok(getPackumentCount > 0, 'Run 6 metadata change must run real npm');

  // Run 7 (pull_request event): MUST NOT inject npm-sub-bin wrapper!
  getPackumentCount = 0;
  head304Count = 0;
  const rPr = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--event', 'pull_request', '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(rPr.code, 0, rPr.stderr + rPr.stdout);
  assert.ok(rPr.stdout.includes(':H=0'), `PR must NOT inject BR_SUB_HELPER: ${rPr.stdout}`);
  assert.equal(head304Count, 0);
  assert.ok(getPackumentCount > 0);

  // Run 8 (SC11 guard: repo-local npm wrapper on PATH must NEVER be shadowed!)
  await mkdir(join(work, 'local-bin'), { recursive: true });
  if (isWin) {
    await writeFile(join(work, 'local-bin', 'npm.cmd'), '@echo off\r\necho LOCAL_NPM_SHIM_CALLED\r\n');
  } else {
    await writeFile(join(work, 'local-bin', 'npm'), '#!/bin/sh\necho LOCAL_NPM_SHIM_CALLED\n', { mode: 0o755 });
  }
  await writeFile(join(work, '.github', 'workflows', 'sc11.yml'), `name: T219SC11
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: node -e "const fs=require('fs'),p=require('path');fs.appendFileSync(process.env.GITHUB_PATH,p.join(process.env.GITHUB_WORKSPACE,'local-bin')+'\\n')"
      - shell: ${SHELL}
        run: npm run test:sub
`);
  const rSc = await runBr(['run', '.github/workflows/sc11.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(rSc.code, 0, rSc.stderr + rSc.stdout);
  assert.ok(rSc.stdout.includes('LOCAL_NPM_SHIM_CALLED'), `SC11 must never shadow workspace-local npm: ${rSc.stdout}`);
});

test('220. Default --cache multi-file npm/pnpm/yarn run & bare pnpm node --test/tsc unwrapping, and non-tainting cold Maven/dotnet build-cache coexistence with step/trace cache', async (t) => {
  // --- Part A: Default --cache (incl. Linux with br_trace enabled) unwraps multi-file npm/pnpm/yarn run & bare pnpm <script> ---
  const wNt = await mkWork(t);
  const cNt = await mkWork(t);
  await mkdir(join(wNt, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wNt, 'test', 'unit'), { recursive: true });
  await mkdir(join(wNt, 'node_modules', 'used-pkg'), { recursive: true });
  await mkdir(join(wNt, 'node_modules', 'unused-pkg'), { recursive: true });
  await writeFile(join(wNt, 'node_modules', 'used-pkg', 'package.json'), JSON.stringify({ name: 'used-pkg', version: '1.0.0', type: 'module', main: 'index.js' }));
  await writeFile(join(wNt, 'node_modules', 'used-pkg', 'index.js'), 'export const U = 100;\n');
  await writeFile(join(wNt, 'node_modules', 'unused-pkg', 'package.json'), JSON.stringify({ name: 'unused-pkg', version: '1.0.0', type: 'module', main: 'index.js' }));
  await writeFile(join(wNt, 'node_modules', 'unused-pkg', 'index.js'), 'export const Z = 1;\n');
  await writeFile(join(wNt, 'package-lock.json'), JSON.stringify({ name: 't219-nt', lockfileVersion: 3, packages: { 'node_modules/unused-pkg': { version: '1.0.0' } } }));
  await writeFile(join(wNt, 'package.json'), JSON.stringify({
    name: 't219-nt',
    version: '1.0.0',
    type: 'module',
    scripts: {
      'test:unit': 'node --test --test-reporter=spec test/unit/*.test.js',
      'test:specs': 'node --test test/specs.test.js',
      'test:hooked': 'node --test test/unit/*.test.js',
      'pretest:hooked': 'echo PRE_HOOK_RAN',
    },
  }));
  await writeFile(join(wNt, 'a.js'), 'export const A = 10;\n');
  await writeFile(join(wNt, 'b.js'), 'export const B = 20;\n');
  await writeFile(join(wNt, 'test', 'unit', 'a.test.js'),
    "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { A } from '../../a.js'; import { U } from 'used-pkg'; test('ua', () => { console.log('T219_A:' + process.env.npm_lifecycle_event); assert.equal(A + U, 110); });\n");
  await writeFile(join(wNt, 'test', 'unit', 'b.test.js'),
    "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { B } from '../../b.js'; test('ub', () => { console.log('T219_B:' + process.env.npm_lifecycle_event); assert.equal(B, 20); });\n");
  await writeFile(join(wNt, 'test', 'specs.test.js'),
    "import assert from 'node:assert/strict'; import { test } from 'node:test'; import { A } from '../a.js'; test('sp', () => { console.log('T219_SP'); assert.equal(A, 10); });\n");
  await initGitRepo(wNt);

  await writeFile(join(wNt, '.github', 'workflows', 'nt.yml'), `name: T219Nt
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run test:unit
      - shell: ${SHELL}
        run: pnpm test:unit
`);
  const r1 = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', '--cache-dir', cNt]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.match(r1.stdout, /0\/2 test files cached, ran 2 affected/, `npm run test:unit must unwrap on default --cache: ${r1.stdout}`);
  assert.match(r1.stdout, /2\/2 test files cached, ran 0 affected/, `bare pnpm test:unit must unwrap and hit cache from step 1: ${r1.stdout}`);
  assert.ok(r1.stdout.includes('T219_A:test:unit'), `npm_lifecycle_event must be preserved: ${r1.stdout}`);

  await writeFile(join(wNt, 'b.js'), '// edited\nexport const B = 20;\n');
  const r2 = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', '--cache-dir', cNt]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.match(r2.stdout, /1\/2 test files cached, ran 1 affected/, `partial edit must cache untouched test file on default --cache: ${r2.stdout}`);
  assert.match(r2.stdout, /2\/2 test files cached, ran 0 affected/, `bare pnpm test:unit must hit both cached files: ${r2.stdout}`);
  assert.ok(r2.stdout.includes('T219_A:test:unit'), `cached test file must replay stdout byte-identically: ${r2.stdout}`);

  await writeFile(join(wNt, 'a.js'), 'export const A = 999;\n');
  const r3 = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', '--cache-dir', cNt]);
  assert.notEqual(r3.code, 0, `breaking a.js must invalidate cache and fail: ${r3.stdout}`);
  await writeFile(join(wNt, 'a.js'), 'export const A = 10;\n');

  // Lockfile + unused node_modules bump MUST keep both tests cached; modifying imported node_modules/used-pkg MUST invalidate ONLY a.test.js!
  await writeFile(join(wNt, 'package-lock.json'), JSON.stringify({ name: 't219-nt', lockfileVersion: 3, packages: { 'node_modules/unused-pkg': { version: '2.0.0' } } }));
  await writeFile(join(wNt, 'node_modules', 'unused-pkg', 'index.js'), 'export const Z = 2;\n');
  const rLock = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', '--cache-dir', cNt]);
  assert.equal(rLock.code, 0, rLock.stderr + rLock.stdout);
  assert.match(rLock.stdout, /2\/2 test files cached, ran 0 affected/, `unrelated lockfile + unused node_modules bump must stay cached: ${rLock.stdout}`);

  await writeFile(join(wNt, 'node_modules', 'used-pkg', 'index.js'), 'export const U = 999;\n');
  const rUsed = await runBr(['run', '.github/workflows/nt.yml', '-C', wNt, '--cache', '--cache-dir', cNt]);
  assert.notEqual(rUsed.code, 0, `breaking imported node_modules/used-pkg must invalidate a.test.js and fail: ${rUsed.stdout}`);
  assert.match(rUsed.stdout, /1\/2 test files cached, ran 1 affected/, `only a.test.js (importing used-pkg) must miss while b.test.js stays cached: ${rUsed.stdout}`);
  await writeFile(join(wNt, 'node_modules', 'used-pkg', 'index.js'), 'export const U = 100;\n');

  await writeFile(join(wNt, '.github', 'workflows', 'hooked.yml'), `name: T219Hooked
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run test:hooked
`);
  const rh = await runBr(['run', '.github/workflows/hooked.yml', '-C', wNt, '--cache', '--cache-dir', cNt]);
  assert.equal(rh.code, 0, rh.stderr + rh.stdout);
  assert.ok(rh.stdout.includes('PRE_HOOK_RAN'), `pretest:hooked must run (not unwrapped): ${rh.stdout}`);
  assert.ok(!rh.stdout.includes('[bloodrun test-cache]'), `hooked script must fail closed out of node --test accel: ${rh.stdout}`);

  if (!isWin) {
    const cTr = await mkWork(t);
    await writeFile(join(wNt, '.github', 'workflows', 'single.yml'), `name: T219Single
on: push
jobs:
  test:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: npm run test:specs
`);
    const rs = await runBr(['run', '.github/workflows/single.yml', '-C', wNt, '--cache', '--cache-dir', cTr]);
    assert.equal(rs.code, 0, rs.stderr + rs.stdout);
    assert.ok(!rs.stdout.includes('[bloodrun test-cache]'), `single-file small npm run test:specs must still yield to Linux br_trace: ${rs.stdout}`);
  }

  // --- Part B: Bare `pnpm <script>` unwraps to `tsc --noEmit --incremental` ---
  const wTs = await mkWork(t);
  const cTs = await mkWork(t);
  await mkdir(join(wTs, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wTs, 'node_modules', '.bin'), { recursive: true });
  await writeFile(join(wTs, 'package.json'), JSON.stringify({
    name: 't219-ts',
    version: '1.0.0',
    scripts: { typecheck: 'tsc --noEmit' },
  }));
  await writeFile(join(wTs, 'tsconfig.json'), JSON.stringify({ compilerOptions: { strict: true, noEmit: true } }));
  const tscStub = join(wTs, 'tsc-stub.mjs');
  await writeFile(tscStub, `
import { existsSync, writeFileSync } from 'node:fs';
const args = process.argv.slice(2);
const i = args.indexOf('--tsBuildInfoFile');
const bi = i >= 0 ? args[i + 1] : '';
const reused = !!(bi && existsSync(bi));
if (bi) writeFileSync(bi, 'bi-v1');
console.log('TSC_T219:' + (reused ? 'REUSED' : 'COLD') + '|INC=' + args.includes('--incremental'));
`);
  if (isWin) {
    await writeFile(join(wTs, 'node_modules', '.bin', 'tsc.cmd'), `@echo off\r\n"${process.execPath}" "${tscStub}" %*\r\n`);
  } else {
    await writeFile(join(wTs, 'node_modules', '.bin', 'tsc'), `#!/bin/sh\nexec "${process.execPath}" "${tscStub}" "$@"\n`, { mode: 0o755 });
  }
  await initGitRepo(wTs);
  await writeFile(join(wTs, '.github', 'workflows', 'ts.yml'), `name: T219Ts
on: push
jobs:
  tc:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: pnpm typecheck
`);
  const t1 = await runBr(['run', '.github/workflows/ts.yml', '-C', wTs, '--cache', '--cache-dir', cTs]);
  assert.equal(t1.code, 0, t1.stderr + t1.stdout);
  assert.ok(t1.stdout.includes('TSC_T219:COLD|INC=true'), `bare pnpm typecheck must accelerate tsc --incremental: ${t1.stdout}`);
  await writeFile(join(wTs, 'dummy.ts'), 'export const x = 1;\n');
  const t2 = await runBr(['run', '.github/workflows/ts.yml', '-C', wTs, '--cache', '--cache-dir', cTs]);
  assert.equal(t2.code, 0, t2.stderr + t2.stdout);
  assert.ok(t2.stdout.includes('TSC_T219:REUSED|INC=true'), `bare pnpm typecheck must reuse tsbuildinfo: ${t2.stdout}`);

  // --- Part C: Cold Maven local target/ attach does NOT taint Run A, preserving terminal step-cache hits on sibling edits while still reusing target/ on Java source edits ---
  const wMv = await mkWork(t);
  const cMv = await mkWork(t);
  const mvnBin = await mkWork(t);
  await mkdir(join(wMv, '.github', 'workflows'), { recursive: true });
  await mkdir(join(wMv, 'src'), { recursive: true });
  await writeFile(join(wMv, 'pom.xml'), '<project><modelVersion>4.0.0</modelVersion><artifactId>t219</artifactId></project>\n');
  await writeFile(join(wMv, 'src', 'App.java'), 'class App { int v = 1; }\n');
  await writeFile(join(wMv, '.github', 'workflows', 'other.yml'), 'name: Other\non: push\njobs:\n  o:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo v1\n');
  const mvnStub = join(mvnBin, 'mvn-stub.mjs');
  await writeFile(mvnStub, `
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
const warm = existsSync('target/classes/stamp.txt');
mkdirSync('target/classes', { recursive: true });
for (let i = 0; i < 80; i++) writeFileSync('target/classes/C' + i + '.class', 'cls');
writeFileSync('target/classes/stamp.txt', 'ok');
console.log('MVN_T219:' + (warm ? 'WARM_TARGET' : 'COLD_TARGET'));
`);
  if (isWin) {
    await writeFile(join(mvnBin, 'mvn.cmd'), `@echo off\r\n"${process.execPath}" "${mvnStub}" %*\r\n`);
  } else {
    await writeFile(join(mvnBin, 'mvn'), `#!/bin/sh\nexec "${process.execPath}" "${mvnStub}" "$@"\n`, { mode: 0o755 });
  }
  await writeFile(join(wMv, '.github', 'workflows', 'mvn.yml'), `name: T219Mvn
on: push
jobs:
  build:
    runs-on: ${RUNS_ON}
    steps:
      - shell: ${SHELL}
        run: mvn verify -B --file pom.xml
`);
  await initGitRepo(wMv);
  const pathKey = Object.keys(process.env).find(k => k.toLowerCase() === 'path') || 'PATH';
  const sep = isWin ? ';' : ':';
  const mvnEnv = { ...process.env, [pathKey]: `${mvnBin}${sep}${process.env[pathKey] || ''}` };

  // Run 1 (cold): runs mvn, saves BOTH term_ckey AND maven-target slot!
  const m1 = await runBr(['run', '.github/workflows/mvn.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv, '--json'], { env: mvnEnv });
  assert.equal(m1.code, 0, m1.stderr + m1.stdout);
  const mj1 = JSON.parse(m1.stdout).workflows[0].jobs[0];
  assert.equal(mj1.steps[0].cached, false);

  // Run 2 (edit ONLY unrelated sibling workflow other.yml): MUST hit terminal excl-hash step cache (NOT re-run mvn)!
  await writeFile(join(wMv, '.github', 'workflows', 'other.yml'), 'name: Other\non: push\njobs:\n  o:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo v2\n');
  const m2 = await runBr(['run', '.github/workflows/mvn.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv, '--json'], { env: mvnEnv });
  assert.equal(m2.code, 0, m2.stderr + m2.stdout);
  const mj2 = JSON.parse(m2.stdout).workflows[0].jobs[0];
  assert.equal(mj2.steps[0].cached, true, `sibling workflow edit must hit terminal step cache despite cold Maven target/ attach: ${m2.stdout}`);

  // Run 3 (edit Java source src/App.java): MUST miss step cache AND move in cached target/ (WARM_TARGET)!
  await writeFile(join(wMv, 'src', 'App.java'), 'class App { int v = 2; }\n');
  const m3 = await runBr(['run', '.github/workflows/mvn.yml', '-C', wMv, '--cache', '--isolate-jobs', '--cache-dir', cMv], { env: mvnEnv });
  assert.equal(m3.code, 0, m3.stderr + m3.stdout);
  assert.ok(m3.stdout.includes('MVN_T219:WARM_TARGET'), `Java source edit must miss step cache and reuse cached Maven target/: ${m3.stdout}`);
});

test('221. Native check-latest strong-ETag 304 fast-path and cold->warm clean-setup parity for setup-node', async (t) => {
  const { createServer } = await import('node:http');
  const { copyFileSync } = await import('node:fs');

  let curVer = '20.19.1';
  let curEtag = '"node-idx-v1"';
  let getCount = 0;
  let head304Count = 0;
  let head200Count = 0;

  const srv = createServer((req, res) => {
    const u = req.url || '/';
    if (u === '/dist/index.json') {
      if (req.method === 'HEAD') {
        if (req.headers['if-none-match'] === curEtag && !curEtag.startsWith('W/')) {
          head304Count++;
          res.writeHead(304, { etag: curEtag });
          return res.end();
        }
        head200Count++;
        res.writeHead(200, { 'content-type': 'application/json', etag: curEtag, 'cache-control': 'no-store' });
        return res.end();
      }
      getCount++;
      const body = JSON.stringify([{ version: `v${curVer}`, lts: 'Iron' }]);
      res.writeHead(200, { 'content-type': 'application/json', etag: curEtag, 'cache-control': 'no-store' });
      return res.end(body);
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => srv.close(() => resolve())));
  const mirrorUrl = `http://127.0.0.1:${srv.address().port}`;

  const work = await mkWork(t);
  const cdir = await mkWork(t);
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const snRef = 'v7';
  const snKey = createHash('sha256').update(`actions/setup-node@${snRef}`).digest('hex');
  const snGen = join(cdir, 'actions', snKey, 'gen1');
  await mkdir(snGen, { recursive: true });
  await writeFile(join(cdir, 'actions', snKey, 'CURRENT'), 'gen1');
  await writeFile(join(snGen, '.bloodrun-ready'), '1');

  await writeFile(join(snGen, 'action.yml'), `name: FakeSetupNodeV7
inputs:
  node-version:
    required: false
  check-latest:
    required: false
  mirror:
    required: false
  force-mirror:
    required: false
runs:
  using: node20
  main: index.js
  post: post.js
`);
  await writeFile(join(snGen, 'index.js'), `
const fs = require('fs'), path = require('path'), http = require('http');
const mirror = (process.env.INPUT_MIRROR || '').replace(/\\/+$/, '');
const tc = process.env.RUNNER_TOOL_CACHE;
const arch = ${JSON.stringify(arch)};
const isWin = process.platform === 'win32';
const realNode = ${JSON.stringify(process.execPath)};
http.get(mirror + '/dist/index.json', (res) => {
  let raw = '';
  res.on('data', (d) => raw += d);
  res.on('end', () => {
    const arr = JSON.parse(raw);
    const v = String(arr[0].version).replace(/^v/, '');
    const binDir = isWin ? path.join(tc, 'node', v, arch) : path.join(tc, 'node', v, arch, 'bin');
    fs.mkdirSync(binDir, { recursive: true });
    if (isWin) {
      const dst = path.join(binDir, 'node.exe');
      if (!fs.existsSync(dst)) fs.copyFileSync(realNode, dst);
    } else {
      const dst = path.join(binDir, 'node');
      fs.writeFileSync(dst, '#!/bin/sh\\nif [ "$1" = "-v" ] || [ "$1" = "--version" ]; then echo "v' + v + '"; exit 0; fi\\nexec ' + JSON.stringify(realNode) + ' "$@"\\n', { mode: 0o755 });
    }
    fs.appendFileSync(process.env.GITHUB_PATH, binDir + '\\n');
    fs.appendFileSync(process.env.GITHUB_OUTPUT, 'node-version=v' + v + '\\n');
    console.log('EXT_MAIN_RAN:v' + v);
  });
}).on('error', (e) => { console.error(e); process.exit(1); });
`);
  await writeFile(join(snGen, 'post.js'), `console.log('EXT_POST_RAN');\n`);

  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await writeFile(join(work, 'app.txt'), 'hello\n');
  const mkWf = (extraEnv = '') => `name: T220SetupLatest
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    outputs:
      nv: \${{ steps.sn.outputs.node-version }}
      down: \${{ steps.chk.outputs.v }}
    steps:
      - uses: actions/checkout@v4
      - id: sn
        uses: actions/setup-node@${snRef}${extraEnv}
        with:
          node-version: "20"
          check-latest: true
          mirror: ${JSON.stringify(mirrorUrl)}
          force-mirror: true
      - id: chk
        shell: ${SHELL}
        run: ${isWin
          ? `$v = (node -v).Trim(); Add-Content -Path $env:GITHUB_OUTPUT -Value ("v=" + $v + ":" + "${'${{ steps.sn.outputs.node-version }}'}")`
          : `echo "v=$(node -v):\${{ steps.sn.outputs.node-version }}" >> "$GITHUB_OUTPUT"`}
`;
  await writeFile(join(work, '.github', 'workflows', 'ci.yml'), mkWf());
  await initGitRepo(work);

  // Run 1 (cold): external setup-node runs, pre/post captures strong ETag, downstream step saves cleanly!
  const r1 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const j1 = JSON.parse(r1.stdout).workflows[0].jobs[0];
  assert.equal(j1.outputs.nv, 'v20.19.1');
  assert.equal(j1.steps[2].cached, false);
  assert.equal(getCount, 1, `Run 1 cold must GET index.json once, got ${getCount}`);
  const slDir = join(cdir, 'tool-caches', 'setup-latest-v1');
  const slFiles = await readdir(slDir);
  assert.ok(slFiles.some((f) => f.endsWith('.txt')), `Run 1 must save setup-latest-v1 manifest: ${slFiles}`);

  // Run 2 (warm, unchanged ETag): MUST hit 304 fast-path natively (0 GETs, skips post hook!) AND downstream step MUST hit step-cache!
  getCount = 0;
  head304Count = 0;
  head200Count = 0;
  const r2 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const j2 = JSON.parse(r2.stdout).workflows[0].jobs[0];
  assert.equal(j2.outputs.nv, 'v20.19.1');
  assert.equal(head304Count, 1, `Run 2 must revalidate manifest via HEAD 304, got ${head304Count}`);
  assert.equal(getCount, 0, `Run 2 304 hit must NOT issue GET, got ${getCount}`);
  assert.equal(j2.steps.some((s) => String(s.name || '').startsWith('Post ')), false, `Run 2 304 hit must skip external post hook: ${JSON.stringify(j2.steps)}`);
  assert.equal(j2.steps[2].cached, true, `Run 2 downstream step must hit step-cache across cold external -> warm native setup-node: ${JSON.stringify(j2.steps)}`);

  // Run 3 (upstream releases 20.19.2 with new ETag): HEAD returns 200 -> MUST miss fast-path and install 20.19.2!
  curVer = '20.19.2';
  curEtag = '"node-idx-v2"';
  getCount = 0;
  head304Count = 0;
  head200Count = 0;
  const r3 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  const j3 = JSON.parse(r3.stdout).workflows[0].jobs[0];
  assert.equal(j3.outputs.nv, 'v20.19.2', `Run 3 must pick up newly released v20.19.2: ${JSON.stringify(j3)}`);
  assert.equal(getCount, 1, `Run 3 ETag change must re-run external action GET, got ${getCount}`);

  // Run 4 (warm at 20.19.2): MUST hit 304 with 0 GETs and return v20.19.2!
  getCount = 0;
  head304Count = 0;
  const r4 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  const j4 = JSON.parse(r4.stdout).workflows[0].jobs[0];
  assert.equal(j4.outputs.nv, 'v20.19.2');
  assert.equal(head304Count, 1);
  assert.equal(getCount, 0);

  // Run 5 (fail-closed on HTTP_PROXY in step env): MUST bypass setup-latest 304 hit!
  await writeFile(join(work, '.github', 'workflows', 'proxy.yml'), mkWf('\n        env:\n          HTTP_PROXY: http://127.0.0.1:9'));
  getCount = 0;
  head304Count = 0;
  const r5 = await runBr(['run', '.github/workflows/proxy.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir, '--json']);
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  assert.equal(head304Count, 0, 'HTTP_PROXY must fail closed and bypass setup-latest fast-path');
  assert.equal(getCount, 1);

  // Run 6 (fail-closed on weak ETag W/"..."): MUST NOT save manifest!
  const cdirWeak = await mkWork(t);
  await mkdir(join(cdirWeak, 'actions', snKey, 'gen1'), { recursive: true });
  await writeFile(join(cdirWeak, 'actions', snKey, 'CURRENT'), 'gen1');
  await writeFile(join(cdirWeak, 'actions', snKey, 'gen1', '.bloodrun-ready'), '1');
  copyFileSync(join(snGen, 'action.yml'), join(cdirWeak, 'actions', snKey, 'gen1', 'action.yml'));
  copyFileSync(join(snGen, 'index.js'), join(cdirWeak, 'actions', snKey, 'gen1', 'index.js'));
  copyFileSync(join(snGen, 'post.js'), join(cdirWeak, 'actions', snKey, 'gen1', 'post.js'));
  curEtag = 'W/"weak-v1"';
  getCount = 0;
  head304Count = 0;
  const r6 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdirWeak, '--json']);
  assert.equal(r6.code, 0, r6.stderr + r6.stdout);
  assert.equal(existsSync(join(cdirWeak, 'tool-caches', 'setup-latest-v1')), false, 'weak ETag must fail closed and never save setup-latest manifest');
});

test('222. PyPI Simple API ETag-304 warm cache for pip install with editable .pth relocation, live publish invalidation, PR/SC11 guards', async (t) => {
  const { createServer } = await import('node:http');
  const pyCmd = isWin ? 'python' : 'python3';
  const venvDir = await mkWork(t);
  const mkVenv = spawnSync(pyCmd, ['-m', 'venv', '--without-pip', venvDir], { encoding: 'utf8', timeout: 30000 });
  assert.equal(mkVenv.status, 0, `venv --without-pip failed: ${mkVenv.stderr}${mkVenv.stdout}`);
  const venvBin = join(venvDir, isWin ? 'Scripts' : 'bin');
  const venvPy = join(venvBin, isWin ? 'python.exe' : 'python3');
  const spProbe = spawnSync(venvPy, ['-c', 'import sysconfig; print(sysconfig.get_path("purelib"))'], { encoding: 'utf8', timeout: 15000 });
  assert.equal(spProbe.status, 0, spProbe.stderr);
  const sitePackages = spProbe.stdout.trim();

  let pkgAVer = '1.0.0';
  let etagA = '"pypi-a-v1"';
  const etagB = '"pypi-b-v1"';
  let getCount = 0;
  let head304Count = 0;

  const srv = createServer((req, res) => {
    const u = req.url || '/';
    const servePkg = (name, ver, etag) => {
      if (req.method === 'HEAD') {
        if (req.headers['if-none-match'] === etag) { head304Count++; res.writeHead(304, { etag }); return res.end(); }
        res.writeHead(200, { 'content-type': 'application/vnd.pypi.simple.v1+json', etag, 'cache-control': 'no-store' });
        return res.end();
      }
      getCount++;
      const body = JSON.stringify({ meta: { 'api-version': '1.1' }, name, versions: [ver], files: [{ filename: `${name}-${ver}-py3-none-any.whl`, 'upload-time': '2025-01-01T00:00:00Z' }] });
      res.writeHead(200, { 'content-type': 'application/vnd.pypi.simple.v1+json', etag, 'cache-control': 'no-store' });
      return res.end(body);
    };
    if (u === '/simple/pkg-a/' || u === '/simple/pkg-a') return servePkg('pkg-a', pkgAVer, etagA);
    if (u === '/simple/pkg-b/' || u === '/simple/pkg-b') return servePkg('pkg-b', '2.0.0', etagB);
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => srv.close(() => resolve())));
  const idxUrl = `http://127.0.0.1:${srv.address().port}/simple`;

  // Real PEP 376 / PEP 660 installer stub inside the isolated venv (outside workspace) so this test runs
  // offline on both Windows and minimal Linux hosts without ensurepip.
  const pipImpl = join(venvBin, 'br-fake-pip.mjs');
  await writeFile(pipImpl, `
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const sp = ${JSON.stringify(sitePackages)};
const idx = (process.env.PIP_INDEX_URL || '').replace(/\\/+$/, '');
const args = process.argv.slice(2);
if (args[0] !== 'install') process.exit(0);

const fetchJson = (u) => new Promise((resolve, reject) => {
  http.get(u, { headers: { accept: 'application/vnd.pypi.simple.v1+json' } }, (r) => {
    let d = '';
    r.on('data', (c) => d += c);
    r.on('end', () => r.statusCode === 200 ? resolve(JSON.parse(d)) : reject(new Error('HTTP ' + r.statusCode + ' ' + u)));
  }).on('error', reject);
});
const h376 = (buf) => 'sha256=' + crypto.createHash('sha256').update(buf).digest('base64').replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
const norm = (s) => s.trim().toLowerCase().replace(/[-_.]+/g, '-');

const reqs = [];
const eds = [];
let upgrade = false;
const parseFile = (fp) => {
  const txt = fs.readFileSync(fp, 'utf8');
  for (const rl of txt.split(/\\r?\\n/)) {
    const ln = rl.replace(/#.*$/, '').trim();
    if (!ln) continue;
    if (ln.startsWith('-e ')) eds.push(path.resolve(path.dirname(fp), ln.slice(3).trim()));
    else reqs.push(ln);
  }
};
for (let i = 1; i < args.length; i++) {
  const a = args[i];
  if (a === '-U' || a === '--upgrade') upgrade = true;
  else if (a === '-r' || a === '--requirement') parseFile(path.resolve(args[++i]));
  else if (a === '-e' || a === '--editable') eds.push(path.resolve(args[++i]));
  else if (!a.startsWith('-')) reqs.push(a);
}

for (const r of reqs) {
  const nm = norm(r.split(/[=<>!~\\[]/)[0]);
  const modNm = nm.replace(/-/g, '_');
  // Remove old dist-info for this package if upgrading or reinstalling
  for (const ent of fs.readdirSync(sp)) {
    if (ent.toLowerCase().startsWith(modNm + '-') && ent.endsWith('.dist-info')) {
      fs.rmSync(path.join(sp, ent), { recursive: true, force: true });
    }
  }
  const doc = await fetchJson(idx + '/' + nm + '/');
  const ver = doc.versions[doc.versions.length - 1];
  const pyCode = Buffer.from('VER = ' + JSON.stringify(ver) + '\\n', 'utf8');
  fs.writeFileSync(path.join(sp, modNm + '.py'), pyCode);
  const di = modNm + '-' + ver + '.dist-info';
  const dp = path.join(sp, di);
  fs.mkdirSync(dp, { recursive: true });
  const meta = Buffer.from('Metadata-Version: 2.1\\nName: ' + nm + '\\nVersion: ' + ver + '\\n', 'utf8');
  fs.writeFileSync(path.join(dp, 'METADATA'), meta);
  fs.writeFileSync(path.join(dp, 'INSTALLER'), 'pip\\n');
  const rec = [
    modNm + '.py,' + h376(pyCode) + ',' + pyCode.length,
    di + '/METADATA,' + h376(meta) + ',' + meta.length,
    di + '/RECORD,,',
  ].join('\\n') + '\\n';
  fs.writeFileSync(path.join(dp, 'RECORD'), rec);
}

for (const edAbs of eds) {
  const pp = fs.readFileSync(path.join(edAbs, 'pyproject.toml'), 'utf8');
  const nm = (pp.match(/name\\s*=\\s*"([^"]+)"/) || [, 'myed'])[1];
  const ver = (pp.match(/version\\s*=\\s*"([^"]+)"/) || [, '0.1.0'])[1];
  const modNm = nm.replace(/-/g, '_');
  for (const ent of fs.readdirSync(sp)) {
    if (ent.toLowerCase().startsWith(modNm + '-') && ent.endsWith('.dist-info')) {
      fs.rmSync(path.join(sp, ent), { recursive: true, force: true });
    }
  }
  const pthName = '_' + modNm + '.pth';
  const pthBuf = Buffer.from(edAbs + '\\n', 'utf8');
  fs.writeFileSync(path.join(sp, pthName), pthBuf);
  const di = modNm + '-' + ver + '.dist-info';
  const dp = path.join(sp, di);
  fs.mkdirSync(dp, { recursive: true });
  const meta = Buffer.from('Metadata-Version: 2.1\\nName: ' + nm + '\\nVersion: ' + ver + '\\n', 'utf8');
  const duBuf = Buffer.from(JSON.stringify({ dir_info: { editable: true }, url: pathToFileURL(edAbs).href }), 'utf8');
  fs.writeFileSync(path.join(dp, 'METADATA'), meta);
  fs.writeFileSync(path.join(dp, 'direct_url.json'), duBuf);
  fs.writeFileSync(path.join(dp, 'INSTALLER'), 'pip\\n');
  const rec = [
    pthName + ',' + h376(pthBuf) + ',' + pthBuf.length,
    di + '/METADATA,' + h376(meta) + ',' + meta.length,
    di + '/direct_url.json,' + h376(duBuf) + ',' + duBuf.length,
    di + '/RECORD,,',
  ].join('\\n') + '\\n';
  fs.writeFileSync(path.join(dp, 'RECORD'), rec);
}
`);
  if (isWin) {
    await writeFile(join(venvBin, 'pip.cmd'), `@echo off\r\n"${process.execPath}" "${pipImpl}" %*\r\nexit /b %ERRORLEVEL%\r\n`);
    await writeFile(join(venvBin, 'pip'), `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(pipImpl)} "$@"\n`, { mode: 0o755 });
  } else {
    await writeFile(join(venvBin, 'pip'), `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(pipImpl)} "$@"\n`, { mode: 0o755 });
  }

  const work = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(work, '.github', 'workflows'), { recursive: true });
  await mkdir(join(work, 'myed'), { recursive: true });
  await writeFile(join(work, 'pyproject.toml'), '[project]\nname = "myed"\nversion = "0.1.0"\n');
  await writeFile(join(work, 'myed', '__init__.py'), 'TAG = "CODE_V1"\n');
  await writeFile(join(work, 'requirements.txt'), '-e .\npkg-a>=1.0.0\n');
  await writeFile(join(work, 'check.py'), [
    'import os, pkg_a, myed',
    'b = None',
    'try:',
    '    import pkg_b',
    '    b = pkg_b.VER',
    'except Exception:',
    '    pass',
    'print("PIP_RES:" + pkg_a.VER + ":" + myed.TAG + ":" + str(b) + ":H=" + ("1" if os.environ.get("BR_PIP_HELPER") else "0"))',
    '',
  ].join('\n'));
  const pathSep = isWin ? ';' : ':';
  await writeFile(join(work, '.github', 'workflows', 'ci.yml'), `name: T221PipEtag
on: [push, pull_request]
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      PIP_INDEX_URL: ${JSON.stringify(idxUrl)}
      PATH: ${JSON.stringify(venvBin + pathSep + (process.env.PATH || ''))}
    steps:
      - name: Install dependencies
        shell: ${SHELL}
        run: |
          pip install -U pkg-a
          pip install -r requirements.txt
          ${isWin ? 'python' : 'python3'} check.py
`);
  await initGitRepo(work);

  // Run 1 (cold): runs real pip, installs pkg-a 1.0.0 + editable myed, saves pip-etag-v1 manifests
  const r1 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.ok(r1.stdout.includes('PIP_RES:1.0.0:CODE_V1:None:H=1'), `Run 1 mismatch: ${r1.stdout}`);
  assert.ok(getCount >= 2, `Run 1 cold must GET from mock PyPI, got ${getCount}`);
  const pipCacheDir = join(cdir, 'tool-caches', 'pip-etag-v1');
  const manFiles = await readdir(pipCacheDir);
  assert.ok(manFiles.filter((f) => f.endsWith('.json')).length >= 2, `Run 1 must save manifests for both pip install calls: ${manFiles}`);

  // Run 2 (warm, edited myed code CODE_V2 in NEW isolated workspace, unchanged pyproject.toml/requirements.txt & PyPI ETags):
  // MUST hit HEAD 304 with ZERO GETs AND relocate _myed.pth so Python imports CODE_V2!
  await writeFile(join(work, 'myed', '__init__.py'), 'TAG = "CODE_V2"\n');
  getCount = 0;
  head304Count = 0;
  const r2 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.ok(r2.stdout.includes('PIP_RES:1.0.0:CODE_V2:None:H=1'), `Run 2 must relocate editable .pth and see CODE_V2: ${r2.stdout}`);
  assert.equal(head304Count, 2, `Run 2 must revalidate both pip installs via HEAD 304, got ${head304Count}`);
  assert.equal(getCount, 0, `Run 2 304 hit must NOT issue GETs, got ${getCount}`);

  // Run 3 (live PyPI publishes pkg-a 1.1.0 with new ETag): MUST miss 304, upgrade to 1.1.0, and update manifest!
  pkgAVer = '1.1.0';
  etagA = '"pypi-a-v2"';
  getCount = 0;
  head304Count = 0;
  const r3 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r3.code, 0, r3.stderr + r3.stdout);
  assert.ok(r3.stdout.includes('PIP_RES:1.1.0:CODE_V2:None:H=1'), `Run 3 must upgrade to pkg-a 1.1.0: ${r3.stdout}`);
  assert.ok(getCount >= 2, `Run 3 live publish must run real pip GETs, got ${getCount}`);

  // Run 4 (warm at 1.1.0): MUST hit HEAD 304 with ZERO GETs!
  getCount = 0;
  head304Count = 0;
  const r4 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r4.code, 0, r4.stderr + r4.stdout);
  assert.ok(r4.stdout.includes('PIP_RES:1.1.0:CODE_V2:None:H=1'), `Run 4 must keep 1.1.0 on 304 hit: ${r4.stdout}`);
  assert.equal(head304Count, 2);
  assert.equal(getCount, 0);

  // Run 5 (requirements.txt edited to add pkg-b==2.0.0): MUST rotate pipSig and install pkg-b!
  await writeFile(join(work, 'requirements.txt'), '-e .\npkg-a>=1.0.0\npkg-b==2.0.0\n');
  getCount = 0;
  head304Count = 0;
  const r5 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r5.code, 0, r5.stderr + r5.stdout);
  assert.ok(r5.stdout.includes('PIP_RES:1.1.0:CODE_V2:2.0.0:H=1'), `Run 5 must install pkg-b 2.0.0: ${r5.stdout}`);
  assert.ok(getCount >= 2, `Run 5 requirements.txt edit must run real pip for -r requirements.txt, got ${getCount}`);

  // Run 6 (uninstall pkg-a from site-packages externally): MUST detect missing dist and reinstall!
  for (const ent of await readdir(sitePackages)) {
    if (ent.startsWith('pkg_a')) await rm(join(sitePackages, ent), { recursive: true, force: true });
  }
  getCount = 0;
  head304Count = 0;
  const r6 = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(r6.code, 0, r6.stderr + r6.stdout);
  assert.ok(r6.stdout.includes('PIP_RES:1.1.0:CODE_V2:2.0.0:H=1'), `Run 6 must repair missing site-packages dist: ${r6.stdout}`);
  assert.equal(getCount, 1, `Run 6 line 1 must repair missing pkg-a via real pip (1 GET), got ${getCount}`);
  assert.equal(head304Count, 2, `Run 6 line 2 must hit 304 for pkg-a + pkg-b once line 1 repairs pkg-a, got ${head304Count}`);

  // Run 7 (pull_request event): MUST NOT inject pip-sub-bin wrapper!
  getCount = 0;
  head304Count = 0;
  const rPr = await runBr(['run', '.github/workflows/ci.yml', '-C', work, '--event', 'pull_request', '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(rPr.code, 0, rPr.stderr + rPr.stdout);
  assert.ok(rPr.stdout.includes(':H=0'), `PR must NOT inject BR_PIP_HELPER: ${rPr.stdout}`);
  assert.equal(head304Count, 0);
  assert.ok(getCount >= 2);

  // Run 8 (SC11 guard: repo-local pip wrapper on GITHUB_PATH must NEVER be shadowed!)
  await mkdir(join(work, 'local-bin'), { recursive: true });
  if (isWin) {
    await writeFile(join(work, 'local-bin', 'pip.cmd'), '@echo off\r\necho LOCAL_PIP_SHIM_CALLED\r\n');
  } else {
    await writeFile(join(work, 'local-bin', 'pip'), '#!/bin/sh\necho LOCAL_PIP_SHIM_CALLED\n', { mode: 0o755 });
  }
  await writeFile(join(work, '.github', 'workflows', 'sc11.yml'), `name: T221SC11
on: push
jobs:
  j:
    runs-on: ${RUNS_ON}
    env:
      PATH: ${JSON.stringify(venvBin + pathSep + (process.env.PATH || ''))}
    steps:
      - shell: ${SHELL}
        run: node -e "const fs=require('fs'),p=require('path');fs.appendFileSync(process.env.GITHUB_PATH,p.join(process.env.GITHUB_WORKSPACE,'local-bin')+'\\n')"
      - shell: ${SHELL}
        run: pip install -r requirements.txt
`);
  const rSc = await runBr(['run', '.github/workflows/sc11.yml', '-C', work, '--cache', '--isolate-jobs', '--cache-dir', cdir]);
  assert.equal(rSc.code, 0, rSc.stderr + rSc.stdout);
  assert.ok(rSc.stdout.includes('LOCAL_PIP_SHIM_CALLED'), `SC11 must never shadow workspace-local pip: ${rSc.stdout}`);
});
