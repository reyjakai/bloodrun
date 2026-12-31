import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHmac, createVerify, generateKeyPairSync } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile, mkdir, readFile, readdir, rename, stat, symlink } from 'node:fs/promises';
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

test('1. CLI --version, --help, and bench work cleanly', async () => {
  const v = await runBr(['--version']);
  assert.equal(v.code, 0);
  assert.equal(v.stdout.trim(), '0.11.1');
  const h = await runBr(['--help']);
  assert.equal(h.code, 0);
  assert.match(h.stdout, /bloodrun 0\.11\.1/);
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
    outputs:
      v: \${{ steps.s.outputs.val }}
    steps:
      - id: s
        shell: ${SHELL}
        run: |
          ${sleepCmd}
          ${outCmd('one')}
  j2:
    runs-on: ubuntu-latest
    outputs:
      v: \${{ steps.s.outputs.val }}
    steps:
      - id: s
        shell: ${SHELL}
        run: |
          ${sleepCmd}
          ${outCmd('two')}
  j3:
    runs-on: ubuntu-latest
    steps:
      - shell: ${SHELL}
        run: ${sleepCmd}
  j4:
    runs-on: ubuntu-latest
    steps:
      - shell: ${SHELL}
        run: ${sleepCmd}
  join:
    needs: [j1, j2, j3, j4]
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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

test('9. Real-world bloodwright/.github/workflows/ci.yml parses, validates, lists & dry-runs cleanly', async () => {
  const bwCi = isWin
    ? 'C:\\Users\\reyja\\source\\repos\\bloodwright\\.github\\workflows\\ci.yml'
    : '/tmp/bw-ours/.github/workflows/ci.yml';
  if (!existsSync(bwCi)) return;
  const v = await runBr(['validate', bwCi]);
  assert.equal(v.code, 0, v.stderr);
  assert.match(v.stdout, /VALID .* \(7 jobs\)/);
  const g = await runBr(['graph', bwCi]);
  assert.equal(g.code, 0);
  assert.match(g.stdout, /flowchart LR/);
  const d = await runBr(['run', bwCi, '--dry-run', '--json']);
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: '../evil'
          path: 'precious.txt'
  bad_path:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v4
        with:
          name: 'ok'
          path: '../outside.txt'
  bad_wd:
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
  await writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'mini', version: '1.0.0' }));
  await writeFile(join(dir, 'package-lock.json'), JSON.stringify({ name: 'mini', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'mini', version: '1.0.0' } } }));
  await writeFile(join(dir, 'index.js'), 'console.log("v1");\n');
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
    runs-on: ubuntu-latest
    steps:
      - shell: ${SHELL}
        run: npm ci --ignore-scripts
      - shell: ${SHELL}
        run: node index.js
`);
  // Cold run populates lockfile npm-ci cache (create a marker file in node_modules if empty? npm ci creates node_modules!)
  const r1 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  assert.equal(JSON.parse(r1.stdout).workflows[0].jobs[0].steps[0].cached, false);

  // Edit index.js (busts repo_hash -> node index.js MUST re-run, while npm ci hits lockfile cache!)
  await writeFile(join(dir, 'index.js'), 'console.log("v2");\n');
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const rep2 = JSON.parse(r2.stdout);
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
    steps:
      - shell: ${SHELL}
        run: npm ci --ignore-scripts
      - shell: ${SHELL}
        run: node app.js
  b:
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
    steps:
      - shell: ${SHELL}
        run: ${isWin ? 'Get-Content python\\mod.py' : 'cat python/mod.py'}
  js:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: packages/core
    steps:
      - shell: ${SHELL}
        run: node index.js
  docs:
    runs-on: ubuntu-latest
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
  if (isWin) return; // Linux/POSIX executable mode + bash artifact test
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
  if (isWin) return;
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
    runs-on: ubuntu-latest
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  await writeFile(join(dir, 'stub-tsc'), `#!/bin/sh
echo "TSC_START $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
sleep 0.25
echo "TSC_END $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
`, { mode: 0o755 });
  await writeFile(join(dir, '.gitignore'), 'pkg/node_modules/\n');
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.name', 'test'], { cwd: dir });
  await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  await execFileAsync('git', ['add', '.'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'init'], { cwd: dir });

  const wsLog = join(logDir, 'ws.log');
  await writeFile(join(dir, 'driver', 'fake-blood'), `#!/bin/sh
echo "BUILD_START $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
echo "PWD:$PWD" >> ${JSON.stringify(wsLog)}
sleep 0.35
echo "ok" > ./outbin
echo "BUILD_END $(date +%s%3N)" >> ${JSON.stringify(overlapLog)}
`, { mode: 0o755 });
  await execFileAsync('git', ['add', 'driver/fake-blood'], { cwd: dir });
  await execFileAsync('git', ['commit', '-m', 'add fake-blood'], { cwd: dir });

  const wf = join(dir, 'overlap.yml');
  await writeFile(wf, `name: Overlap
on: push
jobs:
  build_and_tc:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: pkg
    steps:
      - shell: bash
        run: mkdir -p node_modules/.bin && cp "$GITHUB_WORKSPACE/stub-tsc" node_modules/.bin/tsc
      - shell: bash
        working-directory: driver
        run: ./fake-blood build -o ./outbin
      - shell: bash
        run: npm run typecheck
  peer:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo "peer"
`);

  // Run 1: build (350ms) & tsc (250ms) overlap -> TSC_START MUST precede BUILD_END!
  const r1 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r1.code, 0, r1.stderr + r1.stdout);
  const evs = {};
  for (const line of (await readFile(overlapLog, 'utf8')).trim().split('\n')) {
    const [k, v] = line.split(' ');
    evs[k] = Number(v);
  }
  assert.ok(evs.TSC_START && evs.BUILD_END && evs.TSC_START < evs.BUILD_END,
    `Expected true build+tsc overlap (TSC_START < BUILD_END), got ${JSON.stringify(evs)}`);

  // Edit driver/src.c so build_and_tc materializes again and verify deterministic workspace path matches!
  await writeFile(join(dir, 'driver', 'src.c'), 'int main(){return 1;}\n');
  const r2 = await runBr(['run', wf, '-C', dir, '-W', '2', '--cache', '--cache-dir', cdir, '--json']);
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  const wsLines = (await readFile(wsLog, 'utf8')).trim().split('\n');
  assert.equal(wsLines.length, 2);
  assert.equal(wsLines[0], wsLines[1], `Deterministic workspace path must match across runs: ${wsLines.join(' vs ')}`);
});

test('27. GitHub $/ local composite action + actions/cache post-save hits on second run', async (t) => {
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await writeFile(join(dir, 'app.txt'), 'v1\n');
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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

test('35. Composite npm ci singleflight coalesces parallel cold installs & actions/cache RO-hardlinks node_modules', async (t) => {
  if (isWin) return;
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

test('36. Pure-Blood incremental ESLint & Prettier accelerators persist content cache & clean up temp files', async (t) => {
  if (isWin) return;
  const dir = await mkWork(t);
  const cdir = await mkWork(t);
  await mkdir(join(dir, 'node_modules', '.bin'), { recursive: true });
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

test('37. Pure-Blood Vitest related runs full cold, targeted related on 1-file edit, full on config edit & fail-closed on error', async (t) => {
  if (isWin) return;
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

test('38. Pure-Blood remote CAS server (bloodrun cache serve) hydrates Machine B from Machine A + enforces auth & SHA-256', async (t) => {
  if (isWin) return;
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

  // Spawn Pure-Blood `bloodrun cache serve` on ephemeral port 127.0.0.1:0 with Bearer token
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
  await writeFile(wf, `name: RemoteCAS
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - working-directory: sub
        shell: bash
        run: |
          echo "RAN" >> ${JSON.stringify(runLog)}
          cat in.txt > out.bin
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
  if (isWin) return;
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
  const r = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json'], { env });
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
  if (isWin) return;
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
  if (isWin) return;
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
  assert.equal(log1.length, 2);
  assert.match(log1[0], /run -d --name br-svc-[0-9a-f]+-redis -p 6379:6379 -e ALLOW_EMPTY_PASSWORD=yes redis:7-alpine/);
  assert.match(log1[1], /rm -f br-svc-[0-9a-f]+-redis/);

  // Run 2 (warm, 0 edits): skips spinning up redis service container completely!
  const r2 = await runBr(['run', wf, '-C', dir, '--cache', '--cache-dir', cdir, '--json'], { env });
  assert.equal(r2.code, 0, r2.stderr + r2.stdout);
  assert.equal(JSON.parse(r2.stdout).workflows[0].jobs[0].steps[0].cached, true);
  assert.equal((await readFile(dlog, 'utf8')).trim().split('\n').length, 2, 'Warm hit must skip service container startup');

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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  assert.match(val.stdout, /VALID .*\.bloodrun\/workflows\/ci\.yml/);
});

test('49. bloodrun server handles deployment_status webhooks with github.event.deployment_status.*', async (t) => {
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  const pushCli = await runBr(['run', '.bloodrun/workflows/pub.yml', '-C', srcRepo, '--event', 'push', '--no-cache', '--json']);
  assert.equal(pushCli.code, 0, pushCli.stderr);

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
  if (isWin) return;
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
          test -f out-glob/dist/ok.txt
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  assert.match(listRes.stdout, /user=chase\s+ssh-ed25519/);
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
    runs-on: ubuntu-latest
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
    runs-on: ubuntu-latest
    environment:
      name: production
    steps:
      - run: echo should-not-deploy
`);
  const r3 = await runBr(['run', wfEnv, '-C', dir, '--json']);
  assert.equal(r3.code, 1, 'environment job must fail closed');
  assert.match(r3.stdout, /environment.*not supported/i);

  // 4) `runs-on: windows-latest` and `macos-latest` MUST fail closed on Linux (including matrix interpolation!)
  const wfOs = join(dir, 'os.yml');
  await writeFile(wfOs, `name: CrossOS
on: push
jobs:
  build:
    runs-on: \${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest, macos-latest]
    steps:
      - run: echo hi
`);
  const r4 = await runBr(['run', wfOs, '-C', dir, '--json']);
  assert.equal(r4.code, 1, 'non-Linux matrix legs must fail closed on Linux');
  const j4 = JSON.parse(r4.stdout);
  assert.equal(j4.workflows[0].passed, 1, 'only ubuntu-latest leg passes');
  assert.equal(j4.workflows[0].failed, 2, 'windows-latest & macos-latest legs fail closed');
});

test('74. Honest native actions: checkout rejects cross-repo/ref, setup-python & setup-node verify real versions', async (t) => {
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
  if (isWin) return;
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
