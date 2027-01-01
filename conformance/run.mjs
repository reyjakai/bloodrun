// conformance gate: build bloodrun if needed, run the full test suite, then every
// conformance workflow, and compare with conformance/expected/<name>.json.
// Usage: node conformance/run.mjs [--no-build] [--skip-tests]
import { spawnSync, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const isWin = process.platform === 'win32';
const osName = isWin ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';
const args = new Set(process.argv.slice(2));
const bin = path.join(root, isWin ? 'bloodrun.exe' : 'bloodrun');

function findBlood() {
  const home = os.homedir();
  const cands = ['blood', path.join(home, '.blood', 'bin', 'blood'), path.join(home, '.blood', 'toolchains', 'v0.0.28', 'blood'),
    path.join(home, 'AppData', 'Local', 'Programs', 'Blood', 'bin', 'blood.exe')];
  for (const c of cands) {
    const r = spawnSync(c, ['--version'], { encoding: 'utf8' });
    if (r.status === 0) return { path: c, version: (r.stdout || '').trim() };
  }
  return null;
}

function newestSource() {
  let t = 0;
  for (const d of ['src', 'c']) {
    for (const f of fs.readdirSync(path.join(root, d))) {
      t = Math.max(t, fs.statSync(path.join(root, d, f)).mtimeMs);
    }
  }
  return t;
}

const result = { os: osName, started: new Date().toISOString(), commit: null, blood: null, build: null, tests: null, conformance: [] };
try { result.commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(); } catch {}

// 1. build
const needBuild = !fs.existsSync(bin) || fs.statSync(bin).mtimeMs < newestSource();
if (args.has('--no-build') || !needBuild) {
  result.build = fs.existsSync(bin) ? 'skipped (binary up to date or --no-build)' : 'missing binary';
} else {
  const blood = findBlood();
  result.blood = blood;
  if (!blood) { result.build = 'failed: blood compiler not found'; }
  else {
    const r = spawnSync(blood.path, ['build', 'bloodrun.main', '--release', '--opt=3', '--lto=thin', '-o', bin], { cwd: root, encoding: 'utf8', timeout: 900000 });
    result.build = r.status === 0 ? `ok (${blood.version})` : `failed: ${(r.stderr || r.stdout || '').slice(-2000)}`;
  }
}
if (!fs.existsSync(bin) || String(result.build).startsWith('failed')) {
  console.log(`GATE FAIL: build ${result.build}`);
  process.exit(2);
}

// 2. full test suite
if (!args.has('--skip-tests')) {
  const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'tests/run_tests.mjs'], {
    cwd: root, encoding: 'utf8', timeout: 1800000, env: { ...process.env, BLOODRUN_BIN: bin }, maxBuffer: 200 * 1024 * 1024 });
  const out = (r.stdout || '') + (r.stderr || '');
  const num = (k) => { const m = out.match(new RegExp(`^# ${k} (\\d+)`, 'm')); return m ? Number(m[1]) : null; };
  const failedNames = [...out.matchAll(/^not ok \d+ - (.*)$/gm)].map((m) => m[1].trim());
  const failedDetails = [];
  if (failedNames.length) {
    const lines = out.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^not ok \d+ - (.*)$/);
      if (!m) continue;
      const snip = [];
      for (let j = i + 1; j < lines.length && j <= i + 40; j++) {
        if (/^(?:ok|not ok) \d+ - /.test(lines[j])) break;
        if (/^\s*(error|expected|actual|operator|code|name|failureType|location):/.test(lines[j]) || /^\s{4,}\S/.test(lines[j])) {
          snip.push(lines[j].trim());
          if (snip.length >= 6) break;
        }
      }
      if (snip.length) failedDetails.push(`${m[1].trim()} => ${snip.join(' | ').slice(0, 400)}`);
    }
  }
  result.tests = { total: num('tests'), pass: num('pass'), fail: num('fail'), skipped: num('skipped'), exitCode: r.status, failedNames, failedDetails };
  if (r.status !== 0 && !failedNames.length) result.tests.tail = out.slice(-2000);
} else {
  result.tests = { skippedRun: true };
}

// 3. conformance workflows
function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name), d = path.join(dst, e.name);
    if (e.isDirectory()) copyDir(s, d); else fs.copyFileSync(s, d);
  }
}
function dockerOk() {
  const r = spawnSync('docker', ['info'], { encoding: 'utf8', timeout: 30000 });
  return r.status === 0;
}

const wfDir = path.join(here, 'workflows');
const files = fs.readdirSync(wfDir).filter((f) => f.endsWith('.yml')).sort();
for (const f of files) {
  const name = f.replace(/\.yml$/, '');
  const expPath = path.join(here, 'expected', `${name}.json`);
  const entry = { name, status: 'fail', problems: [] };
  result.conformance.push(entry);
  if (!fs.existsSync(expPath)) { entry.problems.push('missing expected file'); continue; }
  const exp = JSON.parse(fs.readFileSync(expPath, 'utf8'));
  if (exp.linuxOnly && osName !== 'linux') { entry.status = 'skipped'; entry.reason = 'linux only'; continue; }
  if (exp.needsDocker && !dockerOk()) { entry.status = 'skipped'; entry.reason = 'docker not available'; continue; }

  const work = fs.mkdtempSync(path.join(os.tmpdir(), `br-conf-${name}-`));
  const repo = path.join(work, 'repo');
  fs.mkdirSync(repo);
  const fixture = path.join(wfDir, name);
  if (fs.existsSync(fixture)) copyDir(fixture, repo);
  fs.copyFileSync(path.join(wfDir, f), path.join(repo, 'workflow.yml'));
  if (exp.git !== false) {
    const g = (a) => spawnSync('git', a, { cwd: repo, encoding: 'utf8' });
    g(['init', '-q']); g(['config', 'user.email', 'conf@example.com']); g(['config', 'user.name', 'conformance']);
    g(['add', '-A']); g(['commit', '-q', '-m', 'fixture']);
  }
  const stateDir = path.join(work, 'state');
  const env = { ...process.env, BLOODRUN_CACHE_DIR: path.join(work, 'cache'), XDG_CACHE_HOME: path.join(stateDir, 'cache'),
    XDG_STATE_HOME: path.join(stateDir, 'state'), LOCALAPPDATA: isWin ? path.join(stateDir, 'local') : process.env.LOCALAPPDATA };
  const runs = exp.runs || [{}];
  let last = null;
  const logs = [];
  let exitCode = 0;
  for (const run of runs) {
    const a = ['run', 'workflow.yml', '-C', repo, '--json', '--cache-dir', path.join(work, 'cache')];
    for (const s of [...(exp.secrets || []), ...(run.secrets || [])]) a.push('-s', s);
    if (run.cache) a.push('--cache');
    // --json prints only the summary, so run once for the JSON and once for the step logs.
    const r = spawnSync(bin, a, { cwd: repo, encoding: 'utf8', timeout: 300000, env, maxBuffer: 50 * 1024 * 1024 });
    const h = spawnSync(bin, a.filter((x) => x !== '--json'), { cwd: repo, encoding: 'utf8', timeout: 300000, env, maxBuffer: 50 * 1024 * 1024 });
    exitCode = r.status;
    logs.push((h.stdout || '') + (h.stderr || ''));
    try { last = JSON.parse(r.stdout); } catch { last = null; }
    if (run.expectExit !== undefined && r.status !== run.expectExit) entry.problems.push(`run exit ${r.status}, expected ${run.expectExit}`);
  }
  // Only step output lines ("[job] ..."); the summary echoes step commands, which would fake log matches.
  const log = logs.join('\n').split('\n').filter((l) => /^\[.+\] /.test(l)).join('\n');
  entry.exitCode = exitCode;
  if (exp.exitCode !== undefined && exitCode !== exp.exitCode) entry.problems.push(`exit ${exitCode}, expected ${exp.exitCode}`);
  const jobs = {};
  if (last && last.workflows && last.workflows[0]) {
    for (const j of last.workflows[0].jobs) jobs[j.id] = j;
  } else {
    entry.problems.push('no JSON summary from bloodrun');
  }
  entry.jobs = Object.fromEntries(Object.entries(jobs).map(([k, j]) => [k, j.status]));
  for (const [id, want] of Object.entries(exp.jobs || {})) {
    const j = jobs[id];
    if (!j) { entry.problems.push(`job ${id} missing`); continue; }
    if (j.status !== want.status) entry.problems.push(`job ${id} ${j.status}, expected ${want.status}`);
    for (const [k, v] of Object.entries(want.outputs || {})) {
      if ((j.outputs || {})[k] !== v) entry.problems.push(`job ${id} output ${k}=${JSON.stringify((j.outputs || {})[k])}, expected ${JSON.stringify(v)}`);
    }
    for (const [sn, so] of Object.entries(want.steps || {})) {
      const st = (j.steps || []).find((s) => s.name === sn || s.name.startsWith(sn));
      if (!st) entry.problems.push(`job ${id} step '${sn}' missing`);
      else if (st.outcome !== so) entry.problems.push(`job ${id} step '${sn}' ${st.outcome}, expected ${so}`);
    }
  }
  if (exp.jobCount !== undefined && Object.keys(jobs).length !== exp.jobCount) entry.problems.push(`${Object.keys(jobs).length} jobs, expected ${exp.jobCount}`);
  for (const s of exp.logContains || []) if (!log.includes(s)) entry.problems.push(`log missing ${JSON.stringify(s)}`);
  for (const s of exp.logNotContains || []) if (log.includes(s)) entry.problems.push(`log contains ${JSON.stringify(s)}`);
  entry.status = entry.problems.length ? 'fail' : 'pass';
  if (process.env.CONF_KEEP) entry.work = work; else fs.rmSync(work, { recursive: true, force: true });
  if (entry.status === 'fail') {
    entry.log = log.slice(-3000);
    entry.jobErrors = Object.fromEntries(Object.entries(jobs).filter(([, j]) => j && j.error).map(([k, j]) => [k, j.error]));
  }
}

// 4. write results
const ts = new Date().toISOString().replace(/[:.]/g, '-');
fs.mkdirSync(path.join(here, 'results'), { recursive: true });
const outFile = path.join(here, 'results', `${osName}-${ts}.json`);
fs.writeFileSync(outFile, JSON.stringify(result, null, 2));

const t = result.tests;
const c = result.conformance;
const cPass = c.filter((e) => e.status === 'pass').length;
const cFail = c.filter((e) => e.status === 'fail');
const cSkip = c.filter((e) => e.status === 'skipped');
const testsOk = t.skippedRun || (t.fail === 0 && t.exitCode === 0);
const ok = testsOk && cFail.length === 0;
const testsPart = t.skippedRun ? 'tests skipped' : `tests ${t.pass} passed/${t.fail} failed/${t.skipped} skipped`;
console.log(`${ok ? 'GATE PASS' : 'GATE FAIL'} [${osName}] ${testsPart}; conformance ${cPass} passed/${cFail.length} failed/${cSkip.length} skipped` +
  (cFail.length ? `; failing: ${cFail.map((e) => e.name).join(', ')}` : '') +
  (cSkip.length ? `; skipped: ${cSkip.map((e) => `${e.name} (${e.reason})`).join(', ')}` : ''));
for (const e of cFail) {
  for (const p of e.problems) console.log(`  ${e.name}: ${p}`);
  if (e.jobErrors) for (const [k, v] of Object.entries(e.jobErrors)) console.log(`  ${e.name} job ${k} error: ${v}`);
}
if (t.failedNames && t.failedNames.length) console.log(`  failing tests: ${t.failedNames.join(' | ')}`);
if (t.failedDetails && t.failedDetails.length) for (const d of t.failedDetails) console.log(`  detail: ${d}`);
console.log(`results: ${path.relative(root, outFile)}`);
process.exit(ok ? 0 : 1);
