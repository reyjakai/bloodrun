// Real-world GitHub Actions workflow compatibility & speed harness.
// Usage: node conformance/real/run.mjs [--subset node,rust|id1,id2|windows] [--resume <file>] [--timeout 180] [--bin <path>] [--no-build] [--no-warm] [--limit N] [--out <file>]
import { spawnSync, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectCap, runCapped } from './cap.mjs';
import { realPush } from './realpush.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const isWin = process.platform === 'win32';
const osName = isWin ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';

function parseArgs(argv) {
  const out = { noRealPush: false, subset: null, resume: null, timeoutSec: 180, noBuild: false, noWarm: false, limit: null, outFile: null, cacheDir: null, bin: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--subset' && argv[i + 1]) out.subset = argv[++i].split(',').map(s => s.trim()).filter(Boolean);
    else if (a === '--resume' && argv[i + 1]) out.resume = argv[++i];
    else if (a === '--timeout' && argv[i + 1]) out.timeoutSec = Number(argv[++i]) || 180;
    else if (a === '--limit' && argv[i + 1]) out.limit = Number(argv[++i]) || null;
    else if (a === '--out' && argv[i + 1]) out.outFile = argv[++i];
    else if (a === '--cache-dir' && argv[i + 1]) out.cacheDir = argv[++i];
    else if (a === '--bin' && argv[i + 1]) out.bin = argv[++i];
    else if (a === '--no-build') out.noBuild = true;
    else if (a === '--no-warm') out.noWarm = true;
    else if (a === '--no-real-push') out.noRealPush = true;
  }
  return out;
}

const opts = parseArgs(process.argv.slice(2));
const cpuCap = detectCap(isWin);
const bin = opts.bin ? path.resolve(opts.bin) : path.join(root, isWin ? 'bloodrun.exe' : 'bloodrun');
const cacheRoot = opts.cacheDir || path.join(isWin ? (process.env.LOCALAPPDATA || os.tmpdir()) : path.join(os.homedir(), '.cache'), 'bloodrun-real-corpus');
const reposDir = path.join(cacheRoot, 'repos');
fs.mkdirSync(reposDir, { recursive: true });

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
    const dir = path.join(root, d);
    if (!fs.existsSync(dir)) continue;
    for (const f of fs.readdirSync(dir)) t = Math.max(t, fs.statSync(path.join(dir, f)).mtimeMs);
  }
  return t;
}

function ensureBuilt() {
  const needBuild = !fs.existsSync(bin) || (!opts.bin && fs.statSync(bin).mtimeMs < newestSource());
  if (opts.noBuild || opts.bin || !needBuild) {
    if (!fs.existsSync(bin)) { console.error('Missing bloodrun binary:', bin); process.exit(2); }
    return 'skipped (up to date or --no-build)';
  }
  const blood = findBlood();
  if (!blood) { console.error('blood compiler not found'); process.exit(2); }
  const r = spawnSync(blood.path, ['build', 'bloodrun.main', '--release', '--opt=3', '--lto=thin', '-o', bin], { cwd: root, encoding: 'utf8', timeout: 900000 });
  if (r.status !== 0) { console.error('build failed:', (r.stderr || r.stdout || '').slice(-1500)); process.exit(2); }
  return `ok (${blood.version})`;
}

function ensureClone(entry) {
  const dir = path.join(reposDir, entry.id);
  const git = (args, cwd = dir, timeout = 120000) => spawnSync('git', args, { cwd, encoding: 'utf8', timeout, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
  const headOk = () => {
    if (!fs.existsSync(path.join(dir, '.git'))) return false;
    const h = git(['rev-parse', 'HEAD']);
    return h.status === 0 && (h.stdout || '').trim() === entry.sha;
  };
  if (!headOk()) {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    git(['init', '-q']);
    git(['remote', 'add', 'origin', `https://github.com/${entry.repo}.git`]);
    const f = git(['fetch', '--depth', '1', 'origin', entry.sha]);
    if (f.status !== 0) {
      fs.rmSync(dir, { recursive: true, force: true });
      const c = spawnSync('git', ['clone', '--depth', '50', `https://github.com/${entry.repo}.git`, dir], { encoding: 'utf8', timeout: 180000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
      if (c.status !== 0) return { ok: false, error: `git clone failed: ${(c.stderr || c.stdout || '').slice(0, 300)}` };
      git(['fetch', '--depth', '1', 'origin', entry.sha]);
    }
    const co = git(['checkout', '-q', '--force', entry.sha]);
    if (co.status !== 0) {
      const co2 = git(['checkout', '-q', '--force', 'FETCH_HEAD']);
      if (co2.status !== 0) return { ok: false, error: `git checkout ${entry.sha} failed: ${(co2.stderr || '').slice(0, 300)}` };
    }
  } else {
    git(['reset', '--hard', '-q', entry.sha]);
    git(['clean', '-fdx', '-q']);
  }
  return { ok: true, dir };
}

function matchJob(jobs, ghName, hostOs) {
  if (!jobs || !jobs.length) return null;
  const norm = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  const target = norm(ghName);
  const exact = jobs.find(j => j.name === ghName || j.id === ghName);
  if (exact) return exact;
  const ci = jobs.find(j => norm(j.name) === target || norm(j.id) === target);
  if (ci) return ci;

  const tToks = new Set(target.split(' ').filter(Boolean));
  let best = null, bestScore = -1e9;
  for (const j of jobs) {
    const jStr = norm(j.name + ' ' + j.id);
    const jToks = new Set(jStr.split(' ').filter(Boolean));
    let score = 0;
    for (const tk of tToks) if (jToks.has(tk)) score += 3;
    if (hostOs === 'linux') {
      if (jStr.includes('windows') || jStr.includes('macos') || jStr.includes('osx')) score -= 20;
      if (jStr.includes('ubuntu') || jStr.includes('linux')) score += 4;
    } else if (hostOs === 'windows') {
      if (jStr.includes('ubuntu') || jStr.includes('linux') || jStr.includes('macos') || jStr.includes('osx')) score -= 20;
      if (jStr.includes('windows') || jStr.includes('win')) score += 4;
    }
    if (score > bestScore) { bestScore = score; best = j; }
  }
  return best;
}

function classifyFailure(errText, parsedJson, timedOut) {
  const s = String(errText || '');
  const low = s.toLowerCase();
  if (timedOut) return { status: 'mismatch', root_cause: 'timeout' };
  if (/requires non-linux os|requires non-windows os/i.test(low)) {
    return { status: 'env-limited', root_cause: 'runs_on_os_mismatch' };
  }
  if (/secret|token.*required|401 unauthorized|403 forbidden|missing.*api.?key|nx cloud|codecov/i.test(s) && !/github_token/i.test(s)) {
    return { status: 'env-limited', root_cause: 'needs_secret_or_external_auth' };
  }
  if (/on\.schedule entry must be a mapping/i.test(low)) {
    return { status: 'mismatch', root_cause: 'on_schedule_cron_parse' };
  }
  if (/actions\/setup-python:.*requested python/i.test(low)) {
    return { status: 'mismatch', root_cause: 'setup_python_version_provisioning' };
  }
  if (/actions\/setup-node:.*requested node/i.test(low)) {
    return { status: 'mismatch', root_cause: 'setup_node_version_provisioning' };
  }
  if (/actions\/setup-dotnet/i.test(low)) {
    return { status: 'mismatch', root_cause: 'setup_dotnet_action' };
  }
  if (/actions\/cache: unsafe cache path/i.test(low)) {
    return { status: 'mismatch', root_cause: 'cache_path_outside_workspace' };
  }
  if (/oidc permissions.*id-token/i.test(low)) {
    return { status: 'unsupported', root_cause: 'oidc_id_token_rejected' };
  }
  if (/reusable workflow|workflow_call|uses:.*\.ya?ml@/i.test(low)) {
    return { status: 'unsupported', root_cause: 'reusable_workflow_trigger' };
  }
  if (/job container|container:.*not supported|docker:\/\//i.test(low)) {
    return { status: 'unsupported', root_cause: 'container_or_docker_action' };
  }
  if (/maven.*exited with code 127|mvn:.*not found/i.test(low)) {
    return { status: 'mismatch', root_cause: 'missing_maven_toolchain' };
  }
  if (/yarn.*exited with code 127|corepack/i.test(low)) {
    return { status: 'mismatch', root_cause: 'missing_yarn_or_corepack' };
  }
  if (/post .*setup-gradle|post .*action/i.test(low)) {
    return { status: 'mismatch', root_cause: 'post_action_failure' };
  }
  if (/unsupported.*action|unknown.*action|cannot resolve.*uses|failed to fetch.*action/i.test(low)) {
    return { status: 'unsupported', root_cause: 'third_party_action' };
  }
  if (/yaml|parse error|unexpected token|invalid workflow|dag_validate|validation failed/i.test(low)) {
    return { status: 'mismatch', root_cause: 'workflow_parse_or_validate' };
  }
  if (/expr error|expression|unknown function/i.test(low)) {
    return { status: 'mismatch', root_cause: 'expression_eval' };
  }
  if (/exited with code/i.test(low)) {
    return { status: 'mismatch', root_cause: 'step_exit_nonzero' };
  }
  return { status: 'mismatch', root_cause: 'other_failure' };
}

function median(nums) {
  const a = nums.filter(n => Number.isFinite(n) && n > 0).sort((x, y) => x - y);
  if (!a.length) return null;
  const mid = Math.floor(a.length / 2);
  return a.length % 2 ? a[mid] : (a[mid - 1] + a[mid]) / 2;
}

const buildStatus = ensureBuilt();
const corpus = JSON.parse(fs.readFileSync(path.join(here, 'corpus.json'), 'utf8'));
let entries = corpus.entries;
if (opts.subset) {
  const set = new Set(opts.subset.map(s => s.toLowerCase()));
  if (set.has('windows')) {
    entries = entries.filter(e => e.windows_job);
  } else {
    entries = entries.filter(e => set.has(e.id.toLowerCase()) || set.has(e.lang.toLowerCase()) || set.has(e.repo.toLowerCase()));
  }
}
if (opts.limit) entries = entries.slice(0, opts.limit);

const ts = new Date().toISOString().replace(/[:.]/g, '-');
const resDir = path.join(here, 'results');
fs.mkdirSync(resDir, { recursive: true });
const outFile = opts.outFile || opts.resume || path.join(resDir, `real-${osName}-${ts}.json`);

let commit = null;
try { commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(); } catch {}

let report = {
  os: osName,
  cpu_cap: cpuCap,
  full_corpus: !opts.subset && !opts.limit && !opts.noRealPush && !opts.noWarm,
  started: new Date().toISOString(),
  commit,
  build: buildStatus,
  timeout_s: opts.timeoutSec,
  entries: []
};
const doneById = new Map();
if (opts.resume && fs.existsSync(opts.resume)) {
  report = JSON.parse(fs.readFileSync(opts.resume, 'utf8'));
  for (const r of report.entries) doneById.set(r.id, r);
  console.log(`Resuming ${opts.resume}: ${doneById.size} already done`);
}

function saveReport() {
  const counted = report.entries.filter(e => e.status !== 'env-limited');
  const matched = counted.filter(e => e.status === 'match');
  const envLim = report.entries.filter(e => e.status === 'env-limited');
  const coldSpeedups = matched.map(e => e.cold_speedup).filter(Boolean);
  const warmSpeedups = matched.map(e => e.warm_speedup).filter(Boolean);
  const clusters = {};
  for (const e of report.entries) {
    if (e.status === 'match') continue;
    const k = `${e.status}:${e.root_cause}`;
    if (!clusters[k]) clusters[k] = { status: e.status, root_cause: e.root_cause, count: 0, repos: [] };
    clusters[k].count++;
    clusters[k].repos.push(e.id);
  }
  const sortedClusters = Object.values(clusters).sort((a, b) => b.count - a.count);
  const rpAll = report.entries.map(e => e.real_push).filter(Boolean);
  const rpCounted = rpAll.filter(r => r.status === 'counted' && r.speedup);
  const rpSorted = rpCounted.map(r => r.speedup).sort((a, b) => a - b);
  const q = (p) => { if (!rpSorted.length) return null; const i = (rpSorted.length - 1) * p; const lo = Math.floor(i), hi = Math.ceil(i); return Math.round((rpSorted[lo] + (rpSorted[hi] - rpSorted[lo]) * (i - lo)) * 100) / 100; };
  const bd = { setup: 0, install: 0, build: 0, test: 0, other: 0, overhead: 0 };
  for (const r of rpCounted) for (const k of Object.keys(bd)) { bd[k] += (r.breakdown && r.breakdown[k]) || 0; }
  const bdSum = Object.values(bd).reduce((a, b) => a + b, 0);
  const bdPct = Object.fromEntries(Object.entries(bd).map(([k, v]) => [k, bdSum ? Math.round(v / bdSum * 1000) / 10 : 0]));
  report.summary = {
    real_push: {
      counted: rpCounted.length,
      median_speedup: q(0.5), p25: q(0.25), p75: q(0.75),
      mismatches: rpAll.filter(r => r.status === 'mismatch').map(r => ({ id: report.entries.find(e => e.real_push === r).id, diffs: r.diffs })),
      env_limited: rpAll.filter(r => r.status === 'env-limited' || r.status === 'error').length,
      cached_steps_total: rpCounted.reduce((a, r) => a + (r.cached_steps || 0), 0),
      breakdown_seconds: Object.fromEntries(Object.entries(bd).map(([k, v]) => [k, Math.round(v * 10) / 10])),
      breakdown_pct: bdPct
    },
    total: report.entries.length,
    counted: counted.length,
    matched: matched.length,
    compat_pct: counted.length ? Math.round((matched.length / counted.length) * 1000) / 10 : 0,
    env_limited: envLim.length,
    median_cold_speedup: median(coldSpeedups) ? Math.round(median(coldSpeedups) * 100) / 100 : null,
    median_warm_speedup: median(warmSpeedups) ? Math.round(median(warmSpeedups) * 100) / 100 : null,
    clusters: sortedClusters
  };
  fs.writeFileSync(outFile, JSON.stringify(report, null, 2) + '\n');
}

for (let idx = 0; idx < entries.length; idx++) {
  const entry = entries[idx];
  if (doneById.has(entry.id)) continue;
  const target = isWin ? entry.windows_job : entry.jobs[0];
  if (!target) {
    const rec = { id: entry.id, lang: entry.lang, repo: entry.repo, workflow: entry.workflow, status: 'env-limited', root_cause: `no_${osName}_job` };
    report.entries.push(rec);
    saveReport();
    console.log(`[${idx + 1}/${entries.length}] ${entry.id.padEnd(36)} env-limited (no ${osName} job)`);
    continue;
  }

  const cl = ensureClone(entry);
  if (!cl.ok) {
    const rec = { id: entry.id, lang: entry.lang, repo: entry.repo, workflow: entry.workflow, status: 'env-limited', root_cause: 'clone_failed', error: cl.error };
    report.entries.push(rec);
    saveReport();
    console.log(`[${idx + 1}/${entries.length}] ${entry.id.padEnd(36)} env-limited (clone failed)`);
    continue;
  }

  const repoDir = cl.dir;
  const brCache = path.join(cacheRoot, 'run-cache', `${entry.id}-${Date.now()}`);
  fs.mkdirSync(brCache, { recursive: true });
  const env = { ...process.env, BLOODRUN_CACHE_DIR: brCache, CI: 'true', GITHUB_ACTIONS: 'true' };

  const listRes = spawnSync(bin, ['list', entry.workflow, '-C', repoDir, '--json'], { cwd: repoDir, encoding: 'utf8', timeout: 30000, env });
  let matchedJob = null;
  let listErr = null;
  if (listRes.status === 0) {
    try {
      const lj = JSON.parse(listRes.stdout);
      const allJobs = (lj.workflows && lj.workflows[0] && lj.workflows[0].jobs) || [];
      matchedJob = matchJob(allJobs, target.gh_name, osName);
    } catch (e) { listErr = `list json parse error: ${e.message}`; }
  } else {
    listErr = (listRes.stderr || listRes.stdout || '').trim().slice(0, 600);
  }

  const runArgs = ['run', entry.workflow, '-C', repoDir, '--cache', '--cache-dir', brCache, '--json'];
  if (matchedJob) runArgs.push('-j', matchedJob.id);

  const runOnce = async () => {
    const r = await runCapped(bin, runArgs, { cwd: repoDir, timeout: opts.timeoutSec * 1000, env, outFile: path.join(brCache, 'out.json'), errFile: path.join(brCache, 'err.txt') }, cpuCap, isWin);
    let parsed = null;
    try { parsed = JSON.parse(r.stdout); } catch {}
    return { status: r.status, ms: r.ms, timedOut: r.timedOut || r.memKilled, parsed, stdout: (r.stdout || '').slice(-2000), stderr: (r.stderr || '').slice(-2000) };
  };

  let rec;
  if (listErr && !matchedJob) {
    const cls = classifyFailure(listErr, null, false);
    rec = {
      id: entry.id, lang: entry.lang, repo: entry.repo, sha: entry.sha, workflow: entry.workflow,
      gh_job: target.gh_name, gh_conclusion: target.gh_conclusion, gh_duration_s: target.gh_duration_s,
      br_job: null, status: cls.status, root_cause: cls.root_cause, error: listErr,
      cold_ms: null, warm_ms: null, cold_speedup: null, warm_speedup: null
    };
  } else {
    const cold = await runOnce();
    const wfRes = cold.parsed && cold.parsed.workflows && cold.parsed.workflows[0];
    const jobRes = wfRes && ((matchedJob && wfRes.jobs.find(j => j.id === matchedJob.id)) || wfRes.jobs[0]);
    const brConclusion = jobRes ? jobRes.status : (cold.status === 0 ? 'success' : 'failure');
    const jobErr = (jobRes && jobRes.error) || cold.stderr || cold.stdout;
    const isMatch = !cold.timedOut && brConclusion === target.gh_conclusion && ((target.gh_conclusion === 'success' && cold.status === 0) || (target.gh_conclusion !== 'success' && cold.status !== 0));

    let warm = null;
    if (!opts.noWarm && isMatch) {
      warm = await runOnce();
    }

    const coldS = cold.ms / 1000;
    const warmS = warm ? warm.ms / 1000 : null;
    const coldSpeedup = (isMatch && target.gh_duration_s && coldS > 0) ? Math.round((target.gh_duration_s / coldS) * 100) / 100 : null;
    const warmSpeedup = (isMatch && warm && target.gh_duration_s && warmS > 0) ? Math.round((target.gh_duration_s / warmS) * 100) / 100 : null;

    let status = 'match', root_cause = null;
    if (!isMatch) {
      const cls = classifyFailure(jobErr, cold.parsed, cold.timedOut);
      status = cls.status;
      root_cause = cls.root_cause;
    }

    rec = {
      id: entry.id, lang: entry.lang, repo: entry.repo, sha: entry.sha, workflow: entry.workflow,
      gh_job: target.gh_name, gh_conclusion: target.gh_conclusion, gh_duration_s: target.gh_duration_s,
      br_job: matchedJob ? matchedJob.id : null,
      br_conclusion: brConclusion,
      exit_code: cold.status,
      status,
      root_cause,
      error: isMatch ? null : String(jobErr || '').slice(0, 800),
      cold_ms: cold.ms,
      warm_ms: warm ? warm.ms : null,
      warm_cached_steps: warm && warm.parsed && warm.parsed.workflows && warm.parsed.workflows[0] ? warm.parsed.workflows[0].cached_steps : null,
      cold_speedup: coldSpeedup,
      warm_speedup: warmSpeedup,
      steps: jobRes ? (jobRes.steps || []).map(s => ({ name: s.name, outcome: s.outcome, ms: s.ms, cached: s.cached })) : []
    };
  }

  fs.rmSync(brCache, { recursive: true, force: true });
  report.entries.push(rec);
  saveReport();
  const spd = rec.cold_speedup ? ` cold=${(rec.cold_ms/1000).toFixed(1)}s (${rec.cold_speedup}x) warm=${rec.warm_ms?(rec.warm_ms/1000).toFixed(1)+'s ('+rec.warm_speedup+'x)':'-'}` : ` (${rec.root_cause})`;
  console.log(`[${idx + 1}/${entries.length}] ${entry.id.padEnd(36)} ${rec.status.padEnd(11)}${spd}`);
}

// Real-push speed phase
if (!opts.noRealPush) {
  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx];
    const rec = report.entries.find(e => e.id === entry.id);
    if (!rec || rec.real_push) continue;
    const repoDir = path.join(reposDir, entry.id);
    if (!fs.existsSync(path.join(repoDir, '.git'))) { rec.real_push = { status: 'env-limited', reason: 'clone missing' }; saveReport(); continue; }
    try {
      rec.real_push = await realPush(entry, { bin, repoDir, cpuCap, isWin, osName, timeoutSec: opts.timeoutSec, cacheRoot, matchJob, here });
    } catch (e) { rec.real_push = { status: 'error', reason: String(e && e.message || e).slice(0, 300) }; }
    saveReport();
    const r = rec.real_push;
    console.log('[real-push ' + (idx + 1) + '/' + entries.length + '] ' + entry.id.padEnd(36) + ' ' + String(r.status).padEnd(11) + (r.speedup ? ' B=' + (r.b_ms / 1000).toFixed(1) + 's gh_wait=' + r.gh_b_wait_s + 's (' + r.speedup + 'x) cached_steps=' + r.cached_steps : ' ' + (r.reason || (r.diffs || []).join('; ')).slice(0, 160)));
  }
}

saveReport();
report.complete = true;
report.cpu_cap = cpuCap;
saveReport();
const s = report.summary;
console.log('');
const rpS = s.real_push || {};
console.log(`COMPAT ${s.matched}/${s.counted} (${s.compat_pct}%) | real-push median speedup ${rpS.median_speedup ?? 'n/a'}x (p25 ${rpS.p25 ?? 'n/a'} / p75 ${rpS.p75 ?? 'n/a'}, ${rpS.counted ?? 0} counted) | cold ${s.median_cold_speedup ?? 'n/a'}x | warm ${s.median_warm_speedup ?? 'n/a'}x`);
if (rpS.mismatches && rpS.mismatches.length) { console.log('real-push mismatches (not counted): ' + rpS.mismatches.length); for (const m of rpS.mismatches) console.log('  ' + m.id + ': ' + (m.diffs || []).join('; ').slice(0, 200)); }
if (rpS.breakdown_pct) console.log('real-push B-run time breakdown: ' + Object.entries(rpS.breakdown_pct).map(([k, v]) => k + ' ' + v + '%').join(', ') + ' | cache-skipped steps: ' + rpS.cached_steps_total);
console.log('cpu cap: ' + cpuCap.method);
if (s.env_limited) console.log(`env-limited (excluded): ${s.env_limited}`);
console.log('Failure clusters:');
for (const c of s.clusters.slice(0, 12)) {
  console.log(`  ${String(c.count).padStart(2)}  ${c.status}:${c.root_cause}  [${c.repos.join(', ')}]`);
}
console.log(`results: ${path.relative(root, outFile)}`);
