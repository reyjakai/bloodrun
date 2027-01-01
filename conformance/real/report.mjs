// Write the current CI run into conformance/real/results and summarize it.
// Full runs are compared per entry with the previous completed full run.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const [state, mode] = process.argv.slice(2);
if (!state || !fs.existsSync(state)) { console.error('no result file'); process.exit(1); }
const cur = JSON.parse(fs.readFileSync(state, 'utf8'));
const results = path.join(here, 'results');
fs.mkdirSync(results, { recursive: true });
const store = path.join(os.homedir(), '.cache', 'bloodrun-compat-ci');
fs.mkdirSync(store, { recursive: true });
const previousFile = path.join(store, 'previous-full-linux.json');
const baseline = path.join(results, 'real-linux-2027-01-01T07-55-16-182Z.json');

function line(r) {
  const s = r.summary || {}, p = s.real_push || {};
  return 'COMPAT ' + (s.matched ?? 0) + '/' + (s.counted ?? 0) + ' (' + (s.compat_pct ?? 0) + '%) | real-push median speedup ' +
    (p.median_speedup ?? 'n/a') + 'x (p25 ' + (p.p25 ?? 'n/a') + ' / p75 ' + (p.p75 ?? 'n/a') + ', ' + (p.counted ?? 0) + ' counted) | cold ' +
    (s.median_cold_speedup ?? 'n/a') + 'x | warm ' + (s.median_warm_speedup ?? 'n/a') + 'x';
}
const fmt = (a) => a.length ? a.join(', ') : 'none';
const change = (a, b) => (a == null || b == null) ? 'n/a' : (a + 'x -> ' + b + 'x (' + (b - a >= 0 ? '+' : '') + Math.round((b - a) * 100) / 100 + ')');
const out = [line(cur), ''];
if (!cur.complete) out.push('Partial run: ' + cur.entries.length + ' entries recorded. Rerun the same commit to resume.', '');
if (cur.cpu_cap) out.push('CPU cap: ' + cur.cpu_cap.method + '; actual CPUs: ' + (cur.cpu_cap.actual_cpus || cur.cpu_cap.cpu_list || 'unknown'), '');

if (mode === 'full' && fs.existsSync(fs.existsSync(previousFile) ? previousFile : baseline)) {
  const prevPath = fs.existsSync(previousFile) ? previousFile : baseline;
  const prev = JSON.parse(fs.readFileSync(prevPath, 'utf8'));
  const before = new Map(prev.entries.map(e => [e.id, e]));
  const diff = { previous_commit: prev.commit, previous_started: prev.started, newly_matched: [], newly_broken: [], real_push_newly_counted: [], real_push_newly_mismatched: [], entries: [] };
  for (const e of cur.entries) {
    const p = before.get(e.id);
    if (!p) continue;
    if (p.status !== 'match' && e.status === 'match') diff.newly_matched.push(e.id);
    if (p.status === 'match' && e.status !== 'match') diff.newly_broken.push(e.id);
    const pr = p.real_push || {}, er = e.real_push || {};
    if (p.real_push && e.real_push) {
      if (pr.status !== 'counted' && er.status === 'counted') diff.real_push_newly_counted.push(e.id);
      if (pr.status === 'counted' && er.status !== 'counted') diff.real_push_newly_mismatched.push(e.id);
    }
    diff.entries.push({ id: e.id, previous_status: p.status, status: e.status, previous_real_push: pr.speedup ?? null, real_push: er.speedup ?? null,
      previous_b_ms: pr.b_ms ?? null, b_ms: er.b_ms ?? null, previous_cold_ms: p.cold_ms ?? null, cold_ms: e.cold_ms ?? null,
      previous_warm_ms: p.warm_ms ?? null, warm_ms: e.warm_ms ?? null });
  }
  cur.diff = diff;
  const ps = prev.summary || {}, cs = cur.summary || {};
  out.push('Compared with previous full run (' + prev.commit + ', ' + prev.started + '): ' + line(prev), '',
    '- Newly matched: ' + fmt(diff.newly_matched),
    '- Newly broken: ' + fmt(diff.newly_broken),
    '- Real-push newly counted: ' + fmt(diff.real_push_newly_counted),
    '- Real-push newly mismatched: ' + fmt(diff.real_push_newly_mismatched),
    '- Real-push median: ' + change(ps.real_push?.median_speedup, cs.real_push?.median_speedup),
    '- Cold: ' + change(ps.median_cold_speedup, cs.median_cold_speedup),
    '- Warm: ' + change(ps.median_warm_speedup, cs.median_warm_speedup),
    '- Cache-skipped steps in real-push runs: ' + (cs.real_push?.cached_steps_total ?? 0), '',
    '| Entry | Status | Real-push speedup | Real-push B time | Cold time | Warm time |',
    '|---|---|---|---|---|---|');
  const sec = (a, b) => (a == null ? '-' : (a / 1000).toFixed(1)) + ' -> ' + (b == null ? '-' : (b / 1000).toFixed(1)) + ' s';
  const x = (a) => a == null ? '-' : a + 'x';
  for (const d of diff.entries) {
    out.push('| ' + d.id + ' | ' + (d.previous_status === d.status ? d.status : d.previous_status + ' -> ' + d.status) + ' | ' + x(d.previous_real_push) + ' -> ' + x(d.real_push) + ' | ' +
      sec(d.previous_b_ms, d.b_ms) + ' | ' + sec(d.previous_cold_ms, d.cold_ms) + ' | ' + sec(d.previous_warm_ms, d.warm_ms) + ' |');
  }
}
const ts = (cur.started || new Date().toISOString()).replace(/[:.]/g, '-');
const dest = path.join(results, 'real-' + (cur.os || 'linux') + '-' + ts + '.json');
fs.writeFileSync(dest, JSON.stringify(cur, null, 2) + '\n');
if (mode === 'full' && cur.complete) fs.writeFileSync(previousFile, JSON.stringify(cur, null, 2) + '\n');
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, out.join('\n') + '\n');
if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, 'file=' + path.relative(path.resolve(here, '..', '..'), dest) + '\n');
console.log(out.slice(0, 16).join('\n'));
console.log('results: ' + dest);
