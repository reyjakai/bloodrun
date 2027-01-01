
// Real-push speed: cold run at sha A, then sha B (the real next change) with A's cache, capped hardware.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { runCapped } from './cap.mjs';

function git(dir, args, timeout = 180000) {
  return spawnSync('git', args, { cwd: dir, encoding: 'utf8', timeout, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
}
function checkout(dir, sha) {
  const h = git(dir, ['rev-parse', 'HEAD']);
  if ((h.stdout || '').trim() !== sha) {
    let f = git(dir, ['fetch', '--depth', '1', 'origin', sha]);
    if (f.status !== 0) f = git(dir, ['fetch', 'origin', sha]);
    const c = git(dir, ['checkout', '-q', '--force', sha]);
    if (c.status !== 0) { const c2 = git(dir, ['checkout', '-q', '--force', 'FETCH_HEAD']); if (c2.status !== 0) return false; }
  }
  git(dir, ['reset', '--hard', '-q', sha]);
  git(dir, ['clean', '-fdx', '-q']);
  const h2 = git(dir, ['rev-parse', 'HEAD']);
  return (h2.stdout || '').trim() === sha;
}

const norm = (s) => String(s || '').replace(/^Run /, '').trim().toLowerCase();
const infra = (n) => /^(set up job|complete job)$/i.test(n) || /^post /i.test(n);

export function compareSteps(ghSteps, brSteps) {
  const diffs = [];
  let cached = 0;
  const gh = (ghSteps || []).filter(s => !infra(s.name));
  const br = brSteps || [];
  const used = new Set();
  for (const g of gh) {
    const gn = norm(g.name);
    let idx = br.findIndex((b, i) => !used.has(i) && norm(b.name) === gn);
    if (idx < 0) idx = br.findIndex((b, i) => !used.has(i) && (norm(b.name).startsWith(gn) || gn.startsWith(norm(b.name))) && norm(b.name).length > 3);
    if (idx < 0) {
      if (g.conclusion === 'skipped') continue;
      diffs.push('step "' + g.name + '" missing in bloodrun (GitHub: ' + g.conclusion + ')');
      continue;
    }
    used.add(idx);
    const b = br[idx];
    if (b.cached) {
      cached++;
      if (g.conclusion !== 'success') diffs.push('step "' + g.name + '" skipped by bloodrun cache but GitHub: ' + g.conclusion);
      continue;
    }
    const bo = b.outcome === 'skipped' ? 'skipped' : b.outcome;
    if (bo !== g.conclusion) diffs.push('step "' + g.name + '": bloodrun ' + bo + ', GitHub ' + g.conclusion);
  }
  return { diffs, cached };
}

export function categorize(name) {
  const n = norm(name);
  if (/checkout|setup|set up|install node|toolchain|configure|corepack|go version|java|dotnet --|rustup/.test(n)) return 'setup';
  if (/install|npm ci|yarn$|restore|dependencies|deps|download|pip|poetry|uv sync|bundle|fetch/.test(n)) return 'install';
  if (/build|compile|package|tsc|bundle|assemble|wheel/.test(n)) return 'build';
  if (/test|lint|check|clippy|vet|fmt|format|type|coverage|spec/.test(n)) return 'test';
  return 'other';
}

export async function realPush(entry, ctx) {
  const { bin, repoDir, cpuCap, isWin, osName, timeoutSec, cacheRoot, matchJob } = ctx;
  const gt = JSON.parse(fs.readFileSync(path.join(ctx.here, 'ground-truth', entry.id + '.json'), 'utf8'));
  const rp = gt.real_push;
  const target = isWin ? (rp && rp.windows) : (rp && rp.linux);
  if (!rp || !target) return { status: 'env-limited', reason: !rp ? 'no real-push pair pinned' : 'no ' + osName + ' job at sha B' };
  const shaA = rp.sha_a, shaB = rp.sha_b;
  if (!checkout(repoDir, shaA)) return { status: 'env-limited', reason: 'checkout sha A failed' };
  const cache = path.join(cacheRoot, 'realpush-cache', entry.id + '-' + osName);
  fs.rmSync(cache, { recursive: true, force: true });
  fs.mkdirSync(cache, { recursive: true });
  const env = { ...process.env, BLOODRUN_CACHE_DIR: cache, CI: 'true', GITHUB_ACTIONS: 'true' };
  const files = { outFile: path.join(cache, 'out.json'), errFile: path.join(cache, 'err.txt') };

  const listRes = spawnSync(bin, ['list', entry.workflow, '-C', repoDir, '--json'], { cwd: repoDir, encoding: 'utf8', timeout: 30000, env });
  let job = null;
  try { job = matchJob(JSON.parse(listRes.stdout).workflows[0].jobs, target.name || target.gh_name, osName); } catch {}
  const args = ['run', entry.workflow, '-C', repoDir, '--cache', '--cache-dir', cache, '--json'];
  if (job) args.push('-j', job.id);

  const a = await runCapped(bin, args, { cwd: repoDir, timeout: timeoutSec * 1000, env, ...files }, cpuCap, isWin);
  let aParsed = null; try { aParsed = JSON.parse(a.stdout); } catch {}
  const aJob = aParsed && aParsed.workflows && aParsed.workflows[0] && ((job && aParsed.workflows[0].jobs.find(j => j.id === job.id)) || aParsed.workflows[0].jobs[0]);

  if (!checkout(repoDir, shaB)) return { status: 'env-limited', reason: 'checkout sha B failed' };
  // Re-resolve the job at B in case the matrix name changed.
  const listB = spawnSync(bin, ['list', entry.workflow, '-C', repoDir, '--json'], { cwd: repoDir, encoding: 'utf8', timeout: 30000, env });
  let jobB = job;
  try { jobB = matchJob(JSON.parse(listB.stdout).workflows[0].jobs, target.name || target.gh_name, osName) || job; } catch {}
  const argsB = ['run', entry.workflow, '-C', repoDir, '--cache', '--cache-dir', cache, '--json'];
  if (jobB) argsB.push('-j', jobB.id);
  const b = await runCapped(bin, argsB, { cwd: repoDir, timeout: timeoutSec * 1000, env, ...files }, cpuCap, isWin);
  let bParsed = null; try { bParsed = JSON.parse(b.stdout); } catch {}
  const wfB = bParsed && bParsed.workflows && bParsed.workflows[0];
  const bJob = wfB && ((jobB && wfB.jobs.find(j => j.id === jobB.id)) || wfB.jobs[0]);
  const bSteps = bJob ? (bJob.steps || []) : [];
  const bConclusion = bJob ? bJob.status : (b.status === 0 ? 'success' : 'failure');

  const diffs = [];
  if (b.timedOut || b.memKilled) diffs.push(b.memKilled ? 'killed: exceeded 16 GB' : 'timed out');
  if (bConclusion !== target.conclusion) diffs.push('job: bloodrun ' + bConclusion + ', GitHub ' + target.conclusion);
  const cmp = compareSteps(target.steps, bSteps);
  diffs.push(...cmp.diffs);

  const breakdown = { setup: 0, install: 0, build: 0, test: 0, other: 0 };
  let stepSum = 0;
  for (const s of bSteps) { const c = categorize(s.name); breakdown[c] += (s.ms || 0) / 1000; stepSum += (s.ms || 0) / 1000; }
  breakdown.overhead = Math.max(0, b.ms / 1000 - stepSum);
  for (const k of Object.keys(breakdown)) breakdown[k] = Math.round(breakdown[k] * 100) / 100;

  const bS = b.ms / 1000;
  const ok = diffs.length === 0;
  checkout(repoDir, entry.sha);
  fs.rmSync(cache, { recursive: true, force: true });
  return {
    status: ok ? 'counted' : 'mismatch',
    sha_a: shaA, sha_b: shaB,
    a_ms: a.ms, a_conclusion: aJob ? aJob.status : null,
    b_ms: b.ms,
    gh_b_conclusion: target.conclusion,
    gh_b_wait_s: target.wait_s,
    gh_b_job_duration_s: target.duration_s !== undefined ? target.duration_s : target.job_duration_s,
    br_b_conclusion: bConclusion,
    speedup: ok && target.wait_s && bS > 0 ? Math.round((target.wait_s / bS) * 100) / 100 : null,
    speedup_job_only: ok && (target.duration_s || target.job_duration_s) && bS > 0 ? Math.round(((target.duration_s || target.job_duration_s) / bS) * 100) / 100 : null,
    cached_steps: cmp.cached,
    diffs,
    breakdown,
    steps: bSteps.map(s => ({ name: s.name, outcome: s.outcome, ms: s.ms, cached: s.cached })),
    error: ok ? null : String((bJob && bJob.error) || b.stderr || '').slice(0, 500)
  };
}
