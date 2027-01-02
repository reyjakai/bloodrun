
// Equal-hardware cap for bloodrun: 4 CPUs and 16 GB, like GitHub's standard public-repo runner.
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const CAP_CPUS = 4;
const CAP_MEM = 16 * 1024 * 1024 * 1024;
const SIGTERM_GRACE_MS = 10000;

export function detectCap(isWin) {
  if (isWin) return { method: 'Windows process affinity mask 0xF (4 cores) + 16 GB memory watchdog', cpus: 4, cpu_list: '0-3', memory: 'watchdog', systemd_scope: false };
  // Default CPU list is 0-3; compat CI pins the corpus to 4-7.
  const list = process.env.BLOODRUN_CAP_CPUS || '0-3';
  if (!/^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/.test(list)) throw new Error('invalid BLOODRUN_CAP_CPUS: ' + list);
  const check = "grep Cpus_allowed_list /proc/self/status | awk '{print $2}'";
  const probe = (cmd, args) => {
    const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 15000 });
    return { ok: r.status === 0, actual: (r.stdout || '').trim(), error: String(r.stderr || (r.error && r.error.message) || '').trim().slice(0, 140) };
  };
  const sd = probe('systemd-run', ['--user', '--scope', '--collect', '-p', 'AllowedCPUs=' + list, '-p', 'MemoryMax=16G', '--quiet', 'sh', '-c', 'taskset -pc "$(cat /sys/devices/system/cpu/online)" $$ >/dev/null 2>&1; ' + check]);
  if (sd.ok && sd.actual === list) {
    return { method: 'systemd-run --user --scope -p AllowedCPUs=' + list + ' -p MemoryMax=16G', cpus: 4, cpu_list: list, actual_cpus: sd.actual, memory: 'cgroup', memory_max: '16G', systemd_scope: true };
  }
  const t = probe('systemd-run', ['--user', '--scope', '--collect', '-p', 'MemoryMax=16G', '--quiet', 'taskset', '-c', list, 'sh', '-c', check]);
  if (t.ok && t.actual === list) {
    return { method: 'taskset -c ' + list + ' inside systemd-run --user --scope -p MemoryMax=16G (AllowedCPUs=' + list + ' did not pin: allowed ' + (sd.actual || sd.error) + ')', cpus: 4, cpu_list: list, actual_cpus: t.actual, memory: 'cgroup', memory_max: '16G', systemd_scope: true };
  }
  const ts = probe('systemd-run', ['--user', '--scope', '--collect', '--quiet', 'taskset', '-c', list, 'sh', '-c', check]);
  if (ts.ok && ts.actual === list) {
    return { method: 'taskset -c ' + list + ' inside systemd-run --user --scope + 16 GB memory watchdog', cpus: 4, cpu_list: list, actual_cpus: ts.actual, memory: 'watchdog', memory_max: '16G', systemd_scope: true };
  }
  const t2 = probe('taskset', ['-c', list, 'sh', '-c', check]);
  if (t2.ok && t2.actual === list) {
    return { method: 'taskset -c ' + list + ' + 16 GB memory watchdog', cpus: 4, cpu_list: list, actual_cpus: t2.actual, memory: 'watchdog', memory_max: '16G', systemd_scope: false };
  }
  if (process.env.BLOODRUN_CAP_CPUS) throw new Error('cannot pin bloodrun to CPUs ' + list);
  const sOnly = probe('systemd-run', ['--user', '--scope', '--collect', '--quiet', 'true']);
  if (sOnly.ok) {
    return { method: 'systemd-run --user --scope (taskset unavailable)', cpus: null, memory: null, systemd_scope: true };
  }
  return { method: 'none (taskset unavailable)', cpus: null, memory: null, systemd_scope: false };
}

function treeRss(pid, isWin) {
  if (isWin) {
    const ps = '$all = Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,WorkingSetSize; $ids = New-Object System.Collections.ArrayList; [void]$ids.Add([int]' + pid + '); $sum = [int64]0; for ($i = 0; $i -lt $ids.Count; $i++) { foreach ($p in $all) { if ($p.ProcessId -eq $ids[$i]) { $sum += [int64]$p.WorkingSetSize } ; if ($p.ParentProcessId -eq $ids[$i] -and -not $ids.Contains([int]$p.ProcessId)) { [void]$ids.Add([int]$p.ProcessId) } } }; $sum';
    const r = spawnSync('powershell', ['-NoProfile', '-Command', ps], { encoding: 'utf8', timeout: 15000 });
    return Number((r.stdout || '').trim()) || 0;
  }
  const r = spawnSync('ps', ['-e', '-o', 'pid=,ppid=,rss='], { encoding: 'utf8', timeout: 10000 });
  const rows = (r.stdout || '').trim().split('\n').map(l => l.trim().split(/\s+/).map(Number));
  const kids = new Map(), rss = new Map();
  for (const [p, pp, rr] of rows) { if (!kids.has(pp)) kids.set(pp, []); kids.get(pp).push(p); rss.set(p, rr); }
  let total = 0; const stack = [pid]; const seen = new Set();
  while (stack.length) { const c = stack.pop(); if (seen.has(c)) continue; seen.add(c); total += (rss.get(c) || 0) * 1024; for (const k of kids.get(c) || []) stack.push(k); }
  return total;
}

function killTree(pid, isWin, signal = 'SIGKILL') {
  if (!pid) return;
  if (isWin) { spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { timeout: 10000 }); return; }
  const r = spawnSync('ps', ['-e', '-o', 'pid=,ppid='], { encoding: 'utf8', timeout: 10000 });
  const rows = (r.stdout || '').trim().split('\n').map(l => l.trim().split(/\s+/).map(Number));
  const kids = new Map();
  for (const [p, pp] of rows) { if (!kids.has(pp)) kids.set(pp, []); kids.get(pp).push(p); }
  const stack = [pid]; const all = []; const seen = new Set();
  while (stack.length) { const c = stack.pop(); if (seen.has(c)) continue; seen.add(c); all.push(c); for (const k of kids.get(c) || []) stack.push(k); }
  for (const p of all.reverse()) { try { process.kill(p, signal); } catch {} }
}

function hasLocalDocker(env, isWin) {
  if (isWin) return true;
  if (env && env.DOCKER_HOST) return true;
  if (fs.existsSync('/var/run/docker.sock')) return true;
  const xdg = (env && env.XDG_RUNTIME_DIR) || process.env.XDG_RUNTIME_DIR;
  if (xdg && fs.existsSync(path.join(xdg, 'docker.sock'))) return true;
  return false;
}

// Removes any Docker containers (with -v), Docker networks, and br-step-rt-* / br-dfc-* temp dirs
// labeled with bloodrun.managed=1 and bloodrun.run-tag=<runTag>.
export function cleanupRunTag(runTag, env, isWin) {
  if (!runTag) return;
  if (hasLocalDocker(env, isWin)) {
    // Retry briefly if an interrupted teardown already has a container removal in progress
    // ("removal of container ... is already in progress" or network endpoint still detaching).
    for (let attempt = 0; attempt < 3; attempt++) {
      let needRetry = false;
      const psRes = spawnSync('docker', [
        'ps', '-aq',
        '--filter', 'label=bloodrun.managed=1',
        '--filter', 'label=bloodrun.run-tag=' + runTag,
      ], { encoding: 'utf8', timeout: 15000, env });
      if (psRes.status === 0 && psRes.stdout) {
        const cids = psRes.stdout.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
        if (cids.length > 0) {
          const rmR = spawnSync('docker', ['rm', '-f', '-v', ...cids], { encoding: 'utf8', timeout: 60000, env });
          if (rmR.status !== 0) needRetry = true;
        }
      }
      const netRes = spawnSync('docker', [
        'network', 'ls', '-q',
        '--filter', 'label=bloodrun.managed=1',
        '--filter', 'label=bloodrun.run-tag=' + runTag,
      ], { encoding: 'utf8', timeout: 15000, env });
      if (netRes.status === 0 && netRes.stdout) {
        const nids = netRes.stdout.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
        if (nids.length > 0) {
          const nrmR = spawnSync('docker', ['network', 'rm', ...nids], { encoding: 'utf8', timeout: 60000, env });
          if (nrmR.status !== 0) needRetry = true;
        }
      }
      if (!needRetry) break;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
    }
  }
  const roots = new Set([os.tmpdir()]);
  if (env) {
    for (const k of ['TMPDIR', 'TEMP', 'TMP']) {
      if (env[k]) roots.add(env[k]);
    }
  }
  for (const root of roots) {
    let entries;
    try { entries = fs.readdirSync(root); } catch { continue; }
    for (const name of entries) {
      if (!name.startsWith('br-step-rt-') && !name.startsWith('br-dfc-')) continue;
      const full = path.join(root, name);
      try {
        const st = fs.lstatSync(full);
        if (!st.isDirectory() || st.isSymbolicLink()) continue;
        const metaPath = path.join(full, '.bloodrun-meta');
        const mst = fs.lstatSync(metaPath);
        if (!mst.isFile() || mst.isSymbolicLink() || mst.size > 4096) continue;
        const lines = fs.readFileSync(metaPath, 'utf8').split(/\r?\n/).map(s => s.trim());
        if (lines.includes('bloodrun.managed=1') && lines.includes('bloodrun.run-tag=' + runTag)) {
          fs.rmSync(full, { recursive: true, force: true });
        }
      } catch {}
    }
  }
}

// Runs bin with args under the cap. Resolves { status, stdout, stderr, ms, timedOut, memKilled }.
export function runCapped(bin, args, o, cap, isWin) {
  return new Promise((resolve) => {
    const baseEnv = o.env || process.env;
    const runTag = (baseEnv.BLOODRUN_RUN_TAG && /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}$/.test(baseEnv.BLOODRUN_RUN_TAG))
      ? baseEnv.BLOODRUN_RUN_TAG
      : ('br-cap-' + process.pid + '-' + crypto.randomBytes(6).toString('hex'));
    const childEnv = { ...baseEnv, BLOODRUN_RUN_TAG: runTag };

    let cmd = bin, cmdArgs = args;
    let unitName = '';
    const useScope = !isWin && Boolean(cap.systemd_scope || cap.method.startsWith('systemd-run') || cap.memory === 'cgroup');
    if (isWin) {
      const q = (a) => "'" + String(a).replace(/'/g, "''") + "'";
      const script = '$p = Start-Process -FilePath ' + q(bin) + ' -ArgumentList @(' + args.map(q).join(',') + ') -NoNewWindow -PassThru -RedirectStandardOutput ' + q(o.outFile) + ' -RedirectStandardError ' + q(o.errFile) + '; $null = $p.Handle; try { $p.ProcessorAffinity = [IntPtr]15 } catch {}; $p.WaitForExit(); exit $p.ExitCode';
      cmd = 'powershell'; cmdArgs = ['-NoProfile', '-Command', script];
      fs.writeFileSync(o.outFile, ''); fs.writeFileSync(o.errFile, '');
    } else if (useScope) {
      unitName = 'bloodrun-cap-' + process.pid + '-' + crypto.randomBytes(4).toString('hex') + '.scope';
      cmd = 'systemd-run';
      cmdArgs = ['--user', '--scope', '--collect', '--unit=' + unitName];
      if (cap.method.startsWith('systemd-run --user --scope -p AllowedCPUs=')) {
        cmdArgs.push('-p', 'AllowedCPUs=' + cap.cpu_list, '-p', 'MemoryMax=16G', '--quiet', bin, ...args);
      } else if (cap.memory === 'cgroup' && cap.cpu_list) {
        cmdArgs.push('-p', 'MemoryMax=16G', '--quiet', 'taskset', '-c', cap.cpu_list, bin, ...args);
      } else if (cap.cpu_list) {
        cmdArgs.push('--quiet', 'taskset', '-c', cap.cpu_list, bin, ...args);
      } else {
        cmdArgs.push('--quiet', bin, ...args);
      }
    } else if (cap.method.startsWith('taskset')) {
      cmd = 'taskset'; cmdArgs = ['-c', cap.cpu_list, bin, ...args];
    }

    const t0 = performance.now();
    const spawnOpts = {
      cwd: o.cwd,
      env: childEnv,
      stdio: isWin ? 'ignore' : ['ignore', 'pipe', 'pipe'],
      detached: !isWin && !useScope,
    };
    const ch = spawn(cmd, cmdArgs, spawnOpts);
    let stdout = '', stderr = '', timedOut = false, memKilled = false;
    let stopInitiated = false;
    let settled = false;
    let killTimer = null;

    if (!isWin) { ch.stdout.on('data', d => { stdout += d; }); ch.stderr.on('data', d => { stderr += d; }); }

    const forceKillGroup = () => {
      if (unitName) {
        spawnSync('systemctl', ['--user', 'kill', '--kill-who=all', '--signal=SIGKILL', unitName], { timeout: 10000, stdio: 'ignore' });
      }
      if (!isWin && !useScope && ch.pid) {
        try { process.kill(-ch.pid, 'SIGKILL'); } catch {}
      }
      killTree(ch.pid, isWin, 'SIGKILL');
    };

    const gracefulStop = () => {
      if (stopInitiated) return;
      stopInitiated = true;
      if (isWin) {
        killTree(ch.pid, true, 'SIGKILL');
        return;
      }
      // Send SIGTERM to bloodrun so its signal handler runs stop_job_services() and temp cleanup,
      // wait ~10s, then SIGKILL the entire systemd scope / process group if still alive.
      if (ch.pid) {
        try { process.kill(ch.pid, 'SIGTERM'); } catch {}
      }
      killTimer = setTimeout(() => {
        killTimer = null;
        forceKillGroup();
      }, SIGTERM_GRACE_MS);
    };

    const finish = (status, errStr) => {
      if (settled) return;
      settled = true;
      clearTimeout(tt);
      if (watch) clearInterval(watch);
      if (killTimer) { clearTimeout(killTimer); killTimer = null; }
      const ms = Math.round(performance.now() - t0);
      if (isWin) { try { stdout = fs.readFileSync(o.outFile, 'utf8'); stderr = fs.readFileSync(o.errFile, 'utf8'); } catch {} }
      if (errStr) stderr = errStr;
      // Ensure no orphaned child processes linger in the systemd scope or process group after exit, then remove labeled resources.
      if (timedOut || memKilled) {
        if (unitName) {
          spawnSync('systemctl', ['--user', 'kill', '--kill-who=all', '--signal=SIGKILL', unitName], { timeout: 5000, stdio: 'ignore' });
        } else if (!isWin && !useScope && ch.pid) {
          try { process.kill(-ch.pid, 'SIGKILL'); } catch {}
        }
      }
      cleanupRunTag(runTag, childEnv, isWin);
      resolve({ status, stdout, stderr, ms, timedOut, memKilled });
    };

    const tt = setTimeout(() => { timedOut = true; gracefulStop(); }, o.timeout);
    const watch = cap.memory === 'watchdog' ? setInterval(() => {
      if (treeRss(ch.pid, isWin) > CAP_MEM) { memKilled = true; gracefulStop(); }
    }, 1000) : null;
    ch.on('close', (code) => finish(code, null));
    ch.on('error', (e) => finish(null, String(e)));
  });
}
