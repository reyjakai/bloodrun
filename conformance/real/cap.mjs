
// Equal-hardware cap for bloodrun: 4 CPUs and 16 GB, like GitHub's standard public-repo runner.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';

export const CAP_CPUS = 4;
const CAP_MEM = 16 * 1024 * 1024 * 1024;

export function detectCap(isWin) {
  if (isWin) return { method: 'Windows process affinity mask 0xF (4 cores) + 16 GB memory watchdog', cpus: 4, cpu_list: '0-3', memory: 'watchdog' };
  // Default CPU list is 0-3; compat CI pins the corpus to 4-7.
  const list = process.env.BLOODRUN_CAP_CPUS || '0-3';
  if (!/^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/.test(list)) throw new Error('invalid BLOODRUN_CAP_CPUS: ' + list);
  const check = "grep Cpus_allowed_list /proc/self/status | awk '{print $2}'";
  const probe = (cmd, args) => {
    const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 15000 });
    return { ok: r.status === 0, actual: (r.stdout || '').trim(), error: String(r.stderr || (r.error && r.error.message) || '').trim().slice(0, 140) };
  };
  const sd = probe('systemd-run', ['--user', '--scope', '-p', 'AllowedCPUs=' + list, '-p', 'MemoryMax=16G', '--quiet', 'sh', '-c', 'taskset -pc "$(cat /sys/devices/system/cpu/online)" $$ >/dev/null 2>&1; ' + check]);
  if (sd.ok && sd.actual === list) {
    return { method: 'systemd-run --user --scope -p AllowedCPUs=' + list + ' -p MemoryMax=16G', cpus: 4, cpu_list: list, actual_cpus: sd.actual, memory: 'cgroup', memory_max: '16G' };
  }
  const t = probe('systemd-run', ['--user', '--scope', '-p', 'MemoryMax=16G', '--quiet', 'taskset', '-c', list, 'sh', '-c', check]);
  if (t.ok && t.actual === list) {
    return { method: 'taskset -c ' + list + ' inside systemd-run --user --scope -p MemoryMax=16G (AllowedCPUs=' + list + ' did not pin: allowed ' + (sd.actual || sd.error) + ')', cpus: 4, cpu_list: list, actual_cpus: t.actual, memory: 'cgroup', memory_max: '16G' };
  }
  const t2 = probe('taskset', ['-c', list, 'sh', '-c', check]);
  if (t2.ok && t2.actual === list) {
    return { method: 'taskset -c ' + list + ' + 16 GB memory watchdog', cpus: 4, cpu_list: list, actual_cpus: t2.actual, memory: 'watchdog', memory_max: '16G' };
  }
  if (process.env.BLOODRUN_CAP_CPUS) throw new Error('cannot pin bloodrun to CPUs ' + list);
  return { method: 'none (taskset unavailable)', cpus: null, memory: null };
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

function killTree(pid, isWin) {
  if (isWin) { spawnSync('taskkill', ['/PID', String(pid), '/T', '/F']); return; }
  const r = spawnSync('ps', ['-e', '-o', 'pid=,ppid='], { encoding: 'utf8' });
  const rows = (r.stdout || '').trim().split('\n').map(l => l.trim().split(/\s+/).map(Number));
  const kids = new Map();
  for (const [p, pp] of rows) { if (!kids.has(pp)) kids.set(pp, []); kids.get(pp).push(p); }
  const stack = [pid]; const all = [];
  while (stack.length) { const c = stack.pop(); all.push(c); for (const k of kids.get(c) || []) stack.push(k); }
  for (const p of all.reverse()) { try { process.kill(p, 'SIGKILL'); } catch {} }
}

// Runs bin with args under the cap. Resolves { status, stdout, stderr, ms, timedOut, memKilled }.
export function runCapped(bin, args, o, cap, isWin) {
  return new Promise((resolve) => {
    let cmd = bin, cmdArgs = args;
    if (isWin) {
      const q = (a) => "'" + String(a).replace(/'/g, "''") + "'";
      const script = '$p = Start-Process -FilePath ' + q(bin) + ' -ArgumentList @(' + args.map(q).join(',') + ') -NoNewWindow -PassThru -RedirectStandardOutput ' + q(o.outFile) + ' -RedirectStandardError ' + q(o.errFile) + '; $null = $p.Handle; try { $p.ProcessorAffinity = [IntPtr]15 } catch {}; $p.WaitForExit(); exit $p.ExitCode';
      cmd = 'powershell'; cmdArgs = ['-NoProfile', '-Command', script];
      fs.writeFileSync(o.outFile, ''); fs.writeFileSync(o.errFile, '');
    } else if (cap.method.startsWith('systemd-run')) {
      cmd = 'systemd-run'; cmdArgs = ['--user', '--scope', '-p', 'AllowedCPUs=' + cap.cpu_list, '-p', 'MemoryMax=16G', '--quiet', bin, ...args];
    } else if (cap.memory === 'cgroup' && cap.method.startsWith('taskset')) {
      cmd = 'systemd-run'; cmdArgs = ['--user', '--scope', '-p', 'MemoryMax=16G', '--quiet', 'taskset', '-c', cap.cpu_list, bin, ...args];
    } else if (cap.method.startsWith('taskset')) {
      cmd = 'taskset'; cmdArgs = ['-c', cap.cpu_list, bin, ...args];
    }
    const t0 = performance.now();
    const ch = spawn(cmd, cmdArgs, { cwd: o.cwd, env: o.env, stdio: isWin ? 'ignore' : ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '', timedOut = false, memKilled = false;
    if (!isWin) { ch.stdout.on('data', d => { stdout += d; }); ch.stderr.on('data', d => { stderr += d; }); }
    const tt = setTimeout(() => { timedOut = true; killTree(ch.pid, isWin); }, o.timeout);
    const watch = cap.memory === 'watchdog' ? setInterval(() => { if (treeRss(ch.pid, isWin) > CAP_MEM) { memKilled = true; killTree(ch.pid, isWin); } }, 1000) : null;
    ch.on('close', (code) => {
      clearTimeout(tt); if (watch) clearInterval(watch);
      const ms = Math.round(performance.now() - t0);
      if (isWin) { try { stdout = fs.readFileSync(o.outFile, 'utf8'); stderr = fs.readFileSync(o.errFile, 'utf8'); } catch {} }
      resolve({ status: code, stdout, stderr, ms, timedOut, memKilled });
    });
    ch.on('error', (e) => { clearTimeout(tt); if (watch) clearInterval(watch); resolve({ status: null, stdout, stderr: String(e), ms: Math.round(performance.now() - t0), timedOut, memKilled }); });
  });
}
