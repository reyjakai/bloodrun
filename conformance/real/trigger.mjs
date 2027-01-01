// Dispatch the full compat corpus after every 5th fix commit since bcf192d.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const base = 'bcf192d';
const dir = process.env.BLOODRUN_COMPAT_STATE || path.join(os.homedir(), '.cache', 'bloodrun-compat-ci');
const stateFile = path.join(dir, 'trigger.json');
const log = execFileSync('git', ['log', '--format=%H%x09%s', base + '..HEAD'], { encoding: 'utf8', timeout: 30000 });
const fixes = log.split('\n').filter(Boolean).filter(l => /^(compat|speed|security):/.test(l.split('\t').slice(1).join('\t')));
const milestone = Math.floor(fixes.length / 5);
fs.mkdirSync(dir, { recursive: true });
let last = 0;
if (fs.existsSync(stateFile)) last = JSON.parse(fs.readFileSync(stateFile, 'utf8')).milestone;
console.log('Fix commits since ' + base + ': ' + fixes.length + '; milestone ' + milestone + '; last dispatched milestone ' + last);
if (process.argv.includes('--dry-run')) process.exit(0);
if (milestone > last) {
  const repo = process.env.GITHUB_REPOSITORY;
  const ref = process.env.GITHUB_REF_NAME;
  execFileSync('gh', ['api', '-X', 'POST', 'repos/' + repo + '/actions/workflows/compat.yml/dispatches', '-f', 'ref=' + ref, '-f', 'inputs[timeout]=300'], { encoding: 'utf8', timeout: 30000, stdio: 'inherit' });
  fs.writeFileSync(stateFile, JSON.stringify({ milestone, fixes: fixes.length, sha: process.env.GITHUB_SHA, at: new Date().toISOString() }) + '\n');
  console.log('Dispatched full compat corpus for milestone ' + milestone);
}
