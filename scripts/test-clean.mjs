// Give every test invocation its own temporary root. Never sweep shared temp.
import { mkdtempSync, realpathSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';

const args = process.argv.slice(2);
if (!args.length) throw new Error('Missing Node test arguments');
const scratch = mkdtempSync(join(realpathSync.native(tmpdir()), 'brc-test-run-'));
const env = { ...process.env, TMPDIR: scratch, TMP: scratch, TEMP: scratch };
let child;
let interrupted = false;
const signals = ['SIGINT', 'SIGTERM'];
const stop = (signal) => {
  interrupted = true;
  if (child && child.exitCode === null && child.signalCode === null) child.kill(signal);
};
const handlers = signals.map(signal => [signal, () => stop(signal)]);
for (const [signal, handler] of handlers) process.on(signal, handler);
try {
  if (process.platform === 'linux') {
    const start = readFileSync('/proc/self/stat','utf8').split(')').at(-1).trim().split(/\s+/)[19];
    const boot = readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
    writeFileSync(join(scratch,'.brc-workspace.json'),JSON.stringify({schema:1,purpose:'test',
      pid:process.pid,start_ticks:start,boot_id:boot,created:Math.floor(Date.now()/1000)}),{mode:0o600,flag:'wx'});
  }
  child = spawn(process.execPath, args, { env, stdio: 'inherit' });
  const result = await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal }));
  });
  process.exitCode = interrupted || result.signal ? 1 : (result.code ?? 1);
} finally {
  for (const [signal, handler] of handlers) process.removeListener(signal, handler);
  rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}
