import { randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir, rmdir } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import type { ModelChoice } from './privacy-preference.js';

const expiry = 60_000;
const pattern = /^model-review-(large|off)-([0-9]{13})-([a-f0-9-]{36})$/;
const missing = (e: unknown) => (e as NodeJS.ErrnoException).code === 'ENOENT';

async function privateDirectory(dir: string) {
  const stat = await lstat(dir);
  if (!stat.isDirectory() || stat.isSymbolicLink() ||
      (process.getuid && (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0))) {
    throw Error('Use a BRC home writable only by the service account.');
  }
}
async function discard(dir: string) {
  // Remove only empty markers created by this protocol. Never follow nested links.
  await privateDirectory(dir);
  await rmdir(path.join(dir, 'approved')).catch(e => { if (!missing(e)) throw e; });
  await rmdir(dir);
}
async function pending(home: string) {
  await privateDirectory(home);
  const live = [];
  for (const name of await readdir(home)) {
    const match = pattern.exec(name);
    if (!match) continue;
    const dir = path.join(home, name);
    const until = Number(match[2]);
    try {
      await privateDirectory(dir);
      if (until <= Date.now()) await discard(dir);
      else if (until <= Date.now() + expiry) live.push({dir, until, choice: match[1] as ModelChoice});
    } catch (e) { if (!missing(e)) throw e; }
  }
  return live;
}

// A fresh directory binds a decision to one device home, action and short-lived request.
// The relay cannot send a decision. Protected sessions cannot write arbitrary files.
export async function waitForModelReview(home: string, choice: ModelChoice, signal: AbortSignal) {
  if (signal.aborted || (choice !== 'off' && choice !== 'large')) return false;
  await mkdir(home, {recursive:true, mode:0o700});
  if ((await pending(home)).length) return false;
  const until = Date.now() + expiry;
  const dir = path.join(home, 'model-review-' + choice + '-' + until + '-' + randomUUID());
  await mkdir(dir, {mode:0o700});
  try {
    while (!signal.aborted && Date.now() < until) {
      await privateDirectory(dir);
      try {
        await privateDirectory(path.join(dir, 'approved'));
        return !signal.aborted && Date.now() < until;
      } catch (e) { if (!missing(e)) throw e; }
      await sleep(250, undefined, {signal});
    }
    return false;
  } catch (e) {
    if (signal.aborted || missing(e)) return false;
    throw e;
  } finally { await discard(dir).catch(e => { if (!missing(e)) throw e; }); }
}

export async function reviewModel(home: string, confirm: (choice: ModelChoice, until: number) => Promise<boolean>) {
  const requests = await pending(home);
  if (requests.length !== 1) return false;
  const {dir, choice, until} = requests[0];
  const approved = await confirm(choice, until);
  if (Date.now() >= until) return false;
  await privateDirectory(dir);
  if (!approved) { await discard(dir); return false; }
  await mkdir(path.join(dir, 'approved'), {mode:0o700});
  return true;
}
