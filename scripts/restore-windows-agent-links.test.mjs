import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, symlink, realpath, stat, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { restoreWindowsAgentLinks } from './restore-windows-agent-links.mjs';

const options = {skip: process.platform !== 'win32'};
async function fixture(t) {
  const base = await mkdtemp(join(tmpdir(), 'brc-restore-links-'));
  t.after(() => rm(base, {recursive:true, force:true}));
  const root = join(base, 'package');
  const dep = join(root, 'dependency');
  await mkdir(dep, {recursive:true});
  return {base, root, dep};
}
test('restores verified in-package directory links and is repeatable', options, async t => {
  const {root,dep} = await fixture(t);
  const link = join(root,'alias');
  await symlink(dep,link,'junction');
  assert.equal(await restoreWindowsAgentLinks(root),1);
  assert.equal(await realpath(link),await realpath(dep));
  assert.ok((await stat(link)).isDirectory());
  assert.equal(await restoreWindowsAgentLinks(root),1);
});
test('rejects outside paths before changing links', options, async t => {
  const {base,root,dep} = await fixture(t);
  const outside = join(base,'outside');
  await mkdir(outside);
  const good = join(root,'alias');
  const bad = join(root,'unexpected');
  await symlink(dep,good,'junction');
  await symlink(outside,bad,'junction');
  await assert.rejects(restoreWindowsAgentLinks(root), /External agent link/);
  assert.equal(await realpath(good),await realpath(dep));
  assert.equal(await realpath(bad),await realpath(outside));
});

test('accepts a Windows absolute alias only when its real target is inside', options, async t => {
  const {base,root,dep} = await fixture(t);
  const alternate = join(base,'alternate');
  await symlink(root,alternate,'junction');
  const link = join(root,'alias');
  await symlink(join(alternate,'dependency'),link,'junction');
  assert.equal(await restoreWindowsAgentLinks(root),1);
  assert.equal(await realpath(link),await realpath(dep));
});
