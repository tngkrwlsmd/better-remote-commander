import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, symlink, realpath, stat, rm, rename, readlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { restoreWindowsAgentLinks, windowsRelativeInside } from './restore-windows-agent-links.mjs';

const options = {skip: process.platform !== 'win32'};

test('maps a renamed staging path onto the relative location under the installed root', () => {
  assert.deepEqual(
    windowsRelativeInside('\\\\?\\C:\\Users\\user\\Programs\\.brc-agent.new-1234abcd\\node_modules\\.pnpm\\dep\\node_modules\\dep', 'c:/users/user/Programs/.brc-agent.new-1234abcd/'),
    ['node_modules', '.pnpm', 'dep', 'node_modules', 'dep'],
  );
  assert.deepEqual(windowsRelativeInside('C:\\work\\.brc-agent.new-1\\a', 'C:\\work\\.brc-agent.new-1'), ['a']);
  assert.equal(windowsRelativeInside('C:\\work\\other\\a', 'C:\\work\\.brc-agent.new-1'), null);
  assert.equal(windowsRelativeInside('C:\\work\\.brc-agent.new-12\\a', 'C:\\work\\.brc-agent.new-1'), null);
  assert.deepEqual(windowsRelativeInside('\\\\server\\share\\old\\a', '\\\\server\\share\\old'), ['a']);
});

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

test('retargets junctions that still point at the renamed staging folder', options, async t => {
  const base = await mkdtemp(join(tmpdir(), 'brc-retarget-links-'));
  t.after(() => rm(base, {recursive:true, force:true}));
  const staging = join(base, '.brc-agent.new-1234abcd');
  const dependency = join(staging, 'node_modules', '.pnpm', 'dep@1.0.0', 'node_modules', 'dep');
  await mkdir(dependency, {recursive:true});
  const alias = join(staging, 'node_modules', 'dep');
  await symlink(dependency, alias, 'junction');
  const target = join(base, 'brc-agent');
  await rename(staging, target);
  assert.equal(await restoreWindowsAgentLinks(target, {previousRoot: staging}), 1);
  const link = join(target, 'node_modules', 'dep');
  const linkTarget = await readlink(link);
  assert.ok(!linkTarget.toLowerCase().includes(basename(staging)), `junction still points at staging: ${linkTarget}`);
  assert.equal(await realpath(link), await realpath(join(target, 'node_modules', '.pnpm', 'dep@1.0.0', 'node_modules', 'dep')));
  assert.ok((await stat(link)).isDirectory());
  // 반복 실행해도 같은 설치 폴더 안을 가리킨다.
  assert.equal(await restoreWindowsAgentLinks(target, {previousRoot: staging}), 1);
  assert.equal(await realpath(link), await realpath(join(target, 'node_modules', '.pnpm', 'dep@1.0.0', 'node_modules', 'dep')));
});

test('refuses to retarget a link that does not belong to the previous staging folder', options, async t => {
  const base = await mkdtemp(join(tmpdir(), 'brc-retarget-outside-'));
  t.after(() => rm(base, {recursive:true, force:true}));
  const staging = join(base, '.brc-agent.new-aaaaaaaa');
  const outside = join(base, 'outside');
  await mkdir(staging, {recursive:true});
  await mkdir(outside, {recursive:true});
  await symlink(outside, join(staging, 'alias'), 'junction');
  const target = join(base, 'brc-agent');
  await rename(staging, target);
  await assert.rejects(restoreWindowsAgentLinks(target, {previousRoot: staging}), /External agent link/);
});
