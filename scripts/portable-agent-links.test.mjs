import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, symlink, lstat, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { preparePortableLinks } from './portable-agent-links.mjs';

async function fixture(t) {
  const base = await mkdtemp(join(tmpdir(), 'brc-portable-links-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const root = join(base, '.agent-package');
  const source = join(base, 'packages', 'agent');
  const alias = join(root, 'node_modules', '.pnpm', 'node_modules', 'brc-agent');
  const dependency = join(root, 'dependency');
  await Promise.all([mkdir(dirname(alias), { recursive: true }), mkdir(source, { recursive: true }), mkdir(dependency, { recursive: true })]);
  const link = (target, path) => symlink(process.platform === 'win32' ? target : relative(dirname(path), target), path, process.platform === 'win32' ? 'junction' : 'dir');
  return { root, source, alias, dependency, link };
}

test('only the pnpm workspace self-alias is removed; internal dependencies remain', async t => {
  const { root, source, alias, dependency, link } = await fixture(t);
  await link(source, alias);
  const internal = join(root, 'internal');
  await link(dependency, internal);
  await preparePortableLinks(root, source);
  await assert.rejects(lstat(alias), { code: 'ENOENT' });
  assert.equal(await realpath(internal), await realpath(dependency));
});

test('any other external dependency fails closed', async t => {
  const { root, source, link } = await fixture(t);
  await link(source, join(root, 'unexpected'));
  await assert.rejects(preparePortableLinks(root, source), /Non-portable agent link/);
});

test('a package without the redundant alias is valid', async t => {
  const { root, source } = await fixture(t);
  await preparePortableLinks(root, source);
});
