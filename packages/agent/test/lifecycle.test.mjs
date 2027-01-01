// 설치·상태·업데이트·삭제 라이프사이클 시험. 모든 경로와 자격증명은 일회용 임시 폴더를 사용한다.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { chmodSync, copyFileSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const windows = process.platform === 'win32';
const runtimeName = windows ? 'node.exe' : 'node';
const launcherName = windows ? 'brc-agent.cmd' : 'brc-agent';
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const scratch = mkdtempSync(path.join(realpathSync.native(tmpdir()), 'brc-lifecycle-test-'));
process.env.BRC_LOG_LEVEL = 'silent';

const { getAgentStatus, installAgent, updateAgent, uninstallAgent, defaultInstallDir } = await import('../dist/lifecycle.js');
const { saveCredentials } = await import('../dist/transport/pairing.js');
const { stopAgentProcess, runningAgentPids } = await import('../dist/service.js');
const { buildRelay } = await import('../../relay/dist/app.js');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(condition, label, timeout = 15000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await sleep(40);
  }
  throw new Error('Timed out waiting for ' + label);
}

// Windows requires a real node.exe inside runtime/. POSIX can use a tiny wrapper that
// forwards to the current Node executable, keeping the disposable archives small and fast.
const cachedRuntime = windows ? path.join(scratch, `runtime-${runtimeName}`) : null;
if (windows) copyFileSync(process.execPath, cachedRuntime);

function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

function fixtureDir(version, extra = '') {
  const dir = mkdtempSync(path.join(scratch, `fixture-${version}-`));
  mkdirSync(path.join(dir, 'dist'), { recursive: true });
  mkdirSync(path.join(dir, 'runtime'), { recursive: true });
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'brc-agent', version, type: 'module' }));
  writeFileSync(path.join(dir, 'brc-package.json'), JSON.stringify({ schema: 1, revision: 'a'.repeat(40), version, platform: process.platform, arch: process.arch, node: process.version }));
  writeFileSync(path.join(dir, 'dist', 'cli.js'),
    `const version = ${JSON.stringify(version)};\n` +
    `const extra = ${JSON.stringify(extra)};\n` +
    `import { writeFileSync } from 'node:fs';\n` +
    `if (process.argv.includes('--version')) { if (extra === 'fail-version') { console.error('simulated broken package'); process.exit(1); } console.log('brc-agent ' + version + ' (core ' + version + ')'); process.exit(0); }\n` +
    `if (process.argv.includes('--fake-agent')) { setInterval(() => {}, 1000); }\n` +
    `if (process.argv.includes('--no-browser')) { writeFileSync(new URL('./agent-started.txt', import.meta.url), version); console.log('fake-agent ' + version + ' ' + extra); setInterval(() => {}, 1000); }\n` +
    `if (process.argv.includes('--install-service')) { if (extra === 'service-fail') { console.error('Service setup failed: schtasks failed'); process.exit(1); } console.log('installed-service'); process.exit(0); }\n` +
    `console.log('fake-cli ' + version + ' ' + extra + ' ' + process.argv.slice(2).join(' '));\n`);
  const runtimeFile = path.join(dir, 'runtime', runtimeName);
  if (windows) {
    try { linkSync(cachedRuntime, runtimeFile); }
    catch { copyFileSync(cachedRuntime, runtimeFile); }
  } else {
    writeFileSync(runtimeFile, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} "$@"\n`);
    chmodSync(runtimeFile, 0o755);
  }
  writeFileSync(path.join(dir, launcherName), windows ? '@echo off\r\n' : '#!/bin/sh\nexec "$(dirname "$0")/runtime/node" "$(dirname "$0")/dist/cli.js" "$@"\n');
  if (!windows) chmodSync(path.join(dir, launcherName), 0o755);
  copyFileSync(path.join(repoRoot, 'packages', 'agent', 'assets', 'brc-agent.ico'), path.join(dir, 'brc-agent.ico'));
  copyFileSync(path.join(repoRoot, 'scripts', 'restore-windows-agent-links.mjs'), path.join(dir, 'restore-windows-agent-links.mjs'));
  return dir;
}

// 실제 패키지처럼 node_modules 의존성을 정션으로 연결한 포터블 폴더.
// dist/cli.js는 그 의존성을 불러와야만 --version 을 출력하므로, 설치 폴더 이름이
// 바뀐 뒤 링크가 끊기면 설치 검증이 실제로 실패한다.
function linkedFixtureDir(version, extra = '') {
  const dir = fixtureDir(version, extra);
  const dependency = path.join(dir, 'node_modules', '.pnpm', 'brc-fixture-dep@1.0.0', 'node_modules', 'brc-fixture-dep');
  mkdirSync(dependency, { recursive: true });
  writeFileSync(path.join(dependency, 'package.json'), JSON.stringify({ name: 'brc-fixture-dep', version: '1.0.0', type: 'module', main: 'index.js' }));
  writeFileSync(path.join(dependency, 'index.js'), `export const marker = ${JSON.stringify(`junction-dep-${version}`)};\n`);
  const alias = path.join(dir, 'node_modules', 'brc-fixture-dep');
  if (windows) symlinkSync(dependency, alias, 'junction');
  else symlinkSync(path.relative(path.dirname(alias), dependency), alias, 'dir');
  writeFileSync(path.join(dir, 'dist', 'cli.js'),
    `import { marker } from 'brc-fixture-dep';\n` +
    `const version = ${JSON.stringify(version)};\n` +
    `const extra = ${JSON.stringify(extra)};\n` +
    `if (process.argv.includes('--version')) {\n` +
    `  if (marker !== ${JSON.stringify(`junction-dep-${version}`)}) { console.error('unexpected dependency ' + marker); process.exit(1); }\n` +
    `  if (extra === 'fail-after-rename' && /\\/install\\/dist\\/cli\\.js$/.test(import.meta.url)) { console.error('simulated installed verification failure'); process.exit(1); }\n` +
    `  console.log('brc-agent ' + version + ' (core ' + version + ')'); process.exit(0);\n` +
    `}\n` +
    `if (process.argv.includes('--install-service')) { console.log('installed-service'); process.exit(0); }\n` +
    `console.log('fake-cli ' + version + ' ' + marker + ' ' + process.argv.slice(2).join(' '));\n`);
  return dir;
}

function collectLinks(root) {
  const links = [];
  const pending = [root];
  while (pending.length) {
    const dir = pending.pop();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const current = path.join(dir, entry.name);
      const info = lstatSync(current);
      if (info.isSymbolicLink()) links.push(current);
      else if (info.isDirectory()) pending.push(current);
    }
  }
  return links;
}

// 설치 폴더 안의 모든 정션이 (사라진) 스테이징 폴더가 아니라 설치 폴더 안을 가리키고,
// 설치 복사본이 스스로 실행되는지 확인한다. 스테이징·백업 폴더도 남아 있으면 안 된다.
function assertInstalledLinksWork(installDir, expectedVersion) {
  const rootReal = realpathSync(installDir);
  const links = collectLinks(installDir);
  assert.ok(links.length >= 1, 'fixture must contain a directory junction');
  for (const link of links) {
    const target = readlinkSync(link);
    assert.ok(!target.toLowerCase().includes('.brc-agent.new-'), `junction still points at the staging folder: ${link} -> ${target}`);
    const resolved = realpathSync(link);
    const rel = path.relative(rootReal, resolved);
    assert.ok(rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel), `junction escapes the install folder: ${link} -> ${resolved}`);
    assert.ok(statSync(link).isDirectory());
  }
  const leftovers = readdirSync(path.dirname(installDir)).filter((name) => name.startsWith('.brc-agent.new-') || name === '.brc-agent.backup');
  assert.deepEqual(leftovers, [], 'staging/backup folders must be removed');
  const run = spawnSync(path.join(installDir, 'runtime', runtimeName), [path.join(installDir, 'dist', 'cli.js'), '--version'], { encoding: 'utf8', timeout: 20000, windowsHide: true });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.ok(run.stdout.startsWith(`brc-agent ${expectedVersion}`), `installed copy ran with unexpected version: ${run.stdout}`);
}

function buildArchive(dir, archivePath) {
  const tar = windows ? 'tar.exe' : 'tar';
  const result = spawnSync(tar, ['-czf', archivePath, '-C', dir, '.'], { encoding: 'utf8', timeout: 120000 });
  assert.equal(result.status, 0, `tar failed: ${result.stderr}`);
  return archivePath;
}

const archiveCache = new Map();
async function archiveFor(key, version, extra = '') {
  if (!archiveCache.has(key)) {
    const dir = fixtureDir(version, extra);
    const archive = buildArchive(dir, path.join(scratch, `brc-agent-test-${key}.tar.gz`));
    archiveCache.set(key, archive);
  }
  return archiveCache.get(key);
}

function useEnv(name) {
  const base = path.join(scratch, name);
  mkdirSync(base, { recursive: true });
  const home = path.join(base, 'home');
  const install = path.join(base, 'install');
  mkdirSync(home, { recursive: true });
  process.env.BRC_HOME = home;
  process.env.BRC_INSTALL_DIR = install;
  return { base, home, install };
}

function seedCredentials(home, overrides = {}) {
  const credentials = { relayUrl: 'https://relay.example.invalid', deviceId: 'life-device-001', deviceToken: 'PRIVATE_LIFECYCLE_TOKEN_5f2a', name: 'Lifecycle PC', pairedAt: 'test', ...overrides };
  writeFileSync(path.join(home, 'device.json'), JSON.stringify(credentials));
  return credentials;
}

after(() => { rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); });

test('설치 전에는 미설치로 보이고, 로컬 아카이브로 설치하면 버전·경로·연결 정보를 표시한다(토큰 제외)', async () => {
  const env = useEnv('install-basic');
  assert.equal(defaultInstallDir(), env.install);
  const before = await getAgentStatus();
  assert.match(before, /설치되지 않음/);
  assert.ok(before.includes(env.install));
  assert.match(before, /릴레이: 등록 안 됨/);

  const credentials = seedCredentials(env.home);
  writeFileSync(path.join(env.home, 'config.json'), JSON.stringify({ allowedDirectories: [env.home] }));
  const archive = await archiveFor('v1', '9.1.0', 'one');
  const result = await installAgent({ archive, installDir: env.install, nonInteractive: true, service: false });
  assert.equal(result.version, '9.1.0');
  assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.1.0');
  assert.ok(existsSync(path.join(env.install, 'dist', 'cli.js')));
  assert.ok(existsSync(path.join(env.install, 'runtime', runtimeName)));
  assert.ok(existsSync(path.join(env.install, launcherName)));
  assert.equal(sha256(path.join(env.install, 'brc-agent.ico')), sha256(path.join(repoRoot, 'packages', 'agent', 'assets', 'brc-agent.ico')), 'install must copy the Windows icon into the install folder');
  const lines = result.lines.join('\n');
  assert.match(lines, /설치 완료 \(v9\.1\.0\)/);
  assert.ok(lines.includes(env.install));
  assert.ok(lines.includes(credentials.relayUrl));
  assert.ok(lines.includes(credentials.deviceId));
  assert.ok(!lines.includes(credentials.deviceToken), 'install output must not include the device token');

  const status = await getAgentStatus();
  assert.match(status, /설치됨 · v9\.1\.0/);
  assert.ok(status.includes(env.install));
  assert.ok(status.includes(credentials.relayUrl));
  assert.ok(status.includes(credentials.name));
  assert.ok(status.includes(credentials.deviceId));
  assert.ok(!status.includes(credentials.deviceToken), 'status must never print the device token');
  assert.equal(existsSync(path.join(env.home, 'device.json')), true, 'existing pairing must be kept');
  assert.equal(readFileSync(path.join(env.home, 'config.json'), 'utf8'), JSON.stringify({ allowedDirectories: [env.home] }));
});

test('대화형 설치는 릴레이 주소와 기기 이름을 묻고 기기 승인·등록까지 한 흐름으로 진행한다', async () => {
  const env = useEnv('install-interactive');
  const archive = await archiveFor('v1', '9.1.0', 'one');
  const prompts = [];
  const writes = [];
  const answers = ['https://relay.example.invalid', 'My Laptop'];
  const io = {
    ask: async (prompt) => { prompts.push(prompt); return answers.length ? answers.shift() : null; },
    write: (line) => writes.push(line),
  };
  let pairCalls = 0;
  const result = await installAgent({
    archive, installDir: env.install, service: false, io,
    pair: async (options) => {
      pairCalls++;
      assert.equal(options.relayUrl, 'https://relay.example.invalid');
      assert.equal(options.name, 'My Laptop');
      const saved = { relayUrl: options.relayUrl, deviceId: 'interactive-device-1', deviceToken: 'PRIVATE_INTERACTIVE_TOKEN_91', name: options.name, pairedAt: '2026-12-26T00:00:00.000Z' };
      saveCredentials(saved);
      return saved;
    },
  });
  assert.equal(pairCalls, 1);
  assert.match(prompts[0], /릴레이 주소/);
  assert.match(prompts[1], /기기 이름/);
  assert.ok(writes.some((line) => line.includes('승인')));
  assert.ok(result.lines.join('\n').includes('interactive-device-1'));
  const status = await getAgentStatus();
  assert.match(status, /릴레이: https:\/\/relay\.example\.invalid/);
  assert.ok(status.includes('My Laptop'));

  // 이미 등록된 연결은 Enter(기본값)로 그대로 재사용한다.
  const keepPrompts = [];
  const keepResult = await installAgent({
    archive, installDir: env.install, service: false,
    io: { ask: async (prompt) => { keepPrompts.push(prompt); return ''; }, write: () => {} },
    pair: async () => { throw new Error('must not pair again'); },
  });
  assert.equal(keepPrompts.length, 1);
  assert.match(keepPrompts[0], /기존 연결을 그대로 사용할까요/);
  assert.ok(keepResult.lines.join('\n').includes('interactive-device-1'));
});

test('로컬 아카이브 업데이트는 ~/.brc 연결·설정을 유지하고, 손상·SHA-256 불일치·릴리스 없음이면 기존 설치를 보존한다', async () => {
  const env = useEnv('update-basic');
  const credentials = seedCredentials(env.home);
  writeFileSync(path.join(env.home, 'config.json'), '{"allowedDirectories":["preserve-me"]}');
  writeFileSync(path.join(env.home, 'project.txt'), 'preserve-project');
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  const install = await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });
  assert.equal(install.version, '9.1.0');

  const v2 = await archiveFor('v2', '9.2.0', 'two');
  const sumsFile = path.join(path.dirname(v2), 'SHA256SUMS.txt');
  writeFileSync(sumsFile, `${sha256(v2)}  ${path.basename(v2)}\n`);
  try {
    const updated = await updateAgent({ fromArchive: v2, installDir: env.install });
    assert.equal(updated.changed, true);
    assert.equal(updated.fromVersion, '9.1.0');
    assert.equal(updated.toVersion, '9.2.0');
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');
    assert.ok(updated.lines.join('\n').includes('v9.1.0에서 v9.2.0'));
    assert.deepEqual(JSON.parse(readFileSync(path.join(env.home, 'device.json'), 'utf8')), credentials);
    assert.equal(readFileSync(path.join(env.home, 'config.json'), 'utf8'), '{"allowedDirectories":["preserve-me"]}');
    assert.equal(readFileSync(path.join(env.home, 'project.txt'), 'utf8'), 'preserve-project');
    assert.equal(existsSync(path.join(path.dirname(env.install), '.brc-agent.backup')), false, 'backup must be cleaned after a successful update');
    assert.match(await getAgentStatus(), /설치됨 · v9\.2\.0/);

    // SHA-256 불일치(SHA256SUMS.txt): 기존 설치본을 건드리지 않고 중단한다.
    writeFileSync(sumsFile, `${'0'.repeat(64)}  ${path.basename(v2)}\n`);
    await assert.rejects(updateAgent({ fromArchive: v2, installDir: env.install }), /SHA-256이 일치하지 않습니다/);
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');

    // SHA-256 불일치(--sha256): 마찬가지로 중단한다.
    await assert.rejects(updateAgent({ fromArchive: v2, installDir: env.install, sha256: 'f'.repeat(64) }), /SHA-256이 일치하지 않습니다/);
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');
    writeFileSync(sumsFile, `${sha256(v2)}  ${path.basename(v2)}\n`);

    // 손상된 압축파일: 기존 설치본 유지.
    const corrupt = path.join(scratch, 'corrupt-agent.tar.gz');
    writeFileSync(corrupt, 'this is not a tar.gz archive');
    await assert.rejects(updateAgent({ fromArchive: corrupt, installDir: env.install }), /압축파일을 풀지 못했습니다/);
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');

    // 없는 압축파일.
    await assert.rejects(updateAgent({ fromArchive: path.join(scratch, 'missing.tar.gz'), installDir: env.install }), /찾을 수 없습니다/);

    // 공개 릴리스가 없는 저장소: 기존 설치본 유지하고 안내 문구를 돌려준다.
    await assert.rejects(
      updateAgent({ installDir: env.install, repo: 'tngkrwlsmd/brc-release-does-not-exist-probe' }),
      /아직 공개 릴리스가 게시되지 않았습니다|업데이트 서버에 연결하지 못했습니다|업데이트 파일을 내려받지 못했습니다/,
    );
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');
    assert.deepEqual(JSON.parse(readFileSync(path.join(env.home, 'device.json'), 'utf8')), credentials);
  } finally {
    rmSync(sumsFile, { force: true });
  }

  // 설치되어 있지 않으면 업데이트하지 않고 명확히 안내한다.
  const bare = path.join(scratch, 'not-installed-dir');
  await assert.rejects(updateAgent({ fromArchive: v2, installDir: bare }), /설치되어 있지 않습니다/);
});

test('삭제는 기본적으로 ~/.brc 설정을 보존하고 --purge는 함께 지운다', async () => {
  const env = useEnv('uninstall-basic');
  seedCredentials(env.home);
  writeFileSync(path.join(env.home, 'config.json'), '{"allowedDirectories":["keep"]}');
  writeFileSync(path.join(env.home, 'project.txt'), 'keep-project');
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });

  // 이미 연결이 정리된 상태(또는 네트워크 없이 로컬만 남은 상태)에서 기본 삭제를 확인한다.
  rmSync(path.join(env.home, 'device.json'));
  const result = await uninstallAgent({ installDir: env.install, yes: true });
  assert.equal(existsSync(env.install), false);
  assert.equal(existsSync(path.join(env.home, 'config.json')), true);
  assert.equal(existsSync(path.join(env.home, 'project.txt')), true);
  const lines = result.lines.join('\n');
  assert.match(lines, /BRC 에이전트를 삭제했습니다/);
  assert.ok(lines.includes('--purge'));
  assert.match(await getAgentStatus(), /설치되지 않음/);

  // --purge: 연결 정보와 설정까지 삭제한다.
  const env2 = useEnv('uninstall-purge');
  seedCredentials(env2.home, { relayUrl: 'http://127.0.0.1:1' });
  writeFileSync(path.join(env2.home, 'config.json'), '{"allowedDirectories":["gone"]}');
  await installAgent({ archive: v1, installDir: env2.install, nonInteractive: true, service: false });
  const purged = await uninstallAgent({ installDir: env2.install, yes: true, purge: true, force: true });
  assert.equal(existsSync(env2.install), false);
  assert.equal(existsSync(env2.home), false);
  assert.equal(purged.purged, true);
  assert.ok(purged.lines.join('\n').includes('삭제했습니다'));
});

test('오프라인에서는 --force 없이 삭제를 중단하고, --force이면 로컬 정리를 계속한 뒤 --purge로 설정을 지운다', async () => {
  const env = useEnv('uninstall-offline');
  seedCredentials(env.home, { relayUrl: 'http://127.0.0.1:1' });
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });

  await assert.rejects(uninstallAgent({ installDir: env.install, yes: true }), /--force/);
  assert.equal(existsSync(path.join(env.install, 'brc-package.json')), true, 'installation must remain when removal is refused');
  assert.equal(existsSync(path.join(env.home, 'device.json')), true, 'saved pairing must remain when removal is refused');

  // 대화형 확인: 오프라인 경고 후 y를 답하면 로컬 정리를 계속한다.
  const prompts = [];
  const answers = ['y', 'n', 'y'];
  const io = { ask: async (prompt) => { prompts.push(prompt); return answers.shift() ?? null; }, write: () => {} };
  const interactive = await uninstallAgent({ installDir: env.install, io });
  assert.ok(prompts.some((prompt) => prompt.includes('릴레이 등록 해제에 실패했습니다')));
  assert.equal(existsSync(env.install), false);
  assert.ok(interactive.lines.join('\n').includes('릴레이 등록은 해제하지 못했습니다'));

  // --force + --purge: 설정까지 남김없이 지운다.
  const env2 = useEnv('uninstall-force-purge');
  seedCredentials(env2.home, { relayUrl: 'http://127.0.0.1:1' });
  await installAgent({ archive: v1, installDir: env2.install, nonInteractive: true, service: false });
  const forced = await uninstallAgent({ installDir: env2.install, yes: true, force: true, purge: true });
  assert.equal(existsSync(env2.install), false);
  assert.equal(existsSync(env2.home), false);
  assert.ok(forced.lines.join('\n').includes('릴레이 등록은 해제하지 못했습니다'));
});

test('온라인이면 릴레이 등록을 해제하고, 기본 삭제에서도 남은 설정은 보존한다', { timeout: 45000 }, async () => {
  const env = useEnv('uninstall-online');
  const relayDir = path.join(scratch, 'uninstall-relay');
  mkdirSync(relayDir, { recursive: true });
  const relay = buildRelay({
    port: 0, host: '127.0.0.1', publicUrl: 'http://127.0.0.1:3210', trustProxy: false,
    dbFile: path.join(relayDir, 'relay.sqlite'), sessionSecret: 'lifecycle-fixture',
    adminUser: 'owner', adminPassword: 'fixture-owner-password', relayVersion: 'test',
  }, () => {});
  try {
    relay.http.listen(0, '127.0.0.1');
    await once(relay.http, 'listening');
    const base = 'http://127.0.0.1:' + relay.http.address().port;
    const owner = relay.store.getUserByName('owner');
    const deviceId = 'lifecycle-online-device';
    const token = relay.store.issueDeviceToken(deviceId, owner.id, 'Lifecycle PC', process.platform);
    writeFileSync(path.join(env.home, 'device.json'), JSON.stringify({ relayUrl: base, deviceId, deviceToken: token, name: 'Lifecycle PC', pairedAt: 'test' }));
    writeFileSync(path.join(env.home, 'config.json'), '{"allowedDirectories":["keep"]}');
    const v1 = await archiveFor('v1', '9.1.0', 'one');
    await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });
    assert.ok(relay.store.getDevice(deviceId));

    const result = await uninstallAgent({ installDir: env.install, yes: true });
    assert.equal(existsSync(env.install), false);
    assert.equal(relay.store.getDevice(deviceId), undefined, 'relay registration must be removed');
    assert.equal(existsSync(path.join(env.home, 'device.json')), false);
    assert.equal(existsSync(path.join(env.home, 'config.json')), true);
    assert.ok(result.lines.join('\n').includes('릴레이 등록을 해제했습니다'));
  } finally {
    relay.http.closeAllConnections();
    await relay.close();
  }
});

test('stopAgentProcess는 BRC 에이전트 프로세스만 종료하고 관련 없는 Node 프로세스는 그대로 둔다', { timeout: 30000 }, async () => {
  const env = useEnv('stop-agent');
  seedCredentials(env.home);
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });

  const agent = spawn(path.join(env.install, 'runtime', runtimeName), [path.join(env.install, 'dist', 'cli.js'), '--fake-agent'], { stdio: 'ignore', windowsHide: true });
  const unrelated = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', windowsHide: true });
  try {
    await sleep(300);
    assert.equal(agent.exitCode, null);
    assert.equal(unrelated.exitCode, null);
    const stopped = stopAgentProcess({ installDir: env.install, excludePid: process.pid });
    await waitFor(() => agent.exitCode !== null || agent.signalCode !== null, 'fake agent to stop');
    assert.ok(stopped.includes(agent.pid) || agent.exitCode !== null);
    await sleep(200);
    assert.equal(unrelated.exitCode, null, 'an unrelated Node.js process must not be stopped');
  } finally {
    if (agent.exitCode === null) agent.kill('SIGKILL');
    if (unrelated.exitCode === null) unrelated.kill('SIGKILL');
  }
});

test('service.ts에는 위험한 taskkill /F /IM node.exe 안내가 남아 있지 않다', async () => {
  for (const relative of ['../src/service.ts', '../dist/service.js']) {
    const text = await fs.readFile(new URL(relative, import.meta.url), 'utf8');
    assert.ok(!/taskkill\s+\/F\s+\/IM\s+node\.exe/i.test(text), `${relative} must not suggest taskkill /F /IM node.exe`);
    assert.ok(!text.includes('/F /IM node.exe'), `${relative} must not contain the unsafe node.exe-wide kill`);
  }
});

test('컴파일된 CLI의 --install/--status/--update/--restart/--stop/--uninstall이 로컬 아카이브로 끝까지 동작한다', { timeout: 90000 }, async () => {
  const env = useEnv('cli-e2e');
  seedCredentials(env.home, { relayUrl: 'http://127.0.0.1:1' });
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  const v2 = await archiveFor('v2', '9.2.0', 'two');
  const cli = path.join(repoRoot, 'packages', 'agent', 'dist', 'cli.js');
  const envVars = { ...process.env, BRC_HOME: env.home, BRC_INSTALL_DIR: env.install, BRC_LOG_LEVEL: 'silent' };
  for (const key of ['BRC_RELAY', 'BRC_TOKEN', 'BRC_DEVICE_ID', 'BRC_NAME']) delete envVars[key];
  const runCli = (args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', env: envVars, timeout: 45000, windowsHide: true });

  const installed = runCli(['--install', '--archive', v1, '--non-interactive', '--no-service']);
  assert.equal(installed.status, 0, installed.stdout + installed.stderr);
  assert.match(installed.stdout, /설치 완료 \(v9\.1\.0\)/);
  assert.ok(existsSync(path.join(env.install, 'brc-package.json')));

  const status = runCli(['--status']);
  assert.equal(status.status, 0, status.stdout + status.stderr);
  assert.match(status.stdout, /설치됨 · v9\.1\.0/);
  assert.ok(!status.stdout.includes('PRIVATE_LIFECYCLE_TOKEN_5f2a'));

  const updated = runCli(['--update', '--from-archive', v2]);
  assert.equal(updated.status, 0, updated.stdout + updated.stderr);
  assert.match(updated.stdout, /v9\.2\.0/);
  assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');

  // --restart는 에이전트를 다시 시작하고 실행 상태를 확인한다(서비스가 없으면 새 프로세스로 시작).
  const restarted = runCli(['--restart']);
  assert.equal(restarted.status, 0, restarted.stdout + restarted.stderr);
  assert.match(restarted.stdout, /BRC 에이전트를 다시 시작했습니다/);
  await waitFor(() => runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0, 'restarted fake agent');

  // --stop은 실행 중인 에이전트만 종료한다.
  const stopped = runCli(['--stop']);
  assert.equal(stopped.status, 0, stopped.stdout + stopped.stderr);
  assert.match(stopped.stdout, /BRC 에이전트를 종료했습니다|실행 중인 BRC 에이전트가 없습니다/);
  await waitFor(() => runningAgentPids({ installDir: env.install, excludePid: process.pid }).length === 0, 'agent to stop');

  const removed = runCli(['--uninstall', '--yes', '--force']);
  assert.equal(removed.status, 0, removed.stdout + removed.stderr);
  assert.equal(existsSync(env.install), false);
  assert.equal(existsSync(path.join(env.home, 'device.json')), true, 'default uninstall keeps ~/.brc settings');
});

test('자동 시작 등록이 실패해도 설치된 에이전트를 직접 실행하고 경고를 표시한다', { timeout: 120000 }, async () => {
  const env = useEnv('install-service-fallback');
  seedCredentials(env.home);
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });
  const failing = await archiveFor('service-fail', '9.3.0', 'service-fail');
  try {
    const result = await installAgent({ archive: failing, installDir: env.install, nonInteractive: true, service: true });
    const text = result.lines.join('\n');
    assert.match(text, /자동 시작: 등록하지 못했습니다/);
    assert.match(text, /에이전트는 지금 바로 실행 중/);
    assert.equal(result.serviceRegistered, false);
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.3.0');
    const marker = path.join(env.install, 'dist', 'agent-started.txt');
    await waitFor(() => runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0 && existsSync(marker), 'fallback agent');
    assert.equal(readFileSync(marker, 'utf8'), '9.3.0', 'fallback must run the newly installed agent');
  } finally {
    stopAgentProcess({ installDir: env.install, excludePid: process.pid });
  }
});

test('자동 시작 등록이 성공해도 에이전트가 실행 중이 아니면 직접 실행한다', { timeout: 120000 }, async () => {
  const env = useEnv('install-service-verify');
  seedCredentials(env.home);
  const archive = await archiveFor('v1', '9.1.0', 'one');
  try {
    const result = await installAgent({ archive, installDir: env.install, nonInteractive: true, service: true });
    assert.match(result.lines.join('\n'), /자동 시작: 등록됨/);
    assert.equal(result.serviceRegistered, true);
    const marker = path.join(env.install, 'dist', 'agent-started.txt');
    await waitFor(() => existsSync(marker) && readFileSync(marker, 'utf8') === '9.1.0' && runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0, 'agent started after service verification');
  } finally {
    stopAgentProcess({ installDir: env.install, excludePid: process.pid });
  }
});

test('설치 폴더 교체가 실패하면 되돌린 이전 버전의 에이전트를 다시 시작한다', { timeout: 120000 }, async () => {
  const env = useEnv('install-failure-restart');
  seedCredentials(env.home);
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });
  const oldAgent = spawn(path.join(env.install, 'runtime', runtimeName), [path.join(env.install, 'dist', 'cli.js'), '--no-browser', '--non-interactive'], { stdio: 'ignore', windowsHide: true });
  const marker = path.join(env.install, 'dist', 'agent-started.txt');
  try {
    await waitFor(() => runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0 && existsSync(marker), 'running v1 agent');
    rmSync(marker, { force: true });
    // 복사본 검증은 통과하지만 설치 폴더로 옮긴 뒤 실행 검증이 실패하는 패키지(기존 Windows 시험과 같은 fixture).
    const broken = linkedFixtureDir('9.4.0', 'fail-after-rename');
    await assert.rejects(
      installAgent({ sourceDir: broken, installDir: env.install, nonInteractive: true, service: false }),
      /이전 버전으로 되돌렸습니다/,
    );
    assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.1.0');
    await waitFor(() => existsSync(marker) && readFileSync(marker, 'utf8') === '9.1.0' && runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0, 'restarted v1 agent');
  } finally {
    stopAgentProcess({ installDir: env.install, excludePid: process.pid });
    if (oldAgent.exitCode === null) oldAgent.kill('SIGKILL');
  }
});

test('실행 중인 에이전트를 --no-service로 다시 설치해도 새 버전 에이전트로 다시 시작한다', { timeout: 120000 }, async () => {
  const env = useEnv('install-rerun-agent');
  seedCredentials(env.home);
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });
  const oldAgent = spawn(path.join(env.install, 'runtime', runtimeName), [path.join(env.install, 'dist', 'cli.js'), '--no-browser', '--non-interactive'], { stdio: 'ignore', windowsHide: true });
  const marker = path.join(env.install, 'dist', 'agent-started.txt');
  try {
    await waitFor(() => runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0 && existsSync(marker), 'running v1 agent');
    rmSync(marker, { force: true });
    const v2 = await archiveFor('v2', '9.2.0', 'two');
    const result = await installAgent({ archive: v2, installDir: env.install, nonInteractive: true, service: false });
    assert.equal(result.version, '9.2.0');
    await waitFor(() => existsSync(marker) && readFileSync(marker, 'utf8') === '9.2.0' && runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0, 'restarted v2 agent');
  } finally {
    stopAgentProcess({ installDir: env.install, excludePid: process.pid });
    if (oldAgent.exitCode === null) oldAgent.kill('SIGKILL');
  }
});

test('업데이트 중 서비스 재등록이 실패해도 에이전트를 직접 다시 시작한다', { skip: windows, timeout: 60000 }, async () => {
  const env = useEnv('update-service-fallback');
  seedCredentials(env.home);
  const fakeHome = path.join(env.base, 'fakehome');
  mkdirSync(path.join(fakeHome, '.config', 'systemd', 'user'), { recursive: true });
  writeFileSync(path.join(fakeHome, '.config', 'systemd', 'user', 'brc-agent.service'), '[Unit]\n');
  const v1 = await archiveFor('v1', '9.1.0', 'one');
  const v2 = await archiveFor('update-service-fail', '9.2.5', 'service-fail');
  const previousHome = process.env.HOME;
  try {
    await installAgent({ archive: v1, installDir: env.install, nonInteractive: true, service: false });
    process.env.HOME = fakeHome;
    const updated = await updateAgent({ fromArchive: v2, installDir: env.install });
    const text = updated.lines.join('\n');
    assert.match(text, /자동 시작: 다시 시작하지 못했습니다/);
    assert.match(text, /에이전트는 지금 바로 실행 중/);
    assert.equal(updated.serviceRestarted, false);
    const marker = path.join(env.install, 'dist', 'agent-started.txt');
    await waitFor(() => runningAgentPids({ installDir: env.install, excludePid: process.pid }).length > 0 && existsSync(marker), 'restarted agent after update');
    assert.equal(readFileSync(marker, 'utf8'), '9.2.5');
  } finally {
    if (previousHome === undefined) delete process.env.HOME; else process.env.HOME = previousHome;
    stopAgentProcess({ installDir: env.install, excludePid: process.pid });
  }
});

test('Windows 정션 패키지 설치·업데이트·롤백 뒤에도 모든 링크가 설치 폴더 안을 가리킨다', { skip: !windows, timeout: 150000 }, async () => {
  const env = useEnv('junction-lifecycle');
  seedCredentials(env.home);
  const sourceV1 = linkedFixtureDir('9.1.0', 'one');
  const sourceV2 = linkedFixtureDir('9.2.0', 'two');
  const sourceBroken = linkedFixtureDir('9.3.0', 'fail-after-rename');

  const installed = await installAgent({ sourceDir: sourceV1, installDir: env.install, nonInteractive: true, service: false });
  assert.equal(installed.version, '9.1.0');
  assertInstalledLinksWork(env.install, '9.1.0');

  // 기존 설치본 위에 새 버전을 배치한다(업데이트와 같은 백업·교체·롤백 경로).
  const replaced = await installAgent({ sourceDir: sourceV2, installDir: env.install, nonInteractive: true, service: false });
  assert.equal(replaced.version, '9.2.0');
  assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');
  assertInstalledLinksWork(env.install, '9.2.0');

  // 설치 후 검증이 실패하면 이전 버전(9.2.0)의 링크가 살아 있는 상태로 되돌아가야 한다.
  await assert.rejects(installAgent({ sourceDir: sourceBroken, installDir: env.install, nonInteractive: true, service: false }), /이전 버전으로 되돌렸습니다/);
  assert.equal(JSON.parse(readFileSync(path.join(env.install, 'brc-package.json'), 'utf8')).version, '9.2.0');
  assertInstalledLinksWork(env.install, '9.2.0');
});

test('Windows 정션 패키지의 첫 설치가 검증에 실패하면 설치 폴더와 스테이징을 남기지 않는다', { skip: !windows, timeout: 90000 }, async () => {
  const env = useEnv('junction-fresh-rollback');
  seedCredentials(env.home);
  const sourceBroken = linkedFixtureDir('9.4.0', 'fail-after-rename');
  await assert.rejects(installAgent({ sourceDir: sourceBroken, installDir: env.install, nonInteractive: true, service: false }), /이전 버전으로 되돌렸습니다/);
  assert.equal(existsSync(env.install), false);
  assert.deepEqual(readdirSync(path.dirname(env.install)).filter((name) => name.startsWith('.brc-agent.new-') || name === '.brc-agent.backup'), []);
});

test('install.ps1 / install.sh는 원본 프로젝트·npm 전역 설치를 가리키지 않고 포터블 릴리스 단일 진입점이며 문법이 올바르다', async () => {
  const ps = await fs.readFile(path.join(repoRoot, 'install.ps1'), 'utf8');
  const sh = await fs.readFile(path.join(repoRoot, 'install.sh'), 'utf8');
  const bundle = await fs.readFile(path.join(repoRoot, 'scripts', 'bundle-agent.mjs'), 'utf8');
  for (const [name, text] of [['install.ps1', ps], ['install.sh', sh]]) {
    assert.ok(!text.includes('shahidx0x'), `${name} must not reference the upstream project`);
    assert.ok(!/npm\s+install\s+-g/.test(text), `${name} must not require a global npm install`);
    assert.ok(text.includes('tngkrwlsmd/better-remote-commander'), `${name} must use this fork's release`);
    assert.ok(text.includes('아직 공개 릴리스가 게시되지 않았습니다'), `${name} must explain the missing release clearly`);
    assert.ok(text.includes('SHA256SUMS.txt'), `${name} must verify SHA256SUMS.txt when present`);
  }
  assert.ok(ps.includes('-Archive') && ps.includes('-Update') && ps.includes('-Uninstall') && ps.includes('-Status') && ps.includes('-Purge') && ps.includes('-Yes'));
  assert.ok(sh.includes('--archive') && sh.includes('--update') && sh.includes('--uninstall') && sh.includes('--status') && sh.includes('--purge') && sh.includes('--yes'));
  assert.ok(bundle.includes("['install','update','uninstall']"), 'bundle-agent must create friendly launchers');
  assert.ok(bundle.includes('install.cmd') || bundle.includes('${name}.cmd'), 'bundle-agent must create Windows launchers');
  assert.ok(ps.includes('tar-extract.mjs') && ps.includes('bootNode'), 'install.ps1 must fall back to the bundled Node extractor when tar.exe cannot create links');
  assert.ok(bundle.includes("'tar-extract.mjs'") && bundle.includes("packages/agent/dist/tar-extract.js"), 'bundle-agent must include the standalone Node extractor');

  const bash = spawnSync(windows ? 'bash' : 'bash', ['-n', path.join(repoRoot, 'install.sh')], { encoding: 'utf8' });
  if (!bash.error) assert.equal(bash.status, 0, bash.stderr);

  const psScript = "$tokens = $null; $errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:BRC_PS1_FILE, [ref]$tokens, [ref]$errors); if ($errors -and $errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }";
  const shells = windows ? ['powershell.exe', 'pwsh'] : ['pwsh'];
  let parsed = false;
  for (const shell of shells) {
    const parsedRun = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command', psScript], { encoding: 'utf8', env: { ...process.env, BRC_PS1_FILE: path.join(repoRoot, 'install.ps1') } });
    if (parsedRun.error) continue;
    parsed = true;
    assert.equal(parsedRun.status, 0, `${shell}: ${parsedRun.stdout} ${parsedRun.stderr}`);
    break;
  }
  if (windows) assert.ok(parsed, 'PowerShell parser must validate install.ps1 on Windows');
});
