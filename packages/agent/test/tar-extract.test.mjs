// Node tar.gz 추출기 회귀 시험. Windows 표준 권한에서 디렉터리 링크를 정션으로 복원하고,
// 파일·하드 링크·긴 경로를 보존하며, 설치 폴더 밖으로 벗어나는 항목을 거부한다.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import path from 'node:path';
import { tmpdir } from 'node:os';

const windows = process.platform === 'win32';
const scratch = mkdtempSync(path.join(realpathSync.native(tmpdir()), 'brc-tar-extract-test-'));
const { extractTarGzPortable, normalizeTarPath, resolveTarLinkTarget } = await import('../dist/tar-extract.js');

after(() => rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

function octal(value, length) {
  return value.toString(8).padStart(length - 1, '0') + '\0';
}

function tarHeader({ name, type = '0', size = 0, mode = 0o644, linkname = '' }) {
  const header = Buffer.alloc(512, 0);
  Buffer.from(name, 'utf8').copy(header, 0, 0, Math.min(99, Buffer.byteLength(name, 'utf8')));
  header.write(octal(mode, 8), 100, 'latin1');
  header.write(octal(0, 8), 108, 'latin1');
  header.write(octal(0, 8), 116, 'latin1');
  header.write(octal(size, 12), 124, 'latin1');
  header.write(octal(0, 12), 136, 'latin1');
  header.fill(0x20, 148, 156);
  header.write(type, 156, 'latin1');
  Buffer.from(linkname, 'utf8').copy(header, 157, 0, Math.min(100, Buffer.byteLength(linkname, 'utf8')));
  header.write('ustar\0', 257, 'latin1');
  header.write('00', 263, 'latin1');
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1');
  return header;
}

function padBody(body) {
  const rest = body.length % 512;
  return rest === 0 ? body : Buffer.concat([body, Buffer.alloc(512 - rest)]);
}

function gnuMetadata(type, data) {
  return Buffer.concat([tarHeader({ name: '././@LongLink', type, size: data.length }), padBody(data)]);
}

function paxRecord(key, value) {
  const payload = ` ${key}=${value}\n`;
  let length = Buffer.byteLength(payload) + 1;
  length = String(length).length + Buffer.byteLength(payload);
  return `${length}${payload}`;
}

function entry(name, options = {}) {
  const { type = '0', content = '', linkname = '', mode = 0o644, pax = null } = options;
  const body = Buffer.isBuffer(content) ? content : Buffer.from(content);
  const chunks = [];
  if (pax) chunks.push(gnuMetadata('x', Buffer.from(Object.entries(pax).map(([key, value]) => paxRecord(key, value)).join(''), 'utf8')));
  let storedName = name;
  if (!pax && Buffer.byteLength(name) > 99) {
    chunks.push(gnuMetadata('L', Buffer.from(`${name}\0`, 'utf8')));
    storedName = name.slice(0, 99);
  }
  let storedLink = linkname;
  if (Buffer.byteLength(linkname) > 99) {
    chunks.push(gnuMetadata('K', Buffer.from(`${linkname}\0`, 'utf8')));
    storedLink = linkname.slice(0, 99);
  }
  chunks.push(tarHeader({ name: pax ? 'pax-placeholder' : storedName, type, size: body.length, mode, linkname: storedLink }));
  if (body.length) chunks.push(padBody(body));
  return Buffer.concat(chunks);
}

function writeArchive(name, entries) {
  const archive = path.join(scratch, name);
  writeFileSync(archive, gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)])));
  return archive;
}

test('Node 추출기는 일반 파일·하드 링크·긴 경로와 디렉터리/파일 링크를 보존한다', async () => {
  const longDir = `deep/${'segment-'.repeat(14)}`;
  const longFile = `pkg/${longDir}/file.txt`;
  const longLinkTarget = `../${longDir}/file.txt`;
  assert.ok(Buffer.byteLength(longFile) > 100 && Buffer.byteLength(longLinkTarget) > 100);
  const archive = writeArchive('normal.tar.gz', [
    entry('pkg/', { type: '5' }),
    entry('pkg/real/', { type: '5' }),
    entry('pkg/real/package.json', { content: '{"name":"real"}' }),
    entry('pkg/real/index.js', { content: 'export const x = 1;\n', mode: 0o755 }),
    entry(longFile, { content: 'long-name' }),
    entry('pax-file.txt', { content: 'pax-content', pax: { path: 'pkg/pax-long-name.txt' } }),
    entry('alias', { type: '2', linkname: 'pkg/real' }),
    entry('alias-chain', { type: '2', linkname: 'alias' }),
    entry('pkg/nested/link-to-long.txt', { type: '2', linkname: longLinkTarget }),
    entry('pkg/file-link.txt', { type: '2', linkname: 'real/index.js' }),
    entry('hard.js', { type: '1', linkname: 'pkg/real/index.js' }),
  ]);
  const dest = path.join(scratch, 'normal-out');
  await extractTarGzPortable(archive, dest);
  const root = realpathSync(dest);
  assert.equal(readFileSync(path.join(dest, 'pkg', 'real', 'package.json'), 'utf8'), '{"name":"real"}');
  assert.equal(readFileSync(path.join(dest, ...longFile.split('/')), 'utf8'), 'long-name');
  assert.equal(readFileSync(path.join(dest, 'pkg', 'pax-long-name.txt'), 'utf8'), 'pax-content');

  const alias = path.join(dest, 'alias');
  assert.ok(lstatSync(alias).isSymbolicLink(), 'directory link must be a link/junction');
  assert.ok(statSync(alias).isDirectory());
  assert.equal(readFileSync(path.join(alias, 'package.json'), 'utf8'), '{"name":"real"}');
  const resolvedAlias = realpathSync(alias);
  assert.equal(resolvedAlias.toLowerCase().startsWith(root.toLowerCase()), true, 'link must resolve inside the destination');
  assert.equal(readFileSync(path.join(dest, 'alias-chain', 'index.js'), 'utf8'), 'export const x = 1;\n');

  const longLink = path.join(dest, 'pkg', 'nested', 'link-to-long.txt');
  assert.equal(readFileSync(longLink, 'utf8'), 'long-name');
  if (windows) assert.ok(lstatSync(longLink).isFile() && !lstatSync(longLink).isSymbolicLink(), 'file link is copied on Windows without symlink privilege');
  else assert.ok(lstatSync(longLink).isSymbolicLink());

  const fileLink = path.join(dest, 'pkg', 'file-link.txt');
  assert.equal(readFileSync(fileLink, 'utf8'), 'export const x = 1;\n');
  if (windows) assert.ok(lstatSync(fileLink).isFile() && !lstatSync(fileLink).isSymbolicLink());
  else assert.ok(lstatSync(fileLink).isSymbolicLink());

  const hard = path.join(dest, 'hard.js');
  assert.equal(readFileSync(hard, 'utf8'), 'export const x = 1;\n');
  if (!windows) assert.equal(statSync(hard).ino, statSync(path.join(dest, 'pkg', 'real', 'index.js')).ino, 'hard link must share the inode');
});

test('Node 추출기는 설치 폴더 밖으로 벗어나는 경로·링크와 손상된 압축파일을 거부한다', async () => {
  assert.throws(() => normalizeTarPath('../outside.txt'), /설치 폴더 밖을 가리키는/);
  assert.throws(() => normalizeTarPath('pkg/../../outside.txt'), /설치 폴더 밖을 가리키는/);
  assert.throws(() => normalizeTarPath('/absolute.txt'), /설치 폴더 밖을 가리키는/);
  assert.throws(() => resolveTarLinkTarget('escape', '../outside.txt'), /설치 폴더 밖을 가리키는/);
  assert.throws(() => resolveTarLinkTarget('escape', '/etc/passwd'), /설치 폴더 밖을 가리키는/);

  const outside = path.join(scratch, 'brc-evil-outside.txt');
  const dest = path.join(scratch, 'evil-out');
  const cases = [
    ['traversal.tar.gz', [entry('../brc-evil-outside.txt', { content: 'evil' })]],
    ['traversal-deep.tar.gz', [entry('pkg/../../brc-evil-outside.txt', { content: 'evil' })]],
    ['absolute.tar.gz', [entry('/brc-evil-outside.txt', { content: 'evil' })]],
    ['symlink-escape.tar.gz', [entry('escape', { type: '2', linkname: '../brc-evil-outside.txt' })]],
    ['symlink-absolute.tar.gz', [entry('escape', { type: '2', linkname: '/etc/passwd' })]],
    ['hardlink-escape.tar.gz', [entry('hard', { type: '1', linkname: '../brc-evil-outside.txt' })]],
  ];
  for (const [name, entries] of cases) {
    await assert.rejects(extractTarGzPortable(writeArchive(name, entries), dest), /설치 폴더 밖을 가리키는/, name);
    assert.equal(existsSync(outside), false, `${name} must not write outside the destination`);
  }

  const corrupt = path.join(scratch, 'corrupt.tar.gz');
  writeFileSync(corrupt, 'this is not a gzip archive');
  await assert.rejects(extractTarGzPortable(corrupt, path.join(scratch, 'corrupt-out')), /압축파일을 풀지 못했습니다/);
});

test('Windows에서는 tar 심볼릭 링크를 권한 없이 디렉터리 정션과 파일 복사본으로 복원한다', { skip: !windows }, async () => {
  const archive = writeArchive('windows-junction.tar.gz', [
    entry('real/', { type: '5' }),
    entry('real/data.txt', { content: 'junction-data' }),
    entry('node_modules/pkg', { type: '2', linkname: '../real' }),
    entry('file-link.txt', { type: '2', linkname: 'real/data.txt' }),
  ]);
  const dest = path.join(scratch, 'windows-junction-out');
  await extractTarGzPortable(archive, dest);
  const junction = path.join(dest, 'node_modules', 'pkg');
  assert.ok(lstatSync(junction).isSymbolicLink(), 'directory link must be a junction');
  assert.ok(statSync(junction).isDirectory());
  assert.equal(readFileSync(path.join(junction, 'data.txt'), 'utf8'), 'junction-data');
  const resolved = realpathSync(junction).toLowerCase();
  assert.equal(resolved.startsWith(realpathSync(dest).toLowerCase()), true, 'junction must stay inside the destination');
  const fileLink = path.join(dest, 'file-link.txt');
  assert.ok(lstatSync(fileLink).isFile() && !lstatSync(fileLink).isSymbolicLink(), 'file link must be a plain copy on Windows');
  assert.equal(readFileSync(fileLink, 'utf8'), 'junction-data');
});
