/**
 * Node.js만으로 .tar.gz를 안전하게 푸는 추출기.
 *
 * Windows의 표준 사용자 권한(개발자 모드 아님)에서는 tar.exe(bsdtar)가
 * 심볼릭 링크를 만들지 못해(SeCreateSymbolicLinkPrivilege 없음) pnpm 패키지의
 * 디렉터리 링크 1,300여 개에서 추출이 실패한다. 이 추출기는 Windows에서
 * 디렉터리 링크를 권한 없이 만들 수 있는 정션(junction)으로 복원하고,
 * 파일 링크는 같은 내용의 복사본으로 만든다. 일반 파일과 하드 링크는 그대로 보존한다.
 *
 * 보안 경계: 압축 항목 이름이나 링크 대상이 대상 폴더 밖으로 벗어나면 거부한다.
 * 패키지 루트의 tar-extract.mjs로 복사되어 install.ps1의 부트스트랩에서도 실행된다.
 */
import { createGunzip } from 'node:zlib';
import { createReadStream } from 'node:fs';
import { chmod, copyFile, link, lstat, mkdir, open, realpath, stat, symlink, unlink, type FileHandle } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BLOCK = 512;
const METADATA_LIMIT = 1024 * 1024;
const EXTRACT_ERROR = '압축파일을 풀지 못했습니다. 파일이 손상되었거나 올바른 BRC 에이전트 압축파일(.tar.gz)이 아닙니다.';
const UNSAFE_PATH_ERROR = '압축파일에 설치 폴더 밖을 가리키는 경로가 있어 안전하게 설치할 수 없습니다.';
const UNSAFE_LINK_ERROR = '압축파일에 설치 폴더 밖을 가리키는 링크가 있어 안전하게 설치할 수 없습니다.';

const damaged = (): Error => new Error(EXTRACT_ERROR);

function stripDevicePrefix(value: string): string {
  if (/^\\\\\?\\UNC\\/i.test(value)) return `\\\\${value.slice(8)}`;
  return value.replace(/^(?:\\\\\?\\|\\\?\?\\)/, '');
}

function padding(size: number): number {
  const rest = size % BLOCK;
  return rest === 0 ? 0 : BLOCK - rest;
}

function readString(block: Buffer, start: number, length: number): string {
  const slice = block.subarray(start, start + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8');
}

function readNumber(block: Buffer, start: number, length: number): number {
  const field = block.subarray(start, start + length);
  if (field[0] & 0x80) {
    // GNU base-256 (양수만 허용)
    let value = 0;
    for (let index = 1; index < field.length; index += 1) value = value * 256 + field[index];
    return value;
  }
  const text = field.toString('latin1').replace(/\0.*$/, '').trim();
  if (!text) return 0;
  if (!/^[0-7]+$/.test(text)) throw damaged();
  return parseInt(text, 8);
}

function isZeroBlock(block: Buffer): boolean {
  for (let index = 0; index < block.length; index += 1) if (block[index] !== 0) return false;
  return true;
}

function hasValidChecksum(header: Buffer): boolean {
  let stored: number;
  try { stored = readNumber(header, 148, 8); } catch { return false; }
  let sum = 0;
  for (let index = 0; index < BLOCK; index += 1) sum += index >= 148 && index < 156 ? 0x20 : header[index];
  if (sum === stored) return true;
  // 일부 오래된 tar는 부호 있는 바이트 합계를 기록한다.
  let signed = 0;
  for (let index = 0; index < BLOCK; index += 1) {
    const value = index >= 148 && index < 156 ? 0x20 : header[index];
    signed += value > 127 ? value - 256 : value;
  }
  return signed === stored;
}

function parsePax(data: Buffer): Record<string, string> {
  const result: Record<string, string> = {};
  let offset = 0;
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset);
    if (space < 0) break;
    const length = Number(data.subarray(offset, space).toString('ascii'));
    if (!Number.isInteger(length) || length <= 0 || offset + length > data.length || length <= space - offset + 1) throw damaged();
    const record = data.subarray(space + 1, offset + length).toString('utf8').replace(/\n$/, '');
    const equals = record.indexOf('=');
    if (equals > 0) result[record.slice(0, equals)] = record.slice(equals + 1);
    offset += length;
  }
  return result;
}

class ByteSource {
  private iterator: AsyncIterator<Buffer>;
  private buffer: Buffer = Buffer.alloc(0);
  private ended = false;

  constructor(stream: AsyncIterable<Buffer>) {
    this.iterator = stream[Symbol.asyncIterator]();
  }

  private async refill(): Promise<boolean> {
    while (this.buffer.length === 0) {
      if (this.ended) return false;
      let next: IteratorResult<Buffer>;
      try {
        next = await this.iterator.next();
      } catch {
        // 손상된 gzip 스트림·잘못된 압축 해제 오류
        throw damaged();
      }
      if (next.done) { this.ended = true; return false; }
      const value = next.value;
      this.buffer = Buffer.isBuffer(value) ? value : Buffer.from(value as Uint8Array);
    }
    return true;
  }

  async readHeader(): Promise<Buffer | null> {
    const parts: Buffer[] = [];
    let collected = 0;
    while (collected < BLOCK) {
      if (!(await this.refill())) {
        if (collected === 0) return null;
        throw damaged();
      }
      const take = Math.min(BLOCK - collected, this.buffer.length);
      parts.push(this.buffer.subarray(0, take));
      this.buffer = this.buffer.subarray(take);
      collected += take;
    }
    return Buffer.concat(parts, BLOCK);
  }

  async readBytes(size: number): Promise<Buffer> {
    if (size > METADATA_LIMIT) throw damaged();
    const out = Buffer.allocUnsafe(size);
    let filled = 0;
    while (filled < size) {
      if (!(await this.refill())) throw damaged();
      const take = Math.min(size - filled, this.buffer.length);
      this.buffer.copy(out, filled, 0, take);
      this.buffer = this.buffer.subarray(take);
      filled += take;
    }
    return out;
  }

  async writeTo(handle: FileHandle, size: number): Promise<void> {
    let remaining = size;
    while (remaining > 0) {
      if (!(await this.refill())) throw damaged();
      const take = Math.min(remaining, this.buffer.length);
      const chunk = this.buffer.subarray(0, take);
      let written = 0;
      while (written < take) {
        const result = await handle.write(chunk, written, take - written);
        if (!result.bytesWritten) throw damaged();
        written += result.bytesWritten;
      }
      this.buffer = this.buffer.subarray(take);
      remaining -= take;
    }
  }

  async skip(size: number): Promise<void> {
    let remaining = size;
    while (remaining > 0) {
      if (!(await this.refill())) throw damaged();
      const take = Math.min(remaining, this.buffer.length);
      this.buffer = this.buffer.subarray(take);
      remaining -= take;
    }
  }

  async close(): Promise<void> {
    this.ended = true;
    this.buffer = Buffer.alloc(0);
    try { await this.iterator.return?.(); } catch { /* 정리 실패는 무시 */ }
  }
}

/** 압축 항목 이름을 대상 루트 기준의 '/' 경로로 정규화한다. 루트 밖으로 벗어나면 거부한다. */
export function normalizeTarPath(raw: string, windows = process.platform === 'win32'): string {
  if (raw.includes('\0')) throw new Error(UNSAFE_PATH_ERROR);
  const name = raw.replace(/\\/g, '/');
  if (name.startsWith('/') || /^[A-Za-z]:/.test(name)) throw new Error(UNSAFE_PATH_ERROR);
  const parts: string[] = [];
  for (const segment of name.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (parts.length === 0) throw new Error(UNSAFE_PATH_ERROR);
      parts.pop();
      continue;
    }
    if (windows && segment.includes(':')) throw new Error(UNSAFE_PATH_ERROR);
    parts.push(segment);
  }
  return parts.join('/');
}

/** 링크 항목의 대상이 대상 루트 안에 있는 상대 경로인지 확인하고 정규화한다. */
export function resolveTarLinkTarget(entryPath: string, linkname: string, windows = process.platform === 'win32'): string {
  if (linkname.includes('\0')) throw new Error(UNSAFE_LINK_ERROR);
  const target = linkname.replace(/\\/g, '/');
  if (target.startsWith('/') || /^[A-Za-z]:/.test(target)) throw new Error(UNSAFE_LINK_ERROR);
  const parts = entryPath.split('/').slice(0, -1);
  for (const segment of target.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (parts.length === 0) throw new Error(UNSAFE_LINK_ERROR);
      parts.pop();
      continue;
    }
    if (windows && segment.includes(':')) throw new Error(UNSAFE_LINK_ERROR);
    parts.push(segment);
  }
  const resolved = parts.join('/');
  if (!resolved) throw new Error(UNSAFE_LINK_ERROR);
  return resolved;
}

interface PendingLink {
  path: string;
  targetRel: string;
  rawTarget: string;
}

interface PendingHardLink {
  path: string;
  targetRel: string;
}

export interface ExtractTarGzOptions {
  /** 시험용 플랫폼 지정. 기본값은 현재 process.platform. */
  platform?: NodeJS.Platform;
}

/**
 * .tar.gz를 destination 폴더에 푼다.
 * Windows에서는 디렉터리 심볼릭 링크를 정션으로, 파일 심볼릭 링크를 복사본으로 만든다.
 * POSIX에서는 원래의 상대 심볼릭 링크를 그대로 만든다.
 */
export async function extractTarGzPortable(archivePath: string, destination: string, options: ExtractTarGzOptions = {}): Promise<void> {
  const platform = options.platform ?? process.platform;
  const windows = platform === 'win32';
  await mkdir(destination, { recursive: true });
  const root = stripDevicePrefix(await realpath(destination));
  const toAbsolute = (relative: string): string => path.join(root, ...relative.split('/'));

  const reader = createReadStream(archivePath);
  const gunzip = createGunzip({ chunkSize: 256 * 1024 });
  reader.on('error', (error) => gunzip.destroy(error));
  const stream = reader.pipe(gunzip);
  const source = new ByteSource(stream as AsyncIterable<Buffer>);

  const links: PendingLink[] = [];
  const hardlinks: PendingHardLink[] = [];
  let pendingName: string | null = null;
  let pendingLink: string | null = null;
  let pendingPax: Record<string, string> | null = null;

  try {
    for (;;) {
      const header = await source.readHeader();
      if (!header || isZeroBlock(header)) break;
      if (!hasValidChecksum(header)) throw damaged();
      const typeByte = header[156];
      const type = typeByte === 0 ? '0' : String.fromCharCode(typeByte);
      let size = readNumber(header, 124, 12);

      if (type === 'L' || type === 'K' || type === 'x' || type === 'g') {
        const data = await source.readBytes(size);
        await source.skip(padding(size));
        if (type === 'L') pendingName = data.toString('utf8').replace(/\0+$/, '');
        else if (type === 'K') pendingLink = data.toString('utf8').replace(/\0+$/, '');
        else if (type === 'x') pendingPax = parsePax(data);
        // 'g'(전역 PAX 헤더)는 이 패키지 형식에 필요하지 않으므로 건너뛴다.
        continue;
      }

      let name = readString(header, 0, 100);
      const prefix = readString(header, 345, 155);
      if (prefix) name = `${prefix}/${name}`;
      if (pendingName !== null) name = pendingName;
      let linkname = readString(header, 157, 100);
      if (pendingLink !== null) linkname = pendingLink;
      if (pendingPax) {
        if (pendingPax.path) name = pendingPax.path;
        if (pendingPax.linkpath) linkname = pendingPax.linkpath;
        if (pendingPax.size && /^\d+$/.test(pendingPax.size)) size = Number(pendingPax.size);
      }
      pendingName = null;
      pendingLink = null;
      pendingPax = null;

      if (type === '5') {
        const directory = normalizeTarPath(name, windows);
        if (directory) await mkdir(toAbsolute(directory), { recursive: true });
        await source.skip(size);
        await source.skip(padding(size));
        continue;
      }
      if (type === '0' || type === '7') {
        const relative = normalizeTarPath(name, windows);
        if (!relative) throw damaged();
        const target = toAbsolute(relative);
        await mkdir(path.dirname(target), { recursive: true });
        const mode = readNumber(header, 100, 8) & 0o777;
        const handle = await open(target, 'w', mode || 0o644);
        try {
          await source.writeTo(handle, size);
        } finally {
          await handle.close();
        }
        if (!windows) { try { await chmod(target, mode || 0o644); } catch { /* 권한 유지 실패는 무시 */ } }
        await source.skip(padding(size));
        continue;
      }
      if (type === '2') {
        const relative = normalizeTarPath(name, windows);
        if (!relative) throw new Error(UNSAFE_LINK_ERROR);
        const targetRel = resolveTarLinkTarget(relative, linkname, windows);
        links.push({ path: relative, targetRel, rawTarget: linkname });
        await source.skip(size);
        await source.skip(padding(size));
        continue;
      }
      if (type === '1') {
        const relative = normalizeTarPath(name, windows);
        const targetRel = normalizeTarPath(linkname, windows);
        if (!relative || !targetRel) throw new Error(UNSAFE_LINK_ERROR);
        hardlinks.push({ path: relative, targetRel });
        await source.skip(size);
        await source.skip(padding(size));
        continue;
      }
      // 장치 파일·FIFO 등 일반 패키지에 없는 항목은 만들지 않고 거부한다.
      throw damaged();
    }
  } finally {
    await source.close();
    reader.destroy();
    gunzip.destroy();
  }

  // 하드 링크: 대상 일반 파일이 모두 풀린 뒤 만든다. 링크가 실패하면 내용을 복사해 보존한다.
  const hardlinkPaths = new Set(hardlinks.map((item) => item.path));
  let pendingHardlinks = hardlinks;
  while (pendingHardlinks.length) {
    const next: PendingHardLink[] = [];
    let progress = false;
    for (const item of pendingHardlinks) {
      const sourcePath = toAbsolute(item.targetRel);
      const targetPath = toAbsolute(item.path);
      let info = await lstat(sourcePath).catch(() => null);
      if (!info) {
        if (hardlinkPaths.has(item.targetRel)) { next.push(item); continue; }
        throw damaged();
      }
      if (info.isSymbolicLink() || !info.isFile()) throw damaged();
      await mkdir(path.dirname(targetPath), { recursive: true });
      await unlink(targetPath).catch(() => {});
      try { await link(sourcePath, targetPath); }
      catch { await copyFile(sourcePath, targetPath); }
      progress = true;
    }
    if (!progress) throw damaged();
    pendingHardlinks = next;
  }

  // 심볼릭 링크: 모든 항목이 풀린 뒤 대상 종류를 확인해 만든다.
  // 대상이 아직 만들어지지 않은 다른 링크면 다음 차례에 다시 본다.
  const linkPaths = new Map<string, PendingLink>();
  for (const item of links) linkPaths.set(item.path, item);
  const blockedByPendingLink = (targetRel: string): boolean => {
    const parts = targetRel.split('/');
    for (let index = 1; index < parts.length; index += 1) {
      if (linkPaths.has(parts.slice(0, index).join('/'))) return true;
    }
    return false;
  };
  let pendingLinks = links;
  while (pendingLinks.length) {
    const next: PendingLink[] = [];
    let progress = false;
    for (const item of pendingLinks) {
      const targetPath = toAbsolute(item.targetRel);
      const linkPath = toAbsolute(item.path);
      const targetInfo = await lstat(targetPath).catch(() => null);
      if (!targetInfo) {
        if (linkPaths.has(item.targetRel) || blockedByPendingLink(item.targetRel)) { next.push(item); continue; }
        throw damaged();
      }
      let directory = false;
      let file = false;
      let canonical = targetPath;
      if (targetInfo.isSymbolicLink()) {
        const final = await stat(targetPath).catch(() => null);
        if (!final) {
          if (linkPaths.has(item.targetRel)) { next.push(item); continue; }
          throw damaged();
        }
        directory = final.isDirectory();
        file = final.isFile();
        canonical = stripDevicePrefix(await realpath(targetPath));
      } else {
        directory = targetInfo.isDirectory();
        file = targetInfo.isFile();
      }
      if (!directory && !file) throw damaged();
      await mkdir(path.dirname(linkPath), { recursive: true });
      await unlink(linkPath).catch(() => {});
      if (windows) {
        if (directory) await symlink(canonical, linkPath, 'junction');
        else await copyFile(canonical, linkPath);
      } else {
        await symlink(item.rawTarget, linkPath);
      }
      progress = true;
    }
    if (!progress) throw new Error(UNSAFE_LINK_ERROR);
    pendingLinks = next;
  }
}

if (process.argv[1] && resolveMainPath(process.argv[1]) === resolveMainPath(fileURLToPath(import.meta.url))) {
  const [archive, destination] = process.argv.slice(2);
  if (!archive || !destination) {
    console.error('사용법: tar-extract.mjs <압축파일.tar.gz> <대상 폴더>');
    process.exit(2);
  }
  extractTarGzPortable(archive, destination).then(
    () => process.exit(0),
    (error) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(1);
    },
  );
}

function resolveMainPath(value: string): string {
  const resolved = path.resolve(value);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

