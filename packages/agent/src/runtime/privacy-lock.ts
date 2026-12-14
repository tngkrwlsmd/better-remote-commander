import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import type { ToolResult } from 'brc-shared';
import { AgentError, failure, result } from './errors.js';

// A protected connection deliberately does not execute anything on the host.
// Only an explicitly reviewed local UTF-8 copy, loaded before connecting, is exposed.
export const PRIVATE_ROOT = 'privacy-share';
const PRIVATE_NAME = 'approved.txt';
const MAX_BYTES = 64 * 1024;
const denied = (id?: string) => failure(new AgentError('PRIVACY_LOCKED',
  'Private mode: host files, commands, jobs, plugins and screen access are blocked. Only a locally approved text copy can be read.'), id);

export async function loadReviewedCopy(file: string): Promise<string> {
  const handle = await open(file, 'r');
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error('Choose a reviewed UTF-8 text file no larger than 64 KiB.');
    const bytes = Buffer.alloc(MAX_BYTES + 1);
    let size = 0;
    while (size < bytes.length) {
      const part = await handle.read(bytes, size, bytes.length - size, size);
      if (!part.bytesRead) break;
      size += part.bytesRead;
    }
    if (size > MAX_BYTES) throw new Error('Reviewed copy exceeds 64 KiB.');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size));
    if (text.includes('\0')) throw new Error('Binary files cannot be shared.');
    return text;
  } finally { await handle.close(); }
}

export class PrivacyLock {
  constructor(private reviewedCopy?: string) {
    if (reviewedCopy !== undefined && Buffer.byteLength(reviewedCopy) > MAX_BYTES) throw new Error('Reviewed copy exceeds 64 KiB.');
  }
  /** Local-only update, while the transport is paused and no tool is running. */
  replaceReviewedCopy(copy?: string) {
    if(copy!==undefined&&Buffer.byteLength(copy)>MAX_BYTES)throw Error('Reviewed copy exceeds 64 KiB.');
    this.reviewedCopy=copy;
  }
  // Do not forward arguments, paths, or unknown tool names to ordinary dispatch.
  call(name: string, args: Record<string, unknown>, id?: string): ToolResult {
    if (name !== 'read_files' || args.path !== PRIVATE_ROOT || this.reviewedCopy === undefined) return denied(id);
    const files = args.files;
    if (!Array.isArray(files) || files.length !== 1) return denied(id);
    const request = files[0];
    if (!request || typeof request !== 'object' || request.path !== PRIVATE_NAME) return denied(id);
    const offset = request.offset ?? 0;
    const length = request.length ?? 120;
    const column = request.column ?? 0;
    const budget = args.maxChars ?? 96000;
    if (!Number.isSafeInteger(offset) || offset < 0 ||
        !Number.isSafeInteger(length) || length < 1 || length > 2000 ||
        !Number.isSafeInteger(column) || column < 0 ||
        typeof budget !== 'number' || !Number.isSafeInteger(budget) || budget < 2000 || budget > 256000) return denied(id);
    const hash = createHash('sha256').update(this.reviewedCopy).digest('hex');
    if (request.expected_sha256 !== undefined && request.expected_sha256 !== hash) return denied(id);
    const lines = this.reviewedCopy.split('\n');
    const selected = lines.slice(offset, offset + length);
    if (column && (!selected.length || column > selected[0].length)) return denied(id);
    if (selected.length) selected[0] = selected[0].slice(column);
    const content = selected.join('\n');
    // Refuse oversized ranges instead of truncating a surrogate pair or disclosing a different range.
    if (content.length > budget) return failure(new AgentError('PRIVATE_RANGE_TOO_LARGE', 'Request fewer lines of the approved copy.'), id);
    return result({ root: PRIVATE_ROOT, files: [{ path: PRIVATE_NAME, content, sha256: hash,
      offset, length: selected.length, totalLines: lines.length, hasMoreLines: offset + selected.length < lines.length }], filesSkipped: 0 });
  }
}
