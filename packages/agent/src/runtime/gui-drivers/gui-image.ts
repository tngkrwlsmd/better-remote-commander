/**
 * GUI frame image budget.
 *
 * A tool result travels as one WebSocket frame; BRC caps a result frame at 512 KiB
 * (transport/result-budget.ts and relay device-hub RESULT_FORWARD_LIMIT). A base64 image
 * expands by 4/3 plus the JSON envelope, so the encoded frame is kept at 256 KiB
 * (about 342 KiB as base64), matching the existing image preview budget.
 */
import { GUI_LIMITS } from 'brc-shared';
import { maxResultFrameBytes } from '../../transport/result-budget.js';

export const GUI_FRAME_BUDGET_BYTES = GUI_LIMITS.maxFrameBytes;

/** Encoded-byte budget for one frame: never above 256 KiB nor above 60% of the frame limit. */
export function frameBudgetBytes(env: NodeJS.ProcessEnv = process.env): number {
  const frame = maxResultFrameBytes(env.BRC_MAX_RESULT_BYTES);
  return Math.max(32 * 1024, Math.min(GUI_FRAME_BUDGET_BYTES, Math.floor(frame * 0.6)));
}

export function base64Bytes(data: string): number {
  return Buffer.byteLength(data, 'base64');
}

export interface FrameInput {
  data: string;
  mimeType: string;
  width?: number;
  height?: number;
}

export interface FrameOutput {
  data: string;
  mimeType: string;
  width?: number;
  height?: number;
  /** Encoded bytes of the returned image (decoded, not base64). */
  encodedBytes: number;
  resized: boolean;
  /** Present when no image could be returned within the budget. */
  omitted?: string;
}

type SharpFactory = typeof import('sharp')['default'];
let sharpLoad: Promise<SharpFactory> | undefined;
async function loadSharp(): Promise<SharpFactory> {
  return (sharpLoad ??= import('sharp').then((m) => {
    const sharp = m.default;
    sharp.cache(false);
    sharp.concurrency(1);
    return sharp;
  }).catch((error) => { sharpLoad = undefined; throw error; }));
}

const SHARP_INPUT = { limitInputPixels: 16 * 1024 * 1024, pages: 1, animated: false, failOn: 'error' as const };

export interface FitOptions {
  maxBytes?: number;
  maxDimension?: number;
  env?: NodeJS.ProcessEnv;
}

/**
 * Return the frame as-is when it already fits; otherwise downscale/re-encode with sharp.
 * If the image cannot be brought under budget the image is omitted explicitly (never truncated).
 */
export async function fitFrameToBudget(input: FrameInput, opts: FitOptions = {}): Promise<FrameOutput> {
  const maxBytes = opts.maxBytes ?? frameBudgetBytes(opts.env);
  const maxDimension = opts.maxDimension ?? 1568;
  const raw = Buffer.from(input.data, 'base64');
  const mimeType = input.mimeType || 'image/png';
  if (!raw.length) return { data: '', mimeType, width: input.width, height: input.height, encodedBytes: 0, resized: false, omitted: 'empty_frame' };
  if (raw.length <= maxBytes) {
    return { data: input.data, mimeType, width: input.width, height: input.height, encodedBytes: raw.length, resized: false };
  }
  let sharp: SharpFactory;
  try { sharp = await loadSharp(); }
  catch { return { data: '', mimeType, width: input.width, height: input.height, encodedBytes: raw.length, resized: false, omitted: 'frame_budget' }; }

  try {
    const meta = await sharp(raw, SHARP_INPUT).metadata();
    const w0 = meta.width ?? input.width ?? 0;
    const h0 = meta.height ?? input.height ?? 0;
    if (!w0 || !h0) return { data: '', mimeType, width: input.width, height: input.height, encodedBytes: raw.length, resized: false, omitted: 'frame_budget' };
    const long = Math.max(w0, h0);
    const startScale = Math.min(1, maxDimension / long);
    const scales = [1, 0.85, 0.7, 0.55, 0.42, 0.32].map((s) => s * startScale);
    const qualities = [85, 72, 60, 48];
    for (const scale of scales) {
      if (scale <= 0) continue;
      const width = Math.max(1, Math.round(w0 * scale));
      const height = Math.max(1, Math.round(h0 * scale));
      for (const quality of qualities) {
        const out = await sharp(raw, SHARP_INPUT)
          .resize({ width, height, fit: 'fill', withoutEnlargement: true })
          .flatten({ background: '#000000' })
          .jpeg({ quality, mozjpeg: false })
          .toBuffer({ resolveWithObject: true });
        if (out.data.length <= maxBytes) {
          return { data: out.data.toString('base64'), mimeType: 'image/jpeg', width: out.info.width, height: out.info.height, encodedBytes: out.data.length, resized: true };
        }
      }
    }
  } catch {
    return { data: '', mimeType, width: input.width, height: input.height, encodedBytes: raw.length, resized: false, omitted: 'frame_budget' };
  }
  return { data: '', mimeType, width: input.width, height: input.height, encodedBytes: raw.length, resized: false, omitted: 'frame_budget' };
}
