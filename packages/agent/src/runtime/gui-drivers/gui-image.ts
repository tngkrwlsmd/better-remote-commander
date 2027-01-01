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
import type { GuiRect } from './types.js';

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

// ---------------------------------------------------------------------------
// Phase 2: ROI crop and opt-in dirty-rect diffing
// ---------------------------------------------------------------------------
/** Validate a region of interest against optional screen bounds. Returns a reason when invalid. */
export function validateRoi(roi: GuiRect, screen?: { width: number; height: number }): string | undefined {
  if (![roi.x, roi.y, roi.width, roi.height].every((n) => Number.isInteger(n))) return 'region must use integer coordinates.';
  if (roi.x < 0 || roi.y < 0) return 'region x/y must not be negative.';
  if (roi.width < 1 || roi.height < 1) return 'region width/height must be at least 1.';
  if (roi.width > 10_000 || roi.height > 10_000) return 'region is too large (max 10000x10000).';
  if (screen && (roi.x + roi.width > screen.width || roi.y + roi.height > screen.height)) {
    return `region ${roi.width}x${roi.height} at (${roi.x},${roi.y}) exceeds the screen bounds ${screen.width}x${screen.height}.`;
  }
  return undefined;
}

export interface CropOutput extends FrameOutput { region?: GuiRect; fullWidth?: number; fullHeight?: number }

/** Crop a region of interest from a full frame and keep the crop under the frame budget. */
export async function cropRoiFrame(input: FrameInput, roi: GuiRect, opts: FitOptions = {}): Promise<CropOutput> {
  const raw = Buffer.from(input.data, 'base64');
  if (!raw.length) return { data: '', mimeType: input.mimeType || 'image/png', encodedBytes: 0, resized: false, omitted: 'empty_frame' };
  let sharp: SharpFactory;
  try { sharp = await loadSharp(); }
  catch { return { data: '', mimeType: input.mimeType, encodedBytes: raw.length, resized: false, omitted: 'roi_unavailable' }; }
  try {
    const meta = await sharp(raw, SHARP_INPUT).metadata();
    const fullWidth = meta.width ?? input.width ?? 0;
    const fullHeight = meta.height ?? input.height ?? 0;
    const issue = validateRoi(roi, fullWidth && fullHeight ? { width: fullWidth, height: fullHeight } : undefined);
    if (issue) return { data: '', mimeType: input.mimeType, encodedBytes: raw.length, resized: false, omitted: 'roi_out_of_bounds', region: roi, fullWidth, fullHeight };
    const cropped = await sharp(raw, SHARP_INPUT)
      .extract({ left: roi.x, top: roi.y, width: roi.width, height: roi.height })
      .png()
      .toBuffer();
    const fitted = await fitFrameToBudget({ data: cropped.toString('base64'), mimeType: 'image/png', width: roi.width, height: roi.height }, opts);
    return { ...fitted, region: roi, fullWidth, fullHeight };
  } catch {
    return { data: '', mimeType: input.mimeType, encodedBytes: raw.length, resized: false, omitted: 'roi_unavailable', region: roi };
  }
}

export interface DirtyRectsResult {
  comparable: boolean;
  width: number;
  height: number;
  changedPixels: number;
  dirtyRects: GuiRect[];
  note?: string;
}

export interface DirtyRectOptions {
  /** Per-channel difference that counts as a changed pixel (default 8, ignores minor codec noise). */
  threshold?: number;
  /** Tile granularity for dirty rects (default 64 px). */
  tile?: number;
  /** Maximum number of rects before coalescing into one bounding box (default 64). */
  maxRects?: number;
}

async function decodeRaw(sharp: SharpFactory, raw: Buffer): Promise<{ data: Buffer; width: number; height: number } | undefined> {
  try {
    const out = await sharp(raw, SHARP_INPUT).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
    return { data: out.data, width: out.info.width, height: out.info.height };
  } catch { return undefined; }
}

/**
 * Compare two frames pixel-by-pixel and return tile-aligned dirty rectangles. Used only for the
 * explicitly opt-in `diff` image delivery (dedicated VLM servers); external MCP clients get a
 * compressed full frame or a cropped ROI instead.
 */
export async function computeDirtyRects(base: FrameInput, next: FrameInput, opts: DirtyRectOptions = {}): Promise<DirtyRectsResult> {
  const threshold = opts.threshold ?? 8;
  const tile = Math.max(8, opts.tile ?? 64);
  const maxRects = opts.maxRects ?? 64;
  const a = Buffer.from(base.data, 'base64');
  const b = Buffer.from(next.data, 'base64');
  let sharp: SharpFactory;
  try { sharp = await loadSharp(); }
  catch { return { comparable: false, width: 0, height: 0, changedPixels: 0, dirtyRects: [], note: 'diff_unavailable' }; }
  const ra = await decodeRaw(sharp, a);
  const rb = await decodeRaw(sharp, b);
  if (!ra || !rb) return { comparable: false, width: 0, height: 0, changedPixels: 0, dirtyRects: [], note: 'diff_unavailable' };
  if (ra.width !== rb.width || ra.height !== rb.height) {
    return { comparable: false, width: rb.width, height: rb.height, changedPixels: rb.width * rb.height, dirtyRects: [{ x: 0, y: 0, width: rb.width, height: rb.height }], note: 'dimensions_changed' };
  }
  const width = ra.width, height = ra.height;
  const cols = Math.ceil(width / tile), rows = Math.ceil(height / tile);
  const dirty = new Uint8Array(cols * rows);
  let changedPixels = 0;
  const da = ra.data, db = rb.data;
  for (let y = 0; y < height; y++) {
    const row = y * width * 4;
    for (let x = 0; x < width; x++) {
      const i = row + x * 4;
      if (Math.abs(da[i] - db[i]) > threshold || Math.abs(da[i + 1] - db[i + 1]) > threshold ||
          Math.abs(da[i + 2] - db[i + 2]) > threshold || Math.abs(da[i + 3] - db[i + 3]) > threshold) {
        changedPixels++;
        dirty[Math.floor(y / tile) * cols + Math.floor(x / tile)] = 1;
      }
    }
  }
  if (!changedPixels) return { comparable: true, width, height, changedPixels: 0, dirtyRects: [] };
  const rects: GuiRect[] = [];
  for (let row = 0; row < rows; row++) {
    let start = -1;
    for (let col = 0; col <= cols; col++) {
      const on = col < cols && dirty[row * cols + col] === 1;
      if (on && start < 0) start = col;
      if (!on && start >= 0) {
        const x = start * tile;
        const right = Math.min(width, col * tile);
        rects.push({ x, y: row * tile, width: right - x, height: Math.min(height, (row + 1) * tile) - row * tile });
        start = -1;
      }
    }
  }
  if (rects.length <= maxRects) return { comparable: true, width, height, changedPixels, dirtyRects: rects };
  let minX = width, minY = height, maxX = 0, maxY = 0;
  for (const r of rects) {
    minX = Math.min(minX, r.x); minY = Math.min(minY, r.y);
    maxX = Math.max(maxX, r.x + r.width); maxY = Math.max(maxY, r.y + r.height);
  }
  return { comparable: true, width, height, changedPixels, dirtyRects: [{ x: minX, y: minY, width: maxX - minX, height: maxY - minY }], note: 'dirty_rects_coalesced' };
}
