/**
 * Planner coordinate space conversion (Phase 4: Gemini 0-1000 normalized output).
 *
 * Some VLM endpoints (Gemini's OpenAI-compatible layer at generativelanguage.googleapis.com)
 * express bounding boxes / points in a 0..1000 normalized grid instead of screenshot pixels.
 * `coordSpace` selects how planner output is read:
 *   - 'pixel'           coordinates are screenshot pixels (default for any other endpoint)
 *   - 'normalized1000'  coordinates are integers 0..1000 relative to the screenshot width/height
 *   - 'auto'            'normalized1000' when the base URL is generativelanguage.googleapis.com,
 *                       'pixel' otherwise
 * The conversion happens on the parsed line-protocol events BEFORE the GUI runner bounds check,
 * so every downstream guard (sensitivity, password field, bounds, stale state) sees real screen
 * pixels. `C/DC/RC/MC/M/D/S/SX` (and a CLICK_COLOR ROI, if one is emitted) are converted;
 * scroll deltas scale with the matching screen dimension; `T/K/W` are untouched.
 */
import type { GuiAction } from './gui-actions.js';
import type { GuiLineEvent } from './gui-line-parser.js';

export type GuiCoordSpace = 'pixel' | 'normalized1000';
export type GuiCoordSpaceOption = GuiCoordSpace | 'auto';

export interface GuiScreenSize {
  width: number;
  height: number;
}

/** Normalize a config/env value to a coordinate-space option ('auto' when unset/unknown). */
export function normalizeGuiCoordSpaceOption(value: unknown): GuiCoordSpaceOption {
  if (typeof value !== 'string') return 'auto';
  const normalized = value.trim().toLowerCase();
  if (normalized === 'pixel' || normalized === 'pixels') return 'pixel';
  if (normalized === 'normalized1000' || normalized === 'normalized' || normalized === 'normalized-1000' || normalized === '0-1000') {
    return 'normalized1000';
  }
  return 'auto';
}

/** Resolve the effective coordinate space for a planner endpoint. */
export function resolveGuiCoordSpace(option: GuiCoordSpaceOption | string | undefined, baseUrl?: string): GuiCoordSpace {
  const normalized = normalizeGuiCoordSpaceOption(option);
  if (normalized === 'pixel' || normalized === 'normalized1000') return normalized;
  return typeof baseUrl === 'string' && /generativelanguage\.googleapis\.com/i.test(baseUrl) ? 'normalized1000' : 'pixel';
}

/** 0..1000 point coordinate -> screen pixel (rounded, clamped to [0, size-1]). */
export function normalizedPointToPixel(value: number, size: number): number {
  if (!(size > 0)) return 0;
  const scaled = Math.round((value * size) / 1000);
  return Math.max(0, Math.min(size - 1, scaled));
}

/** 0..1000 span (width/height/delta) -> screen pixels (at least 1, never past the screen). */
export function normalizedSpanToPixels(value: number, size: number): number {
  if (!(size > 0)) return 1;
  return Math.max(1, Math.round((value * size) / 1000));
}

function hasScreen(screen?: GuiScreenSize): screen is GuiScreenSize {
  return !!screen && Number.isFinite(screen.width) && Number.isFinite(screen.height) && screen.width > 0 && screen.height > 0;
}

export interface GuiRoiRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export function convertGuiRoiCoords(roi: GuiRoiRect, space: GuiCoordSpace, screen?: GuiScreenSize): GuiRoiRect {
  if (space !== 'normalized1000' || !hasScreen(screen)) return roi;
  const x = normalizedPointToPixel(roi.x, screen.width);
  const y = normalizedPointToPixel(roi.y, screen.height);
  const width = Math.max(1, Math.min(screen.width - x, normalizedSpanToPixels(roi.width, screen.width)));
  const height = Math.max(1, Math.min(screen.height - y, normalizedSpanToPixels(roi.height, screen.height)));
  return { x, y, width, height };
}

/**
 * Convert one parsed GuiAction from normalized 0..1000 space to screen pixels.
 * Returns the action unchanged for 'pixel' space or when the screen size is unknown.
 */
export function convertGuiActionCoords(action: GuiAction, space: GuiCoordSpace, screen?: GuiScreenSize): GuiAction {
  if (space !== 'normalized1000' || !hasScreen(screen)) return action;
  const px = (value: number, size: number): number => normalizedPointToPixel(value, size);
  switch (action.type) {
    case 'click':
    case 'double_click':
    case 'move':
      return { ...action, x: px(action.x, screen.width), y: px(action.y, screen.height) };
    case 'drag':
      return {
        ...action,
        fromX: px(action.fromX, screen.width),
        fromY: px(action.fromY, screen.height),
        toX: px(action.toX, screen.width),
        toY: px(action.toY, screen.height),
      };
    case 'scroll': {
      const vertical = action.direction === 'up' || action.direction === 'down';
      const span = vertical ? screen.height : screen.width;
      const amount = Math.max(1, Math.min(10_000, Math.round((action.amount * span) / 1000)));
      const converted: Record<string, unknown> = { ...action, amount };
      if (action.x !== undefined && action.y !== undefined) {
        converted.x = px(action.x, screen.width);
        converted.y = px(action.y, screen.height);
      }
      return converted as unknown as GuiAction;
    }
    default:
      return action;
  }
}

/** Convert the coordinates of a parsed line-protocol event (action or reflex directive). */
export function convertGuiLineEventCoords(event: GuiLineEvent, space: GuiCoordSpace, screen?: GuiScreenSize): GuiLineEvent {
  if (space !== 'normalized1000' || !hasScreen(screen)) return event;
  if (event.type === 'action') return { ...event, action: convertGuiActionCoords(event.action, space, screen) };
  if (event.type === 'reflex_color' && event.target.roi) {
    return { ...event, target: { ...event.target, roi: convertGuiRoiCoords(event.target.roi, space, screen) } };
  }
  return event;
}

/** Best-effort screen pixel size of an observation (screen metadata first, then image size). */
export function observationScreenSize(observation: {
  screen?: { width: number; height: number };
  image?: { width?: number; height?: number };
}): GuiScreenSize | undefined {
  const screen = observation.screen;
  if (screen && Number.isFinite(screen.width) && Number.isFinite(screen.height) && screen.width > 0 && screen.height > 0) {
    return { width: screen.width, height: screen.height };
  }
  const image = observation.image;
  if (image && Number.isFinite(image.width) && Number.isFinite(image.height) && (image.width ?? 0) > 0 && (image.height ?? 0) > 0) {
    return { width: image.width!, height: image.height! };
  }
  return undefined;
}
