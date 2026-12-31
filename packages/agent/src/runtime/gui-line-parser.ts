/**
 * Streaming line-protocol parser for the GUI planner (Phase 3).
 *
 * The planner model answers with one instruction per line (no JSON, no braces):
 *   C 120 240              action lines reuse the existing compact grammar (gui-action-parser.ts):
 *   DC x y / RC x y / ...  C, DC, RC, MC, M, D, S, SX, T "text", K key, W ms
 *   DONE [summary]         goal achieved (summary is an optional one-line note)
 *   ESCALATE reason        planner needs the user / is unsure
 *   NOTE text              optional short reason attached to the step
 *   CLICK_COLOR r,g,b [tol=T] [roi=x,y,w,h] [min=N] [max=K] [radius=R] [prefer=largest|nearest_center|first]
 *                          local reflex: find_color + click loop in the active window (no VLM round trip)
 *   CLICK_UIA "Button Name" [type=Button] [exact=1]
 *                          local reflex: uia_find + click the control center in the active window
 *
 * Reflex lines are validated strictly and fail closed like any malformed action line (an
 * `invalid` event stops the parser; nothing after it is parsed).
 *
 * The parser is designed for SSE streaming:
 *   - `push(chunk)` accepts string or Uint8Array chunks. Bytes are decoded with a streaming
 *     TextDecoder, so a multi-byte UTF-8 character (or an SSE payload) split across arbitrary
 *     chunk boundaries is reassembled before any line is parsed.
 *   - Lines are buffered until `\n` (a trailing `\r` is stripped for CRLF streams). Every complete
 *     line produces its event immediately, so the caller can execute an action while the rest of
 *     the stream is still being generated.
 *   - Blank lines, `#`/`//` comment lines and markdown fence lines (```) are ignored.
 *   - A malformed line, an over-long line or an action beyond the step cap produces a single
 *     `invalid` event and the parser stops (fail-closed: nothing after it is parsed).
 *   - `end()` flushes a final line that did not end with a newline and any pending UTF-8 bytes.
 */
import { GUI_LIMITS } from 'brc-shared';
import { parseGuiActionLine, GuiActionParseError } from './gui-action-parser.js';
import type { GuiAction } from './gui-actions.js';

export const GUI_LINE_PROTOCOL_MAX_LINE = 8192;

export interface GuiLineActionEvent { type: 'action'; action: GuiAction; line: string }
export interface GuiLineDoneEvent { type: 'done'; summary?: string; line: string }
export interface GuiLineEscalateEvent { type: 'escalate'; reason: string; line: string }
export interface GuiLineNoteEvent { type: 'note'; text: string; line: string }
export interface GuiLineInvalidEvent {
  type: 'invalid';
  code: 'INVALID_GUI_ACTION' | 'LINE_TOO_LONG' | 'TOO_MANY_ACTIONS';
  message: string;
  line: string;
}

export interface GuiReflexColorTarget {
  rgb: [number, number, number];
  /** Euclidean RGB distance tolerance (0-255, default 24). */
  tolerance: number;
  minPixels: number;
  /** Maximum clicks the local reflex may perform (1-50, default 10). */
  maxClicks: number;
  clusterRadius: number;
  prefer: 'largest' | 'nearest_center' | 'first';
  roi?: { x: number; y: number; width: number; height: number };
}

export interface GuiReflexUiaTarget {
  name: string;
  exact: boolean;
  controlType?: string;
}

export interface GuiLineReflexColorEvent { type: 'reflex_color'; target: GuiReflexColorTarget; line: string }
export interface GuiLineReflexUiaEvent { type: 'reflex_uia'; target: GuiReflexUiaTarget; line: string }

export type GuiLineEvent =
  | GuiLineActionEvent
  | GuiLineDoneEvent
  | GuiLineEscalateEvent
  | GuiLineNoteEvent
  | GuiLineReflexColorEvent
  | GuiLineReflexUiaEvent
  | GuiLineInvalidEvent;

/** Hard bounds shared by the CLICK_COLOR directive parser and the local reflex loop. */
export const GUI_REFLEX_LIMITS = {
  defaultTolerance: 24,
  maxTolerance: 255,
  defaultMinPixels: 4,
  defaultMaxClicks: 10,
  maxClicksCap: 50,
  defaultClusterRadius: 8,
  minClusterRadius: 1,
  maxClusterRadius: 128,
} as const;

export interface GuiLineStreamParserOptions {
  /** Maximum number of action lines accepted in one parser/step (default GUI_LIMITS.maxActionsPerCall). */
  maxActions?: number;
  /** Maximum accepted line length in UTF-16 code units (default 8192). */
  maxLineLength?: number;
}

const DONE_RE = /^DONE(?![A-Za-z0-9_])/i;
const ESCALATE_RE = /^ESCALATE(?![A-Za-z0-9_])/i;
const NOTE_RE = /^NOTE(?![A-Za-z0-9_])/i;
const CLICK_COLOR_RE = /^CLICK_COLOR(?![A-Za-z0-9_])/i;
const CLICK_UIA_RE = /^CLICK_UIA(?![A-Za-z0-9_])/i;

function unescapeReflexQuoted(body: string): string {
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') { out += ch; continue; }
    const next = body[++i];
    if (next === undefined) throw new GuiActionParseError('Dangling escape in quoted text.');
    out += next === 'n' ? '\n' : next === 't' ? '\t' : next === 'r' ? '\r' : next;
  }
  return out;
}

function reflexInt(token: string, what: string, min: number, max: number): number {
  if (!/^\d{1,7}$/.test(token)) throw new GuiActionParseError(`${what} must be a non-negative integer.`);
  const value = Number(token);
  if (value < min || value > max) throw new GuiActionParseError(`${what} must be between ${min} and ${max}.`);
  return value;
}

/**
 * Parse `CLICK_COLOR r,g,b [tol=T] [roi=x,y,w,h] [min=N] [max=K] [radius=R] [prefer=...]`.
 * Throws GuiActionParseError on any malformed or unknown argument (fail closed).
 */
export function parseClickColorLine(line: string): GuiReflexColorTarget {
  const rest = line.replace(/^CLICK_COLOR/i, '').trim();
  if (!rest) throw new GuiActionParseError('Usage: CLICK_COLOR r,g,b [tol=T] [roi=x,y,w,h] [min=N] [max=K].');
  const tokens = rest.split(/\s+/);
  const rgbMatch = /^(\d{1,3}),(\d{1,3}),(\d{1,3})$/.exec(tokens[0] ?? '');
  if (!rgbMatch) throw new GuiActionParseError('CLICK_COLOR needs r,g,b as its first argument (each 0-255, no spaces).');
  const rgb: [number, number, number] = [Number(rgbMatch[1]), Number(rgbMatch[2]), Number(rgbMatch[3])];
  if (rgb.some((channel) => channel > 255)) throw new GuiActionParseError('CLICK_COLOR rgb channels must be between 0 and 255.');
  let tolerance: number = GUI_REFLEX_LIMITS.defaultTolerance;
  let minPixels: number = GUI_REFLEX_LIMITS.defaultMinPixels;
  let maxClicks: number = GUI_REFLEX_LIMITS.defaultMaxClicks;
  let clusterRadius: number = GUI_REFLEX_LIMITS.defaultClusterRadius;
  let prefer: GuiReflexColorTarget['prefer'] = 'largest';
  let roi: GuiReflexColorTarget['roi'];
  const seen = new Set<string>();
  for (const token of tokens.slice(1)) {
    const eq = token.indexOf('=');
    if (eq <= 0 || eq === token.length - 1) {
      throw new GuiActionParseError(`Invalid CLICK_COLOR option "${token.slice(0, 32)}" (expected key=value).`);
    }
    const rawKey = token.slice(0, eq).toLowerCase();
    const value = token.slice(eq + 1);
    const key = rawKey === 'tolerance' ? 'tol' : rawKey === 'minpixels' ? 'min' : rawKey === 'maxclicks' ? 'max' : rawKey;
    if (seen.has(key)) throw new GuiActionParseError(`Duplicate CLICK_COLOR option "${key}".`);
    seen.add(key);
    switch (key) {
      case 'tol':
        tolerance = reflexInt(value, 'CLICK_COLOR tol', 0, GUI_REFLEX_LIMITS.maxTolerance);
        break;
      case 'min':
        minPixels = reflexInt(value, 'CLICK_COLOR min', 1, 1_000_000);
        break;
      case 'max':
        maxClicks = reflexInt(value, 'CLICK_COLOR max', 1, GUI_REFLEX_LIMITS.maxClicksCap);
        break;
      case 'radius':
        clusterRadius = reflexInt(value, 'CLICK_COLOR radius', GUI_REFLEX_LIMITS.minClusterRadius, GUI_REFLEX_LIMITS.maxClusterRadius);
        break;
      case 'prefer':
        if (value !== 'largest' && value !== 'nearest_center' && value !== 'first') {
          throw new GuiActionParseError('CLICK_COLOR prefer must be largest, nearest_center or first.');
        }
        prefer = value;
        break;
      case 'roi': {
        const parts = value.split(',');
        if (parts.length !== 4) throw new GuiActionParseError('CLICK_COLOR roi must be x,y,w,h.');
        const x = reflexInt(parts[0], 'CLICK_COLOR roi x', 0, 100_000);
        const y = reflexInt(parts[1], 'CLICK_COLOR roi y', 0, 100_000);
        const width = reflexInt(parts[2], 'CLICK_COLOR roi width', 1, 100_000);
        const height = reflexInt(parts[3], 'CLICK_COLOR roi height', 1, 100_000);
        roi = { x, y, width, height };
        break;
      }
      default:
        throw new GuiActionParseError(`Unknown CLICK_COLOR option "${key.slice(0, 24)}". Supported: tol, roi, min, max, radius, prefer.`);
    }
  }
  return { rgb, tolerance, minPixels, maxClicks, clusterRadius, prefer, ...(roi ? { roi } : {}) };
}

/**
 * Parse `CLICK_UIA "Button Name" [type=Button] [exact=1]`.
 * Throws GuiActionParseError on any malformed or unknown argument (fail closed).
 */
export function parseClickUiaLine(line: string): GuiReflexUiaTarget {
  const rest = line.replace(/^CLICK_UIA/i, '').trim();
  if (!rest) throw new GuiActionParseError('Usage: CLICK_UIA "Button Name" [type=Button].');
  const quote = rest[0];
  if (quote !== '"' && quote !== "'") throw new GuiActionParseError('CLICK_UIA needs a quoted control name, e.g. CLICK_UIA "Save".');
  let body = '';
  let closed = false;
  let index = 1;
  for (; index < rest.length; index++) {
    const ch = rest[index];
    if (ch === '\\' && index + 1 < rest.length) { body += ch + rest[index + 1]; index++; continue; }
    if (ch === quote) { closed = true; index++; break; }
    body += ch;
  }
  if (!closed) throw new GuiActionParseError('Unterminated quoted control name in CLICK_UIA.');
  const name = unescapeReflexQuoted(body).trim();
  if (!name || name.length > 256) throw new GuiActionParseError('CLICK_UIA control name must be 1-256 characters.');
  let controlType: string | undefined;
  let exact = false;
  const tail = rest.slice(index).trim();
  if (tail) {
    const seen = new Set<string>();
    for (const token of tail.split(/\s+/)) {
      const eq = token.indexOf('=');
      if (eq <= 0 || eq === token.length - 1) {
        throw new GuiActionParseError(`Invalid CLICK_UIA option "${token.slice(0, 32)}" (expected key=value).`);
      }
      const key = token.slice(0, eq).toLowerCase();
      const value = token.slice(eq + 1);
      if (seen.has(key)) throw new GuiActionParseError(`Duplicate CLICK_UIA option "${key}".`);
      seen.add(key);
      if (key === 'type') {
        if (!/^(?:[A-Za-z][A-Za-z0-9_]{0,30}|\d{1,5})$/.test(value)) {
          throw new GuiActionParseError('CLICK_UIA type must be a UIA control type name such as Button.');
        }
        controlType = value;
      } else if (key === 'exact') {
        if (/^(?:1|true|yes)$/i.test(value)) exact = true;
        else if (/^(?:0|false|no)$/i.test(value)) exact = false;
        else throw new GuiActionParseError('CLICK_UIA exact must be 1/0/true/false.');
      } else {
        throw new GuiActionParseError(`Unknown CLICK_UIA option "${key.slice(0, 24)}". Supported: type, exact.`);
      }
    }
  }
  return { name, exact, ...(controlType ? { controlType } : {}) };
}

export class GuiLineStreamParser {
  private readonly decoder = new TextDecoder('utf-8');
  private readonly maxActions: number;
  private readonly maxLineLength: number;
  private buffer = '';
  private actionCount = 0;
  private stopped = false;
  private invalidSeen = false;

  constructor(options: GuiLineStreamParserOptions = {}) {
    const max = options.maxActions ?? GUI_LIMITS.maxActionsPerCall;
    this.maxActions = Number.isInteger(max) && max > 0 ? max : GUI_LIMITS.maxActionsPerCall;
    const line = options.maxLineLength ?? GUI_LINE_PROTOCOL_MAX_LINE;
    this.maxLineLength = Number.isInteger(line) && line > 0 ? line : GUI_LINE_PROTOCOL_MAX_LINE;
  }

  /** True once an invalid line stopped the parser. */
  get failed(): boolean { return this.invalidSeen; }

  get actions(): number { return this.actionCount; }

  /** Feed the next stream chunk (string text delta or raw bytes). Returns events completed in this chunk. */
  push(chunk: string | Uint8Array): GuiLineEvent[] {
    if (this.stopped) return [];
    if (typeof chunk === 'string') this.buffer += chunk;
    else this.buffer += this.decoder.decode(chunk, { stream: true });
    return this.drain(false);
  }

  /** Flush the final line and pending UTF-8 bytes at end of stream. */
  end(): GuiLineEvent[] {
    if (this.stopped) return [];
    this.buffer += this.decoder.decode();
    const events = this.drain(true);
    this.stopped = true;
    return events;
  }

  private drain(flush: boolean): GuiLineEvent[] {
    const events: GuiLineEvent[] = [];
    for (;;) {
      if (this.stopped) break;
      const newline = this.buffer.indexOf('\n');
      let rawLine: string | undefined;
      if (newline >= 0) {
        rawLine = this.buffer.slice(0, newline);
        this.buffer = this.buffer.slice(newline + 1);
      } else if (flush && this.buffer.length > 0) {
        rawLine = this.buffer;
        this.buffer = '';
      } else {
        // No complete line yet: fail closed when an unbounded line keeps growing.
        if (this.buffer.length > this.maxLineLength) {
          events.push({
            type: 'invalid', code: 'LINE_TOO_LONG',
            message: `The planner line exceeded ${this.maxLineLength} characters.`,
            line: this.buffer.slice(0, 120),
          });
          this.buffer = '';
          this.stopped = true;
          this.invalidSeen = true;
        }
        break;
      }
      if (rawLine.endsWith('\r')) rawLine = rawLine.slice(0, -1);
      const event = this.consumeLine(rawLine);
      if (event) {
        events.push(event);
        if (event.type === 'invalid') {
          this.stopped = true;
          this.invalidSeen = true;
          break;
        }
      }
      if (newline < 0) break;
    }
    return events;
  }

  private consumeLine(rawLine: string): GuiLineEvent | undefined {
    if (rawLine.length > this.maxLineLength) {
      return {
        type: 'invalid', code: 'LINE_TOO_LONG',
        message: `The planner line exceeded ${this.maxLineLength} characters.`, line: rawLine.slice(0, 120),
      };
    }
    const line = rawLine.trim();
    if (!line) return undefined;
    if (line.startsWith('#') || line.startsWith('//')) return undefined;
    if (line.startsWith('```')) return undefined;
    if (DONE_RE.test(line)) {
      const summary = line.slice(4).replace(/^\s*[:\-–—]\s*/, '').trim();
      return { type: 'done', ...(summary ? { summary: summary.slice(0, 500) } : {}), line };
    }
    if (ESCALATE_RE.test(line)) {
      const reason = line.slice(8).replace(/^\s*[:\-–—]\s*/, '').trim();
      return { type: 'escalate', reason: (reason || 'The GUI planner escalated to the controlling AI.').slice(0, 500), line };
    }
    if (NOTE_RE.test(line)) {
      const text = line.slice(4).replace(/^\s*[:\-–—]\s*/, '').trim();
      if (!text) return undefined;
      return { type: 'note', text: text.slice(0, 500), line };
    }
    if (this.actionCount >= this.maxActions) {
      return {
        type: 'invalid', code: 'TOO_MANY_ACTIONS',
        message: `The planner emitted more than ${this.maxActions} actions in one step.`, line: line.slice(0, 120),
      };
    }
    if (CLICK_COLOR_RE.test(line)) {
      try {
        const target = parseClickColorLine(line);
        this.actionCount++;
        return { type: 'reflex_color', target, line };
      } catch (error) {
        return {
          type: 'invalid', code: 'INVALID_GUI_ACTION',
          message: (error instanceof Error ? error.message : String(error)).slice(0, 300),
          line: line.slice(0, 120),
        };
      }
    }
    if (CLICK_UIA_RE.test(line)) {
      try {
        const target = parseClickUiaLine(line);
        this.actionCount++;
        return { type: 'reflex_uia', target, line };
      } catch (error) {
        return {
          type: 'invalid', code: 'INVALID_GUI_ACTION',
          message: (error instanceof Error ? error.message : String(error)).slice(0, 300),
          line: line.slice(0, 120),
        };
      }
    }
    try {
      const action = parseGuiActionLine(line);
      this.actionCount++;
      return { type: 'action', action, line };
    } catch (error) {
      return {
        type: 'invalid', code: 'INVALID_GUI_ACTION',
        message: (error instanceof Error ? error.message : String(error)).slice(0, 300),
        line: line.slice(0, 120),
      };
    }
  }
}

/** Convenience helper: parse a complete line-protocol reply (e.g. a non-streaming fallback body). */
export function parseGuiLineProtocol(text: string, options: GuiLineStreamParserOptions = {}): GuiLineEvent[] {
  const parser = new GuiLineStreamParser(options);
  const events = parser.push(text);
  return [...events, ...parser.end()];
}
