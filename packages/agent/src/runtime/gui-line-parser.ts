/**
 * Streaming line-protocol parser for the GUI planner (Phase 3).
 *
 * The planner model answers with one instruction per line (no JSON, no braces):
 *   C 120 240              action lines reuse the existing compact grammar (gui-action-parser.ts):
 *   DC x y / RC x y / ...  C, DC, RC, MC, M, D, S, SX, T "text", K key, W ms
 *   DONE [summary]         goal achieved (summary is an optional one-line note)
 *   ESCALATE reason        planner needs the user / is unsure
 *   NOTE text              optional short reason attached to the step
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
import { parseGuiActionLine } from './gui-action-parser.js';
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

export type GuiLineEvent =
  | GuiLineActionEvent
  | GuiLineDoneEvent
  | GuiLineEscalateEvent
  | GuiLineNoteEvent
  | GuiLineInvalidEvent;

export interface GuiLineStreamParserOptions {
  /** Maximum number of action lines accepted in one parser/step (default GUI_LIMITS.maxActionsPerCall). */
  maxActions?: number;
  /** Maximum accepted line length in UTF-16 code units (default 8192). */
  maxLineLength?: number;
}

const DONE_RE = /^DONE(?![A-Za-z0-9_])/i;
const ESCALATE_RE = /^ESCALATE(?![A-Za-z0-9_])/i;
const NOTE_RE = /^NOTE(?![A-Za-z0-9_])/i;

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
