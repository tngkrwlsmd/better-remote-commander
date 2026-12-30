/**
 * Compact GUI action syntax parser.
 *
 * One statement per line (or separated by `;`; `#` starts a comment):
 *   C x y [left|right|middle]   click (default left button)
 *   DC x y                      double click
 *   RC x y / MC x y             right / middle click
 *   M x y                       move the pointer
 *   D x1 y1 x2 y2               drag from (x1,y1) to (x2,y2)
 *   S dy                        vertical scroll: dy>0 down, dy<0 up (amount |dy|)
 *   S up|down|left|right [n]    scroll by direction (default 300)
 *   SX dx                       horizontal scroll: dx>0 right, dx<0 left
 *   T "text"                    type text ("..." or '...' supports \" \\ \n \t; unquoted rest is literal)
 *   K ctrl+c                    key combination
 *   W 500                       wait milliseconds
 */
import { GUI_LIMITS } from 'brc-shared';
import { AgentError } from './errors.js';
import { GuiActionSchema, type GuiAction } from './gui-actions.js';

export class GuiActionParseError extends AgentError {
  constructor(message: string, readonly actionIndex?: number) {
    super('INVALID_GUI_ACTION', actionIndex === undefined ? message : `Action ${actionIndex + 1}: ${message}`);
    this.name = 'GuiActionParseError';
  }
}

const MAX_STATEMENT_LENGTH = 2500;

function splitStatements(input: string): string[] {
  const statements: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let escaped = false;
  const flush = () => {
    const trimmed = current.trim();
    if (trimmed && !trimmed.startsWith('#')) statements.push(trimmed);
    current = '';
  };
  for (const ch of input) {
    if (escaped) { current += ch; escaped = false; continue; }
    if (quote) {
      current += ch;
      if (ch === '\\') escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; current += ch; continue; }
    if (ch === '\n' || ch === '\r' || ch === ';') { flush(); continue; }
    current += ch;
  }
  if (quote) throw new GuiActionParseError('Unterminated quoted text in the action list.');
  flush();
  return statements;
}

function coord(token: string | undefined, what: string): number {
  if (token === undefined || !/^\d{1,6}$/.test(token)) throw new GuiActionParseError(`Expected a non-negative integer for ${what}, got "${token ?? ''}".`);
  return Number(token);
}

function signedInt(token: string | undefined, what: string): number {
  if (token === undefined || !/^[+-]?\d{1,6}$/.test(token)) throw new GuiActionParseError(`Expected an integer for ${what}, got "${token ?? ''}".`);
  return Number(token);
}

function unescapeQuoted(body: string): string {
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

function parseText(rest: string): string {
  if (!rest) throw new GuiActionParseError('T needs text to type.');
  const first = rest[0];
  if (first === '"' || first === "'") {
    const quote = first;
    let body = '';
    let closed = false;
    for (let i = 1; i < rest.length; i++) {
      const ch = rest[i];
      if (ch === '\\' && i + 1 < rest.length) { body += ch + rest[i + 1]; i++; continue; }
      if (ch === quote) {
        closed = true;
        if (rest.slice(i + 1).trim()) throw new GuiActionParseError('Unexpected characters after the closing quote.');
        break;
      }
      body += ch;
    }
    if (!closed) throw new GuiActionParseError('Unterminated quoted text.');
    return unescapeQuoted(body);
  }
  return rest;
}

const DIRECTIONS = new Set(['up', 'down', 'left', 'right']);

function parseStatement(statement: string): GuiAction {
  if (statement.length > MAX_STATEMENT_LENGTH) throw new GuiActionParseError('The action statement is too long.');
  const match = /^([A-Za-z]{1,3})(?:\s+(.*))?$/s.exec(statement);
  if (!match) throw new GuiActionParseError(`Unrecognized action "${statement.slice(0, 40)}".`);
  const op = match[1].toUpperCase();
  const rest = (match[2] ?? '').trim();
  const tokens = rest ? rest.split(/\s+/) : [];
  const expectTokens = (count: number, usage: string) => {
    if (tokens.length !== count) throw new GuiActionParseError(`Usage: ${usage}`);
  };
  switch (op) {
    case 'C': {
      if (tokens.length < 2 || tokens.length > 3) throw new GuiActionParseError('Usage: C x y [left|right|middle]');
      const button = (tokens[2] ?? 'left').toLowerCase();
      const mapped = button === 'l' ? 'left' : button === 'r' ? 'right' : button === 'm' ? 'middle' : button;
      if (!['left', 'right', 'middle'].includes(mapped)) throw new GuiActionParseError(`Unknown click button "${tokens[2]}".`);
      return { type: 'click', x: coord(tokens[0], 'x'), y: coord(tokens[1], 'y'), button: mapped as 'left' | 'right' | 'middle' };
    }
    case 'DC': expectTokens(2, 'DC x y'); return { type: 'double_click', x: coord(tokens[0], 'x'), y: coord(tokens[1], 'y') };
    case 'RC': expectTokens(2, 'RC x y'); return { type: 'click', x: coord(tokens[0], 'x'), y: coord(tokens[1], 'y'), button: 'right' };
    case 'MC': expectTokens(2, 'MC x y'); return { type: 'click', x: coord(tokens[0], 'x'), y: coord(tokens[1], 'y'), button: 'middle' };
    case 'M': expectTokens(2, 'M x y'); return { type: 'move', x: coord(tokens[0], 'x'), y: coord(tokens[1], 'y') };
    case 'D': expectTokens(4, 'D x1 y1 x2 y2'); return { type: 'drag', fromX: coord(tokens[0], 'x1'), fromY: coord(tokens[1], 'y1'), toX: coord(tokens[2], 'x2'), toY: coord(tokens[3], 'y2') };
    case 'S':
    case 'SX': {
      if (op === 'SX') {
        expectTokens(1, 'SX dx');
        const dx = signedInt(tokens[0], 'dx');
        if (!dx) throw new GuiActionParseError('SX needs a non-zero pixel delta.');
        return { type: 'scroll', direction: dx > 0 ? 'right' : 'left', amount: Math.min(10_000, Math.abs(dx)) };
      }
      if (tokens.length < 1 || tokens.length > 2) throw new GuiActionParseError('Usage: S dy  or  S up|down|left|right [amount]');
      if (tokens.length === 1 && /^[+-]?\d+$/.test(tokens[0])) {
        const dy = signedInt(tokens[0], 'dy');
        if (!dy) throw new GuiActionParseError('S needs a non-zero pixel delta.');
        return { type: 'scroll', direction: dy > 0 ? 'down' : 'up', amount: Math.min(10_000, Math.abs(dy)) };
      }
      const direction = tokens[0].toLowerCase();
      if (!DIRECTIONS.has(direction)) throw new GuiActionParseError(`Unknown scroll direction "${tokens[0]}".`);
      const amount = tokens[1] === undefined ? 300 : coord(tokens[1], 'amount');
      if (amount < 1) throw new GuiActionParseError('Scroll amount must be at least 1.');
      return { type: 'scroll', direction: direction as 'up' | 'down' | 'left' | 'right', amount };
    }
    case 'T': return { type: 'type', text: parseText(rest) };
    case 'K': {
      if (!rest || !/^[\x21-\x7E]+$/.test(rest)) throw new GuiActionParseError('Usage: K ctrl+c (key names joined by +, no spaces).');
      return { type: 'key', keys: rest };
    }
    case 'W': {
      expectTokens(1, 'W ms');
      const ms = signedInt(tokens[0], 'ms');
      if (ms < 0) throw new GuiActionParseError('W needs a non-negative duration.');
      return { type: 'wait', ms };
    }
    default:
      throw new GuiActionParseError(`Unknown action "${match[1]}". Supported: C, DC, RC, MC, M, D, S, SX, T, K, W.`);
  }
}

function validate(action: unknown, index: number): GuiAction {
  const parsed = GuiActionSchema.safeParse(action);
  if (!parsed.success) throw new GuiActionParseError(parsed.error.issues[0]?.message ?? 'Invalid action.', index);
  return parsed.data as GuiAction;
}

/** Parse a single compact statement such as `C 120 240` or `T "hello"`. */
export function parseGuiActionLine(statement: string): GuiAction {
  return validate(parseStatement(statement.trim()), 0);
}

/**
 * Parse compact statements and/or structured action objects into normalized GUI actions.
 * The total action count is capped after compact expansion (one string may hold many statements).
 */
export function parseGuiActions(input: string | Array<string | GuiAction> | GuiAction, options: { maxActions?: number } = {}): GuiAction[] {
  const limit = options.maxActions ?? GUI_LIMITS.maxActionsPerCall;
  const items = Array.isArray(input) ? input : [input];
  const actions: GuiAction[] = [];
  const push = (action: GuiAction) => {
    if (actions.length >= limit) throw new GuiActionParseError(`The batch exceeds the maximum of ${limit} actions.`, limit);
    actions.push(action);
  };
  for (const item of items) {
    if (typeof item === 'string') {
      for (const statement of splitStatements(item)) {
        try { push(validate(parseStatement(statement), actions.length)); }
        catch (error) {
          if (error instanceof GuiActionParseError && error.actionIndex === undefined) throw new GuiActionParseError(error.message.replace(/^Action \d+: /, ''), actions.length);
          throw error;
        }
      }
    } else {
      push(validate(item, actions.length));
    }
  }
  if (!actions.length) throw new GuiActionParseError('No GUI actions were provided.');
  return actions;
}
