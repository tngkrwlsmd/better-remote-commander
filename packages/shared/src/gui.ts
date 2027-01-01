/**
 * GUI direct-control policy shared by Relay and Agent.
 *
 * Pure functions only (no I/O, no zod): the Relay uses them for scope/limit checks and risk
 * observation, and the Agent uses the same classifiers for its own permission enforcement.
 * Relay-side checks are a boundary, not the only one: the Agent re-validates every request.
 */

export const GUI_TOOL_NAMES = ['gui_observe', 'gui_act', 'gui_run'] as const;
export type GuiToolName = typeof GUI_TOOL_NAMES[number];

export function isGuiTool(name: string): name is GuiToolName {
  return (GUI_TOOL_NAMES as readonly string[]).includes(name);
}

/** Hard bounds for an autonomous GUI loop. Both limits are REQUIRED arguments of gui_run. */
export const GUI_LIMITS = {
  maxSteps: 50,
  maxTimeoutMs: 300_000,
  minTimeoutMs: 1_000,
  maxActionsPerCall: 50,
  maxTextLength: 10_000,
  defaultRepeatLimit: 3,
  maxRepeatLimit: 10,
  maxObservationElements: 500,
  /** Encoded frame bytes kept well below the 512 KiB result frame budget (base64 + JSON). */
  maxFrameBytes: 256 * 1024,
} as const;

export type GuiAccessMode = 'read' | 'full';

/**
 * OAuth / connection-link scope rule for the GUI tools:
 *   read  -> gui_observe only (screen observation is read-only)
 *   full  -> gui_observe, gui_act and gui_run
 */
export function guiAccessForTool(tool: string, access: GuiAccessMode): { allowed: boolean; reason?: string } {
  if (!isGuiTool(tool)) return { allowed: true };
  if (access === 'full') return { allowed: true };
  if (tool === 'gui_observe') return { allowed: true };
  return {
    allowed: false,
    reason: `${tool} needs a connection with write (full) access; this connection is read-only. Use gui_observe to look at the screen.`,
  };
}

/** True when gui_run carries valid, bounded maxSteps and timeoutMs limits. */
export function guiRunLimitsValid(args: unknown): boolean {
  const a = args !== null && typeof args === 'object' && !Array.isArray(args) ? (args as Record<string, unknown>) : {};
  const steps = a.maxSteps;
  const timeout = a.timeoutMs;
  return typeof steps === 'number' && Number.isInteger(steps) && steps >= 1 && steps <= GUI_LIMITS.maxSteps &&
    typeof timeout === 'number' && Number.isInteger(timeout) &&
    timeout >= GUI_LIMITS.minTimeoutMs && timeout <= GUI_LIMITS.maxTimeoutMs;
}

// ---------------------------------------------------------------------------
// Sensitive-action classifier (shortcut / system window / password-like input / deletion)
// ---------------------------------------------------------------------------
export interface GuiFinding {
  sensitive: boolean;
  reasons: string[];
}

const KEY_ALIASES: Record<string, string> = {
  control: 'ctrl', ctl: 'ctrl', super: 'meta', cmd: 'meta', command: 'meta', win: 'meta', windows: 'meta', option: 'alt',
};

function keyParts(combo: string): string[] {
  return combo.toLowerCase().split('+').map((part) => part.trim()).filter(Boolean).map((part) => {
    // Normalize nut.js style names such as Control_L / Alt_R before aliasing.
    const bare = part.replace(/_(?:l|r)$/, '');
    return KEY_ALIASES[bare] ?? KEY_ALIASES[part] ?? bare;
  });
}

/** Classify a key combination such as `alt+f4`, `ctrl+alt+delete`, `meta+l` or a lone Delete. */
export function sensitiveKeyReason(combo: string): string | undefined {
  const parts = keyParts(combo);
  if (!parts.length) return undefined;
  const set = new Set(parts);
  const has = (...names: string[]) => names.some((name) => set.has(name));
  if (set.size === 1 && has('meta')) return 'gui_system_key';
  if (has('alt') && has('f4')) return 'gui_close_window_shortcut';
  if (has('ctrl') && has('alt') && has('del', 'delete')) return 'gui_secure_attention_shortcut';
  if (has('ctrl') && has('shift') && has('esc', 'escape')) return 'gui_task_manager_shortcut';
  if (has('alt') && has('tab', 'esc', 'escape')) return 'gui_system_window_shortcut';
  if (has('meta') && has('l', 'd', 'r', 'e', 'x', 'i', 's', 'q', 'tab', 'space', 'esc', 'escape')) return 'gui_system_window_shortcut';
  if (has('ctrl') && has('esc', 'escape')) return 'gui_system_window_shortcut';
  if (set.size === 1 && has('delete', 'del')) return 'gui_delete_key';
  if (has('shift') && has('delete', 'del')) return 'gui_delete_key';
  return undefined;
}

/** Extra label rules for UIA controls a local reflex is about to click (payment / destructive). */
const REFLEX_LABEL_RULES: Array<[RegExp, string]> = [
  [/\b(?:delete|remove|erase|destroy|format|uninstall|reset|wipe|purchase|buy|pay|checkout|transfer|send\s+money)\b/i, 'gui_destructive_label'],
  [/삭제|제거|초기화|포맷|탈퇴|해지|결제|구매|주문|송금|이체|출금|환불|입금|계좌이체/, 'gui_destructive_label'],
];

const TEXT_RULES: Array<[RegExp, string]> = [
  [/\b(?:password|passwd|passcode|passphrase|secret|api[\s_-]?key|access[\s_-]?token)\b|비밀번호|비번/i, 'gui_secret_input'],
  [/(?:^|[\s;&|"'`])(?:rm|rmdir|unlink|shred)\s+(?:-\S+\s+)*\S+/i, 'gui_delete_command'],
  [/(?:^|[\s;&|"'`])(?:del|erase|rd)\s+\S+/i, 'gui_delete_command'],
  [/\bremove-item\b/i, 'gui_delete_command'],
  [/\b(?:format(?:\.com)?|mkfs(?:\.\w+)?|diskpart|wipefs|fdisk|parted|clear-disk|format-volume)\b/i, 'gui_disk_command'],
  [/\b(?:shutdown|restart-computer|stop-computer|logoff|reboot|poweroff|halt)\b/i, 'gui_power_command'],
  [/\b(?:sudo|doas|runas|takeown|icacls|reg\s+delete|net\s+user|userdel|passwd)\b/i, 'gui_privileged_command'],
];

function classifyText(text: string, reasons: Set<string>): void {
  const s = text.slice(0, 16_384);
  for (const [pattern, reason] of TEXT_RULES) if (pattern.test(s)) reasons.add(reason);
}

function classifyCompact(line: string, reasons: Set<string>): void {
  const s = line.trim();
  if (!s) return;
  const m = /^([A-Za-z]+)\b\s*(.*)$/.exec(s);
  if (!m) return;
  const op = m[1].toUpperCase();
  const rest = m[2];
  if (op === 'K') {
    const reason = sensitiveKeyReason(rest.trim());
    if (reason) reasons.add(reason);
  } else if (op === 'T') {
    let text = rest.trim();
    if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'"))) text = text.slice(1, -1);
    classifyText(text, reasons);
  }
}

const ACTION_TYPES = new Set(['click', 'double_click', 'move', 'drag', 'scroll', 'type', 'key', 'wait', 'list_windows', 'focus_window', 'close_window', 'click_control', 'disarm']);

function obj(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

/** Classify one structured or compact GUI action. */
export function classifyGuiAction(action: unknown): GuiFinding {
  const reasons = new Set<string>();
  if (typeof action === 'string') {
    classifyCompact(action, reasons);
  } else {
    const a = obj(action);
    if (a.sensitive === true) reasons.add('gui_flagged_sensitive');
    if (typeof a.field === 'string' && /(?:password|passwd|secret|otp|pin)/i.test(a.field)) reasons.add('gui_password_field');
    if (a.type === 'key') {
      const keys = typeof a.keys === 'string' ? a.keys : typeof a.text === 'string' ? a.text : '';
      const reason = sensitiveKeyReason(keys);
      if (reason) reasons.add(reason);
    } else if (a.type === 'type' && typeof a.text === 'string') {
      classifyText(a.text, reasons);
    } else if (a.type === 'click_control' && typeof a.name === 'string') {
      // Destructive/payment control labels keep the same owner-confirmation gate as CLICK_UIA.
      const label = a.name.slice(0, 512);
      classifyText(label, reasons);
      for (const [pattern, reason] of REFLEX_LABEL_RULES) if (pattern.test(label)) reasons.add(reason);
    }
  }
  return { sensitive: reasons.size > 0, reasons: [...reasons].sort() };
}

/**
 * Scan a gui_act/gui_run argument object (or a bare action / action array) for sensitive content.
 * Reasons contain only categories, never the scanned text.
 */
export function scanGuiSensitivity(input: unknown): GuiFinding {
  const reasons = new Set<string>();
  const visit = (value: unknown, depth: number): void => {
    if (depth > 4 || value === null || value === undefined) return;
    if (typeof value === 'string') {
      classifyCompact(value, reasons);
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value.slice(0, 100)) visit(item, depth + 1);
      return;
    }
    if (typeof value !== 'object') return;
    const o = value as Record<string, unknown>;
    if (typeof o.type === 'string' && ACTION_TYPES.has(o.type)) {
      for (const reason of classifyGuiAction(o).reasons) reasons.add(reason);
    }
    if (typeof o.goal === 'string') classifyText(o.goal, reasons);
    if (o.sensitive === true) reasons.add('gui_flagged_sensitive');
    if (typeof o.field === 'string' && /(?:password|passwd|secret|otp|pin)/i.test(o.field)) reasons.add('gui_password_field');
    if (o.actions !== undefined) visit(o.actions, depth + 1);
    if (o.action !== undefined) visit(o.action, depth + 1);
  };
  visit(input, 0);
  return { sensitive: reasons.size > 0, reasons: [...reasons].sort() };
}

// ---------------------------------------------------------------------------
// Local reflex label classifier (CLICK_UIA control names)
// ---------------------------------------------------------------------------

/**
 * Classify a control label (UIA name / button text) that a local reflex would click.
 * Combines the existing text rules of `scanGuiSensitivity` with reflex-only destructive/payment
 * label rules. Reasons contain categories only, never the scanned label.
 */
export function scanGuiReflexLabel(label: string): GuiFinding {
  const reasons = new Set<string>();
  if (typeof label === 'string' && label.trim()) {
    classifyText(label.slice(0, 512), reasons);
    for (const [pattern, reason] of REFLEX_LABEL_RULES) if (pattern.test(label.slice(0, 512))) reasons.add(reason);
  }
  return { sensitive: reasons.size > 0, reasons: [...reasons].sort() };
}
