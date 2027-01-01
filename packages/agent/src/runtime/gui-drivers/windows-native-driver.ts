/**
 * Native Windows GUI driver: spawns the bundled Rust helper (`brc-gui-helper.exe`, static CRT)
 * and speaks its length-prefixed stdio protocol.
 *
 *   request  `[u32 LE len][UTF-8 JSON]`
 *   response `[u32 LE len][UTF-8 JSON header][u8 hasPayload][payload bytes]`
 *
 * Capabilities: DXGI Desktop Duplication capture with GDI BitBlt fallback, WIC JPEG encoding,
 * SendInput scan-code keys / Unicode typing / mouse / wheel, release_all sweep and a lightweight
 * UIA foreground + focused-element `IsPassword` probe. No npm dependency, no network access.
 *
 * Process lifetime: the helper starts lazily on the first call, is restarted after a crash, and is
 * killed on timeout (the next release_all call starts a fresh helper whose sweep clears held keys).
 */
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AgentError } from '../errors.js';
import { getCallPrivacyGuard, type CallPrivacyGuard } from '../../context.js';
import { setObservationPrivacy } from '../../transport/gui-redaction.js';
import type { GuiAction } from '../gui-actions.js';
import { fitFrameToBudget, frameBudgetBytes, type FrameOutput } from './gui-image.js';
import type {
  GuiActionOutcome, GuiBackend, GuiCapabilities, GuiColorMatch, GuiColorQuery, GuiColorResult, GuiExecuteOptions, GuiFrameImage,
  GuiInterruptState, GuiObservation, GuiObservationMode, GuiObserveRequest, GuiOverlayState, GuiProbeResult, GuiRect, GuiUiaControl,
  GuiUiaListQuery, GuiUiaListResult, GuiUiaMatch, GuiUiaQuery, GuiUiaResult, GuiWindowCloseResult, GuiWindowFocusResult, GuiWindowInfo,
} from './types.js';

export const WINDOWS_NATIVE_DRIVER_ID = 'windows-native';
export const GUI_HELPER_VERSION_PREFIX = 'brc-gui-helper ';
const MAX_HEADER_BYTES = 1024 * 1024;
const MAX_PAYLOAD_BYTES = 16 * 1024 * 1024;

const DEFAULT_TIMEOUTS: Record<string, number> = {
  status: 3000,
  probe: 3000,
  capture: 8000,
  action: 20_000,
  release_all: 4000,
  options: 2000,
  interrupt_arm: 5000,
  interrupt_disarm: 4000,
  interrupt_status: 3000,
  find_color: 4000,
  uia_find: 4000,
  uia_list: 4000,
  list_windows: 4000,
  focus_window: 5000,
  close_window: 4000,
};

/**
 * Hard client-side bounds for the foreground UIA scan (mirrors the helper caps). The redaction
 * scan covers a full real browser page (GitHub release pages had 65-71 controls), so the
 * ceiling is high enough that ordinary pages are fully verified; a page above it still gets
 * every scanned control boxed and returns frame metadata with a clear `uia_truncated` note
 * instead of turning into PRIVACY_BLOCKED.
 */
export const GUI_UIA_LIST_LIMITS = {
  maxControls: 512,
  maxNameChars: 80,
} as const;

/** Maximum foreground controls included in the compact `uiaControls` observation summary. */
export const GUI_UIA_SUMMARY_MAX = 80;

/** How long the privacy scan UIA list is reused for the observation summary (one helper call). */
const UIA_SCAN_CACHE_MS = 1500;

interface PrivacyScanResult {
  rects: GuiRect[];
  /** True only when every control was classified and the full foreground tree was scanned. */
  complete: boolean;
  /** Privacy worker unavailable, password bounds missing or the UIA scan itself failed. */
  hardFailure: boolean;
  /** The UIA scan hit the control cap (some controls were not seen). */
  truncated: boolean;
  total?: number;
  scanned: number;
  reasons: string[];
  list?: GuiUiaListResult;
}

export interface HelperResponse {
  header: Record<string, unknown>;
  payload?: Buffer;
}

export interface WindowsNativeDriverOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  /** Explicit helper path (or a .mjs fake helper for tests). Overrides path discovery. */
  helperPath?: string;
  now?: () => number;
  fitFrame?: (input: { data: string; mimeType: string; width?: number; height?: number }) => Promise<FrameOutput>;
  /** Called after a helper crash/timeout so tests can observe restarts. */
  onRestart?: (reason: string) => void;
  /** Per-command request timeouts in ms (tests shorten these). */
  timeouts?: Partial<Record<string, number>>;
  /**
   * Persistent AI cursor + floating control bar + cursor glide while acting (`showCursor` request
   * option). Defaults to ON so anyone watching the screen always sees the AI cursor and the
   * `[일시정지] [중단]` bar; `BRC_GUI_SHOW_CURSOR=0` (or `showCursor: false`) turns every visual
   * overlay and glide off for benchmark mode (instant pointer jumps, max speed, zero overlay work).
   */
  showCursor?: boolean;
  /** Cursor glide duration in ms when showCursor is on (default 150, clamped 0-1000). */
  glideMs?: number;
}

function messageOf(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 500);
}

/** Candidate helper locations in priority order. */
export function helperCandidates(env: NodeJS.ProcessEnv = process.env): string[] {
  const list: string[] = [];
  const override = (env.BRC_GUI_HELPER_PATH ?? '').trim();
  if (override) list.push(override);
  try {
    // dist/runtime/gui-drivers/windows-native-driver.js -> dist/native/win32-x64/brc-gui-helper.exe
    list.push(fileURLToPath(new URL('../../native/win32-x64/brc-gui-helper.exe', import.meta.url)));
  } catch { /* not resolvable as URL (unusual bundling) */ }
  list.push(path.resolve(process.cwd(), 'native', 'win-gui', 'target', 'release', 'brc-gui-helper.exe'));
  list.push(path.resolve(process.cwd(), 'native', 'win-gui', 'target', 'x86_64-pc-windows-msvc', 'release', 'brc-gui-helper.exe'));
  return [...new Set(list)];
}

/** Resolve the helper path: explicit override first, otherwise the first existing candidate. */
export function resolveHelperPath(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const override = (env.BRC_GUI_HELPER_PATH ?? '').trim();
  if (override) return override;
  return helperCandidates(env).find((candidate) => existsSync(candidate));
}

/** True when a helper binary (or a test fixture script via BRC_GUI_HELPER_PATH) is present. */
export function helperAvailable(env: NodeJS.ProcessEnv = process.env): boolean {
  const resolved = resolveHelperPath(env);
  return !!resolved && existsSync(resolved);
}

function errorFromHeader(header: Record<string, unknown>, fallback = 'GUI_HELPER_FAILED'): AgentError {
  const err = header.error as { code?: unknown; message?: unknown } | undefined;
  const code = typeof err?.code === 'string' && err.code ? err.code : fallback;
  const message = typeof err?.message === 'string' && err.message ? err.message : 'The GUI helper reported an error.';
  return new AgentError(code, message);
}

function finiteNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

export class WindowsNativeDriver implements GuiBackend {
  readonly id = WINDOWS_NATIVE_DRIVER_ID;
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly explicitHelperPath?: string;
  private readonly now: () => number;
  private readonly fitFrame?: WindowsNativeDriverOptions['fitFrame'];
  private readonly onRestart?: (reason: string) => void;
  private readonly timeouts: Record<string, number>;
  private readonly showCursor: boolean;
  private readonly glideMs?: number;
  private lastScreen?: { width: number; height: number };
  private lastUiaScan?: { at: number; windowId?: string; result: GuiUiaListResult };

  private child?: ChildProcessWithoutNullStreams;
  private pending?: { resolve: (value: HelperResponse) => void; reject: (error: Error) => void; timer: NodeJS.Timeout; command: string };
  private rx: Buffer = Buffer.alloc(0);
  private stderrTail = '';
  private everStarted = false;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(options: WindowsNativeDriverOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.explicitHelperPath = options.helperPath;
    this.now = options.now ?? Date.now;
    this.fitFrame = options.fitFrame;
    this.onRestart = options.onRestart;
    // Visible AI cursor + control bar are the default; only an explicit 0/false/off/no disables them.
    const rawShowCursor = (this.env.BRC_GUI_SHOW_CURSOR ?? '').trim();
    const envShowCursor = rawShowCursor === '' ? true : /^(?:1|true|on|yes)$/i.test(rawShowCursor);
    this.showCursor = options.showCursor ?? envShowCursor;
    const rawGlide = options.glideMs ?? Number.parseInt(this.env.BRC_GUI_CURSOR_GLIDE_MS ?? '', 10);
    this.glideMs = Number.isFinite(rawGlide) && rawGlide >= 0 ? Math.min(1000, Math.round(rawGlide)) : undefined;
    const mergedTimeouts: Record<string, number> = { ...DEFAULT_TIMEOUTS };
    for (const [key, value] of Object.entries(options.timeouts ?? {})) {
      if (typeof value === 'number' && Number.isFinite(value) && value > 0) mergedTimeouts[key] = value;
    }
    this.timeouts = mergedTimeouts;
  }

  private helperPath(): string | undefined {
    if (this.explicitHelperPath) return this.explicitHelperPath;
    return resolveHelperPath(this.env);
  }

  private ensureChild(): ChildProcessWithoutNullStreams {
    if (this.child && this.child.exitCode === null && !this.child.killed) return this.child;
    const helperPath = this.helperPath();
    if (!helperPath) {
      throw new AgentError('GUI_UNSUPPORTED', 'The native Windows GUI helper (brc-gui-helper.exe) was not found. Install an agent build that bundles it or set BRC_GUI_HELPER_PATH.');
    }
    if (!existsSync(helperPath)) {
      throw new AgentError('GUI_UNSUPPORTED', `The native Windows GUI helper was not found at ${helperPath}.`);
    }
    // Test fixtures (and dev wrappers) are JavaScript scripts run through the bundled node runtime.
    const isScript = /\.(?:m?js|cjs)$/i.test(helperPath);
    const command = isScript ? process.execPath : helperPath;
    const args = isScript ? [helperPath] : [];
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(command, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, env: this.env });
    } catch (error) {
      throw new AgentError('GUI_HELPER_UNAVAILABLE', `Could not start the GUI helper: ${messageOf(error)}`);
    }
    this.child = child;
    this.rx = Buffer.alloc(0);
    this.stderrTail = '';
    this.everStarted = true;
    child.stdout.on('data', (chunk: Buffer) => this.onStdout(chunk));
    child.stderr.on('data', (chunk: Buffer) => {
      this.stderrTail = (this.stderrTail + chunk.toString('utf8')).slice(-2000);
    });
    child.stdin.on('error', () => { /* EPIPE after a helper crash is surfaced by the pending request */ });
    child.on('error', (error) => this.onChildGone(child, `GUI helper process error: ${messageOf(error)}`));
    child.on('exit', (code, signal) => {
      const tail = this.stderrTail.trim().slice(0, 300);
      this.onChildGone(child, `GUI helper exited (code ${code ?? 'null'}, signal ${signal ?? 'null'})${tail ? `: ${tail}` : ''}`);
    });
    return child;
  }

  private onChildGone(child: ChildProcessWithoutNullStreams, reason: string): void {
    if (this.child !== child) return;
    this.child = undefined;
    this.rx = Buffer.alloc(0);
    const pending = this.pending;
    if (pending) {
      this.pending = undefined;
      clearTimeout(pending.timer);
      this.onRestart?.(reason);
      pending.reject(new AgentError('GUI_HELPER_CRASHED', reason));
    }
  }

  private killChild(reason: string): void {
    const child = this.child;
    this.child = undefined;
    this.rx = Buffer.alloc(0);
    const pending = this.pending;
    if (pending) {
      this.pending = undefined;
      clearTimeout(pending.timer);
      this.onRestart?.(reason);
      pending.reject(new AgentError(reason.includes('timed out') ? 'GUI_HELPER_TIMEOUT' : 'GUI_HELPER_CRASHED', reason));
    }
    try { child?.kill(); } catch { /* already gone */ }
  }

  private onStdout(chunk: Buffer): void {
    this.rx = this.rx.length ? Buffer.concat([this.rx, chunk]) : chunk;
    this.drainFrames();
  }

  private protocolError(message: string): void {
    this.killChild(`GUI helper protocol error: ${message}`);
  }

  private drainFrames(): void {
    for (;;) {
      if (this.rx.length < 4) return;
      const headerLen = this.rx.readUInt32LE(0);
      if (headerLen === 0 || headerLen > MAX_HEADER_BYTES) return this.protocolError('invalid header length');
      if (this.rx.length < 4 + headerLen) return;
      let header: Record<string, unknown>;
      try {
        const parsed = JSON.parse(this.rx.subarray(4, 4 + headerLen).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return this.protocolError('header is not an object');
        header = parsed as Record<string, unknown>;
      } catch {
        return this.protocolError('header is not valid JSON');
      }
      let offset = 4 + headerLen;
      if (this.rx.length < offset + 1) return;
      const hasPayload = this.rx[offset] === 1;
      offset += 1;
      let payload: Buffer | undefined;
      if (hasPayload) {
        const payloadBytes = Number(header.payloadBytes);
        if (!Number.isInteger(payloadBytes) || payloadBytes < 0 || payloadBytes > MAX_PAYLOAD_BYTES) {
          return this.protocolError('invalid payload length');
        }
        if (this.rx.length < offset + payloadBytes) return;
        payload = Buffer.from(this.rx.subarray(offset, offset + payloadBytes));
        offset += payloadBytes;
      }
      this.rx = offset >= this.rx.length ? Buffer.alloc(0) : Buffer.from(this.rx.subarray(offset));
      const pending = this.pending;
      if (!pending) continue; // stray frame from a previously timed-out request
      this.pending = undefined;
      clearTimeout(pending.timer);
      pending.resolve({ header, payload });
    }
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task, task);
    this.queue = run.then(() => undefined, () => undefined);
    return run;
  }

  private request(message: Record<string, unknown>, timeoutMs?: number): Promise<HelperResponse> {
    return this.enqueue(() => this.sendRequest(message, timeoutMs));
  }

  private sendRequest(message: Record<string, unknown>, timeoutMs?: number): Promise<HelperResponse> {
    let child: ChildProcessWithoutNullStreams;
    try {
      child = this.ensureChild();
    } catch (error) {
      return Promise.reject(error);
    }
    const command = String(message.cmd ?? '');
    const timeout = timeoutMs ?? this.timeouts[command] ?? 5000;
    const body = Buffer.from(JSON.stringify(message), 'utf8');
    const prefix = Buffer.alloc(4);
    prefix.writeUInt32LE(body.length, 0);
    return new Promise<HelperResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending?.timer !== timer) return;
        this.pending = undefined;
        this.onRestart?.(`GUI helper timed out while handling ${command}`);
        this.killChild(`GUI helper timed out after ${timeout} ms while handling ${command}`);
        reject(new AgentError('GUI_HELPER_TIMEOUT', `The GUI helper did not answer '${command}' within ${timeout} ms; the helper was restarted.`));
      }, timeout);
      this.pending = { resolve, reject, timer, command };
      try {
        child.stdin.write(Buffer.concat([prefix, body]));
      } catch (error) {
        this.pending = undefined;
        clearTimeout(timer);
        this.killChild(`GUI helper request could not be sent: ${messageOf(error)}`);
        reject(new AgentError('GUI_HELPER_CRASHED', `Could not send the request to the GUI helper: ${messageOf(error)}`));
      }
    });
  }

  async capabilities(): Promise<GuiCapabilities> {
    const base = { driver: this.id, platform: this.platform, display: true, tree: true, image: true, input: true, permissions: 'granted' as const };
    if (this.platform !== 'win32') {
      return {
        ...base, display: false, tree: false, image: false, input: false, permissions: 'unknown', status: 'unsupported',
        reason: 'The native Windows GUI helper (windows-native) runs only on Windows.',
        userAction: 'Use the computer-use-mcp compatibility driver on this platform (BRC_GUI_BACKEND=computer-use-mcp).',
      };
    }
    const helperPath = this.helperPath();
    if (!helperPath || !existsSync(helperPath)) {
      return {
        ...base, tree: false, image: false, input: false, permissions: 'unknown', status: 'unsupported',
        reason: helperPath
          ? `The native Windows GUI helper was not found at ${helperPath}.`
          : 'The native Windows GUI helper (brc-gui-helper.exe) is not bundled in this agent build.',
        userAction: 'Install an agent build that includes dist/native/win32-x64/brc-gui-helper.exe, or set BRC_GUI_HELPER_PATH to the helper binary.',
      };
    }
    let response: HelperResponse;
    try {
      response = await this.request({ cmd: 'status' });
    } catch (error) {
      return {
        ...base, tree: false, image: false, input: false, permissions: 'unknown', status: 'unsupported',
        reason: `The native Windows GUI helper could not start: ${messageOf(error)}`,
        userAction: 'Check that the helper binary matches this agent build (brc-gui-helper.exe --version) and that antivirus/policy is not blocking it.',
      };
    }
    const header = response.header;
    if (header.ok !== true) {
      const err = errorFromHeader(header, 'GUI_HELPER_FAILED');
      return { ...base, tree: false, image: false, input: false, permissions: 'unknown', status: 'needs-user', reason: err.message, userAction: 'Complete the helper requirement on this device and retry.' };
    }
    const session = (header.session ?? {}) as Record<string, unknown>;
    const interactive = session.interactive === true && session.desktopAccessible === true;
    if (!interactive) {
      const reason = typeof session.reason === 'string' && session.reason
        ? session.reason
        : `The helper session is not the interactive console session (session ${String(session.sessionId ?? '?')}, active ${String(session.activeConsoleSessionId ?? '?')}).`;
      return {
        ...base, status: 'needs-user', permissions: 'needed', reason,
        userAction: 'Run the BRC agent in the logged-in user session (not as a Windows service in session 0) and unlock the desktop.',
      };
    }
    const screen = (header.screen ?? {}) as Record<string, unknown>;
    const scale = finiteNumber(screen.scale);
    const notes = [
      `Native Windows helper ${String(header.version ?? '?')} (protocol ${String(header.protocol ?? '?')}): DXGI Desktop Duplication with GDI fallback, WIC JPEG, SendInput scan-code input and a UIA IsPassword probe (no full accessibility tree).`,
    ];
    if (scale !== undefined && scale !== 1) notes.push(`Display scale is ${scale}x (per-monitor DPI aware).`);
    return { ...base, status: 'ready', permissions: 'granted', notes };
  }

  /** Map a helper `probe` response to the GuiProbeResult contract. */
  private probeFromHeader(header: Record<string, unknown>): GuiProbeResult {
    const rect = header.windowRect as Record<string, unknown> | undefined;
    const screen = header.screen as Record<string, unknown> | undefined;
    const cursor = header.cursor as Record<string, unknown> | undefined;
    const probe: GuiProbeResult = {
      isPassword: header.isPassword === true,
      isPasswordKnown: header.isPasswordKnown === true,
      capturedAt: this.now(),
    };
    if (typeof header.frameId === 'string' && header.frameId) probe.frameId = header.frameId;
    if (typeof header.screenHash === 'string' && header.screenHash) probe.screenHash = header.screenHash;
    if (header.windowId !== undefined && header.windowId !== null) probe.windowId = String(header.windowId);
    if (typeof header.windowTitle === 'string') probe.windowTitle = header.windowTitle;
    if (rect && finiteNumber(rect.width) !== undefined && finiteNumber(rect.height) !== undefined) {
      probe.windowRect = { x: Number(rect.x ?? 0), y: Number(rect.y ?? 0), width: Number(rect.width), height: Number(rect.height) } as GuiRect;
    }
    if (finiteNumber(header.pid) !== undefined) probe.pid = Number(header.pid);
    if (screen && finiteNumber(screen.width) !== undefined && finiteNumber(screen.height) !== undefined) {
      probe.screen = { width: Number(screen.width), height: Number(screen.height), ...(finiteNumber(screen.scale) !== undefined ? { scale: Number(screen.scale) } : {}) };
    }
    if (cursor && finiteNumber(cursor.x) !== undefined && finiteNumber(cursor.y) !== undefined) {
      probe.cursor = { x: Number(cursor.x), y: Number(cursor.y) };
    }
    if (typeof header.changed === 'boolean') probe.changed = header.changed;
    if (finiteNumber(header.ms) !== undefined) probe.ms = Number(header.ms);
    return probe;
  }

  async probe(): Promise<GuiProbeResult> {
    const response = await this.request({ cmd: 'probe' });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_PROBE_FAILED');
    return this.probeFromHeader(header);
  }

  private async fit(input: { data: string; mimeType: string; width?: number; height?: number }): Promise<FrameOutput> {
    if (this.fitFrame) return this.fitFrame(input);
    return fitFrameToBudget(input, { env: this.env });
  }

  /**
   * Privacy Mode (ARC-style box redaction): scan foreground UIA controls with bounds, ask the
   * local PII guard which labels (and every IsPassword control) are sensitive, and return the
   * screen rectangles the helper must paint solid opaque black before encoding.
   *
   * The scan ceiling is 512 controls so ordinary web pages are verified completely. Above the
   * cap the scan is `truncated` (not a hard failure): every scanned control is still classified
   * and boxed, the screenshot is withheld, and metadata is returned with an `uia_truncated`
   * note. `hardFailure` stays reserved for a privacy worker that cannot classify labels or
   * password bounds that cannot be applied (those still fail closed as PRIVACY_BLOCKED).
   */
  private async collectPrivacyRedaction(guard: CallPrivacyGuard): Promise<PrivacyScanResult> {
    const maxControls = GUI_UIA_LIST_LIMITS.maxControls;
    try {
      const list = await this.uiaList({ includeBounds: true, maxControls });
      this.lastUiaScan = { at: this.now(), ...(list.windowId !== undefined ? { windowId: list.windowId } : {}), result: list };
      if (list.windowMatched === false) {
        return { rects: [], complete: false, hardFailure: true, truncated: false, scanned: 0, reasons: ['window_mismatch'], list };
      }
      const truncated = list.truncated === true;
      const total = typeof list.total === 'number' ? list.total : undefined;
      const controls = list.controls ?? [];
      const reasons: string[] = [];
      if (truncated) reasons.push(`uia_truncated: ${total ?? controls.length}>${maxControls}`);
      const rects: GuiRect[] = [];
      let hardFailure = false;
      const memo = new Map<string, boolean | null>();
      const fail = (reason: string) => {
        hardFailure = true;
        if (!reasons.includes(reason)) reasons.push(reason);
      };
      for (const control of controls) {
        const bounds = control.bounds;
        if (control.isPassword) {
          if (bounds) rects.push(bounds);
          else fail('password_bounds_unavailable');
          continue;
        }
        const key = `${control.controlType}\u0000${control.name}`;
        let sensitive = memo.get(key);
        if (sensitive === undefined) {
          sensitive = await guard.analyzeControl(control.name, control.controlType);
          memo.set(key, sensitive);
        }
        if (sensitive === null) { fail('privacy_worker_unavailable'); continue; }
        if (sensitive) {
          if (bounds) rects.push(bounds);
          else fail('control_bounds_unavailable');
        }
      }
      const complete = !truncated && !hardFailure;
      return {
        rects, complete, hardFailure, truncated,
        ...(total !== undefined ? { total } : {}),
        scanned: controls.length, reasons, list,
      };
    } catch (error) {
      return { rects: [], complete: false, hardFailure: true, truncated: false, scanned: 0, reasons: [`uia_scan_failed: ${messageOf(error).slice(0, 120)}`] };
    }
  }

  /** True when every requested redaction box (clamped to the frame) is present in the helper's applied list. */
  private redactionRectsApplied(requested: GuiRect[], applied: unknown, width: number, height: number): boolean {
    if (!Array.isArray(applied)) return false;
    const appliedKeys = new Set<string>();
    for (const raw of applied) {
      if (!raw || typeof raw !== 'object') continue;
      const r = raw as Record<string, unknown>;
      const x = finiteNumber(r.x); const y = finiteNumber(r.y); const w = finiteNumber(r.width); const h = finiteNumber(r.height);
      if (x === undefined || y === undefined || w === undefined || h === undefined) continue;
      appliedKeys.add(`${x},${y},${w},${h}`);
    }
    for (const rect of requested) {
      const left = Math.max(0, Math.min(width, Math.round(rect.x)));
      const top = Math.max(0, Math.min(height, Math.round(rect.y)));
      const right = Math.max(0, Math.min(width, Math.round(rect.x + rect.width)));
      const bottom = Math.max(0, Math.min(height, Math.round(rect.y + rect.height)));
      if (right <= left || bottom <= top) continue; // fully off-screen boxes clamp away
      if (!appliedKeys.has(`${left},${top},${right - left},${bottom - top}`)) return false;
    }
    return true;
  }

  async observe(request: GuiObserveRequest = {}): Promise<GuiObservation> {
    const requestedMode: GuiObservationMode = request.mode ?? 'hybrid';
    const includeImage = request.includeImage !== false;
    const privacyGuard = getCallPrivacyGuard();
    const privacy = privacyGuard ? await this.collectPrivacyRedaction(privacyGuard) : undefined;
    const response = await this.request({
      cmd: 'capture', format: 'jpeg', quality: 75, includeImage,
      ...(privacy ? {
        redactRects: privacy.rects.map((r) => ({ x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) })),
        redactPasswords: true,
      } : {}),
    });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_CAPTURE_FAILED');
    const width = Number(header.width);
    const height = Number(header.height);
    if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
      throw new AgentError('GUI_CAPTURE_FAILED', 'The GUI helper returned an invalid frame size.');
    }
    const screenMeta = (header.screen ?? {}) as Record<string, unknown>;
    const scale = finiteNumber(screenMeta.scale);
    const cursorMeta = (header.cursor ?? {}) as Record<string, unknown>;
    const screenHash = typeof header.screenHash === 'string' ? header.screenHash : '';
    const frameId = typeof header.frameId === 'string' ? header.frameId : '';
    if (!screenHash || !frameId) throw new AgentError('GUI_CAPTURE_FAILED', 'The GUI helper returned no frame hash.');
    const notes: string[] = [];
    const effectiveMode: GuiObservationMode = requestedMode === 'tree' ? 'image' : requestedMode;
    if (requestedMode === 'tree') notes.push('windows-native exposes only a lightweight UIA probe (no accessibility tree); tree mode fell back to an image observation.');
    if (header.source === 'gdi') notes.push('Captured with the GDI BitBlt fallback (DXGI Desktop Duplication was unavailable).');
    if (header.isPassword === true) notes.push('The focused element is a password field (UIA IsPassword); typing is blocked unless the owner allowed sensitive GUI actions.');
    const observation: GuiObservation = {
      frameId, screenHash, mode: effectiveMode, requestedMode, driver: this.id, platform: this.platform,
      windowId: header.windowId !== undefined && header.windowId !== null ? String(header.windowId) : undefined,
      windowTitle: typeof header.windowTitle === 'string' ? header.windowTitle : undefined,
      screen: { width, height, ...(scale !== undefined ? { scale } : {}) },
      ...(finiteNumber(cursorMeta.x) !== undefined && finiteNumber(cursorMeta.y) !== undefined
        ? { cursor: { x: Number(cursorMeta.x), y: Number(cursorMeta.y) } } : {}),
      capturedAt: this.now(),
      timing: {
        ...(finiteNumber(header.captureMs) !== undefined ? { helperCaptureMs: Number(header.captureMs) } : {}),
        ...(finiteNumber(header.encodeMs) !== undefined ? { helperEncodeMs: Number(header.encodeMs) } : {}),
        ...(finiteNumber(header.totalMs) !== undefined ? { helperTotalMs: Number(header.totalMs) } : {}),
      },
    };
    if (includeImage && response.payload && response.payload.length) {
      const mimeType = typeof header.mimeType === 'string' && header.mimeType ? header.mimeType : 'image/jpeg';
      const data = response.payload.toString('base64');
      const budget = frameBudgetBytes(this.env);
      if (response.payload.length <= budget) {
        const image: GuiFrameImage = { data, mimeType, width, height, encodedBytes: response.payload.length };
        observation.image = image;
        observation.imageMeta = { width, height, encodedBytes: response.payload.length, mimeType, delivery: 'full' };
      } else {
        const fitted = await this.fit({ data, mimeType, width, height });
        if (fitted.data) {
          const image: GuiFrameImage = {
            data: fitted.data, mimeType: fitted.mimeType,
            width: fitted.width ?? width, height: fitted.height ?? height, encodedBytes: fitted.encodedBytes,
          };
          observation.image = image;
          observation.imageMeta = { width: image.width, height: image.height, encodedBytes: fitted.encodedBytes, mimeType: fitted.mimeType, delivery: 'full' };
          notes.push('The helper frame exceeded the image budget and was shrunk and re-encoded to stay under the 256 KiB frame budget (512 KiB result frame limit).');
        } else {
          observation.imageMeta = { width, height, encodedBytes: fitted.encodedBytes, mimeType, omitted: fitted.omitted ?? 'frame_budget' };
          notes.push('The screenshot could not be brought under the frame budget and was omitted; only frame metadata is returned.');
        }
      }
    }
    if (privacy) {
      const redaction = header.redaction && typeof header.redaction === 'object' ? header.redaction as Record<string, unknown> : undefined;
      const applied = header.redacted === true && redaction?.applied === true
        && this.redactionRectsApplied(privacy.rects, redaction.rects, width, height);
      const passwordScanOk = redaction?.passwordScan === undefined || redaction.passwordScan === true;
      if (privacy.complete && applied && passwordScanOk) {
        // The image (if any) was encoded from a framebuffer with every sensitive box painted black
        // BEFORE hashing/JPEG encoding; the transport may now let this with a trusted attestation.
        setObservationPrivacy(observation, { trustedGui: true, imageRedacted: true });
      } else if (privacy.truncated && !privacy.hardFailure) {
        // Over the scan cap: all collected boxes were applied, but the image is withheld because
        // controls beyond the cap could not be classified. Frame metadata and the verified text
        // result still return cleanly (trusted text without an image, no PRIVACY_BLOCKED).
        const reason = privacy.reasons.find((r) => r.startsWith('uia_truncated'))
          ?? `uia_truncated: ${privacy.total ?? '?'}>${GUI_UIA_LIST_LIMITS.maxControls}`;
        if (observation.image) {
          delete observation.image;
          observation.imageMeta = {
            width, height, encodedBytes: response.payload?.length ?? 0,
            mimeType: typeof header.mimeType === 'string' && header.mimeType ? header.mimeType : 'image/jpeg',
            omitted: 'privacy_unverified', delivery: 'full',
          };
        }
        notes.push(`Privacy Mode: ${reason}; all ${privacy.scanned} scanned controls were classified and ${privacy.rects.length} redaction box(es) applied, but the screenshot is withheld because the full control set could not be verified.`);
        setObservationPrivacy(observation, { trustedGui: true, imageRedacted: false });
      } else {
        const reasonList = [...privacy.reasons];
        if (!applied) reasonList.push('redaction_not_applied');
        if (!passwordScanOk && !reasonList.includes('password_bounds_unavailable')) reasonList.push('password_bounds_unavailable');
        const detail = reasonList.length ? ` (${reasonList.join('; ')})` : '';
        notes.push(`Privacy Mode redaction could not be fully verified${detail}; the image is withheld by privacy protection.`);
      }
    }
    this.lastScreen = { width, height };
    if (notes.length) observation.notes = notes;
    return observation;
  }

  async execute(actions: GuiAction[], options: GuiExecuteOptions = {}): Promise<GuiActionOutcome[]> {
    const outcomes: GuiActionOutcome[] = [];
    let index = 0;
    while (index < actions.length) {
      const action = actions[index];
      if (action.type === 'wait') {
        const started = this.now();
        await new Promise<void>((resolve) => setTimeout(resolve, action.ms));
        outcomes.push({ index, action, ok: true, ms: Math.max(0, this.now() - started) });
        index++;
        continue;
      }
      const batch: Array<{ index: number; action: GuiAction }> = [];
      while (index < actions.length && actions[index].type !== 'wait' && batch.length < 32) {
        batch.push({ index, action: actions[index] });
        index++;
      }
      let response: HelperResponse;
      try {
        const actionRequest: Record<string, unknown> = {
          cmd: 'action',
          actions: batch.map((item) => item.action),
          showCursor: this.showCursor,
          ...(this.glideMs !== undefined ? { glideMs: this.glideMs } : {}),
          ...(options.keepArmed !== undefined ? { keepArmed: options.keepArmed } : {}),
          ...(options.leaseMs !== undefined ? { leaseMs: options.leaseMs } : {}),
        };
        response = await this.request(actionRequest);
      } catch (error) {
        // A timeout or crash may have left keys/buttons held in the session: a fresh helper sweeps them.
        await this.releaseAllInputs().catch(() => undefined);
        throw error;
      }
      const header = response.header;
      if (header.ok !== true) {
        // GUI_USER_INTERRUPTED / GUI_PAUSED land here too: release held inputs once and stop
        // without replaying the batch — the local user took over (or paused) from the bar.
        await this.releaseAllInputs().catch(() => undefined);
        throw errorFromHeader(header, 'GUI_ACTION_FAILED');
      }
      const helperOutcomes = Array.isArray(header.outcomes) ? header.outcomes as Array<Record<string, unknown>> : [];
      batch.forEach((item, position) => {
        const helperOutcome = helperOutcomes[position] ?? {};
        const ok = helperOutcome.ok === true;
        const ms = finiteNumber(helperOutcome.ms) ?? 0;
        outcomes.push({
          index: item.index, action: item.action, ok, ms,
          ...(ok ? {} : { error: typeof helperOutcome.error === 'string' ? helperOutcome.error.slice(0, 600) : 'GUI_ACTION_FAILED' }),
        });
      });
    }
    return outcomes;
  }

  async releaseAllInputs(): Promise<void> {
    if (!this.everStarted && !this.child) return; // nothing was ever pressed by this driver instance
    try {
      await this.request({ cmd: 'release_all' }, this.timeouts.release_all ?? DEFAULT_TIMEOUTS.release_all);
    } catch {
      // The previous helper may have died; start a fresh one and sweep again (SendInput is session-wide).
      try { await this.request({ cmd: 'release_all' }, this.timeouts.release_all ?? DEFAULT_TIMEOUTS.release_all); } catch { /* best effort */ }
    }
  }

  /** Local colour reflex scan: `find_color` returns RGB cluster matches on the fresh desktop frame. */
  async findColor(request: GuiColorQuery): Promise<GuiColorResult> {
    const response = await this.request({
      cmd: 'find_color',
      rgb: request.rgb,
      ...(request.tolerance !== undefined ? { tolerance: request.tolerance } : {}),
      ...(request.roi ? { roi: request.roi } : {}),
      ...(request.minPixels !== undefined ? { minPixels: request.minPixels } : {}),
      ...(request.clusterRadius !== undefined ? { clusterRadius: request.clusterRadius } : {}),
      ...(request.prefer ? { prefer: request.prefer } : {}),
      ...(request.maxResults !== undefined ? { maxResults: request.maxResults } : {}),
    });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_FIND_COLOR_FAILED');
    const rawMatches = Array.isArray(header.matches) ? header.matches as Array<Record<string, unknown>> : [];
    const matches: GuiColorMatch[] = [];
    for (const raw of rawMatches) {
      const x = finiteNumber(raw?.x);
      const y = finiteNumber(raw?.y);
      const pixels = finiteNumber(raw?.pixels);
      if (x === undefined || y === undefined || pixels === undefined) continue;
      const box = raw.bbox && typeof raw.bbox === 'object' ? raw.bbox as Record<string, unknown> : {};
      matches.push({
        x, y, pixels,
        bbox: {
          x: finiteNumber(box.x) ?? x, y: finiteNumber(box.y) ?? y,
          width: finiteNumber(box.width) ?? 0, height: finiteNumber(box.height) ?? 0,
        },
      });
    }
    const width = finiteNumber(header.width);
    const height = finiteNumber(header.height);
    return {
      found: header.found === true && matches.length > 0,
      matches,
      ...(typeof header.frameId === 'string' && header.frameId ? { frameId: header.frameId } : {}),
      ...(typeof header.screenHash === 'string' && header.screenHash ? { screenHash: header.screenHash } : {}),
      ...(finiteNumber(header.scanMs) !== undefined ? { scanMs: Number(header.scanMs) } : {}),
      ...(typeof header.source === 'string' ? { source: header.source } : {}),
      ...(width !== undefined && height !== undefined ? { width, height } : {}),
      ...(header.windowId !== undefined && header.windowId !== null ? { windowId: String(header.windowId) } : {}),
      ...(typeof header.windowTitle === 'string' ? { windowTitle: header.windowTitle } : {}),
      ...(typeof header.isPassword === 'boolean' ? { isPassword: header.isPassword } : {}),
      ...(typeof header.isPasswordKnown === 'boolean' ? { isPasswordKnown: header.isPasswordKnown } : {}),
    };
  }

  /** Local UIA reflex search: `uia_find` returns visible, enabled controls in the active window. */
  async uiaFind(request: GuiUiaQuery): Promise<GuiUiaResult> {
    const response = await this.request({
      cmd: 'uia_find',
      ...(request.name !== undefined ? { name: request.name } : {}),
      ...(request.exact !== undefined ? { exact: request.exact } : {}),
      ...(request.controlType !== undefined ? { controlType: request.controlType } : {}),
      ...(request.windowId !== undefined ? { windowId: request.windowId } : {}),
      ...(request.maxResults !== undefined ? { maxResults: request.maxResults } : {}),
    });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_UIA_FIND_FAILED');
    const rawMatches = Array.isArray(header.matches) ? header.matches as Array<Record<string, unknown>> : [];
    const matches: GuiUiaMatch[] = [];
    for (const raw of rawMatches) {
      const x = finiteNumber(raw?.x);
      const y = finiteNumber(raw?.y);
      const width = finiteNumber(raw?.width);
      const height = finiteNumber(raw?.height);
      if (x === undefined || y === undefined || width === undefined || height === undefined) continue;
      const centerX = finiteNumber(raw.centerX) ?? x + width / 2;
      const centerY = finiteNumber(raw.centerY) ?? y + height / 2;
      matches.push({
        name: typeof raw.name === 'string' ? raw.name : '',
        controlType: typeof raw.controlType === 'string' ? raw.controlType : 'unknown',
        x, y, width, height, centerX, centerY,
        isPassword: raw.isPassword === true,
        enabled: raw.enabled !== false,
      });
    }
    return {
      matches,
      ...(header.windowId !== undefined && header.windowId !== null ? { windowId: String(header.windowId) } : {}),
      ...(typeof header.windowTitle === 'string' ? { windowTitle: header.windowTitle } : {}),
      ...(typeof header.windowMatched === 'boolean' ? { windowMatched: header.windowMatched } : {}),
      ...(finiteNumber(header.scanMs) !== undefined ? { scanMs: Number(header.scanMs) } : {}),
    };
  }
  /**
   * Bounded, secret-safe foreground control summary (`uia_list`): visible, enabled interactive
   * controls with control type + name only. Password fields are masked as `[password]` both by
   * the helper and again here (defense in depth); a control Value is never requested or returned.
   */
  async uiaList(request: GuiUiaListQuery = {}): Promise<GuiUiaListResult> {
    const includeBounds = request.includeBounds === true;
    const requestedMax = request.maxControls !== undefined
      ? Math.max(1, Math.min(GUI_UIA_LIST_LIMITS.maxControls, Math.trunc(request.maxControls)))
      : undefined;
    // Reuse the privacy redaction scan (same foreground window, one helper call) for the compact
    // observation summary instead of walking the UIA tree twice per capture.
    const cached = this.lastUiaScan;
    if (cached && includeBounds && requestedMax !== undefined && requestedMax <= GUI_UIA_SUMMARY_MAX
      && this.now() - cached.at <= UIA_SCAN_CACHE_MS
      && (request.windowId === undefined || request.windowId === cached.windowId)) {
      const controls = cached.result.controls.slice(0, requestedMax);
      const total = typeof cached.result.total === 'number' ? cached.result.total : cached.result.controls.length;
      return {
        ...cached.result,
        controls,
        total,
        truncated: cached.result.truncated === true || controls.length < total,
      };
    }
    const response = await this.request({
      cmd: 'uia_list',
      ...(request.windowId !== undefined ? { windowId: request.windowId } : {}),
      ...(requestedMax !== undefined ? { maxControls: requestedMax } : {}),
      ...(includeBounds ? { includeBounds: true } : {}),
    });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_UIA_LIST_FAILED');
    const rawControls = Array.isArray(header.controls) ? header.controls as Array<Record<string, unknown>> : [];
    const controls: GuiUiaControl[] = [];
    const limit = requestedMax ?? GUI_UIA_LIST_LIMITS.maxControls;
    for (const raw of rawControls) {
      if (controls.length >= limit) break;
      const isPassword = raw?.isPassword === true;
      const rawName = typeof raw?.name === 'string' ? raw.name : '';
      const name = isPassword ? '[password]' : rawName.replace(/\s+/g, ' ').trim().slice(0, GUI_UIA_LIST_LIMITS.maxNameChars);
      if (!name) continue;
      const entry: GuiUiaControl = {
        name,
        controlType: typeof raw?.controlType === 'string' && raw.controlType ? raw.controlType.slice(0, 40) : 'unknown',
        isPassword,
      };
      if (includeBounds) {
        const x = finiteNumber(raw?.x); const y = finiteNumber(raw?.y);
        const w = finiteNumber(raw?.width); const h = finiteNumber(raw?.height);
        if (x !== undefined && y !== undefined && w !== undefined && h !== undefined && w > 0 && h > 0) {
          entry.bounds = { x, y, width: w, height: h };
        }
      }
      controls.push(entry);
    }
    const total = finiteNumber(header.total);
    const result: GuiUiaListResult = {
      controls,
      ...(header.windowId !== undefined && header.windowId !== null ? { windowId: String(header.windowId) } : {}),
      ...(typeof header.windowTitle === 'string' ? { windowTitle: header.windowTitle } : {}),
      ...(typeof header.windowMatched === 'boolean' ? { windowMatched: header.windowMatched } : {}),
      ...(total !== undefined ? { total: Math.max(0, Math.trunc(total)) } : {}),
      ...(typeof header.truncated === 'boolean' ? { truncated: header.truncated } : {}),
      ...(finiteNumber(header.scanMs) !== undefined ? { scanMs: Number(header.scanMs) } : {}),
    };
    if (includeBounds && requestedMax !== undefined && requestedMax > GUI_UIA_SUMMARY_MAX) {
      this.lastUiaScan = { at: this.now(), ...(result.windowId !== undefined ? { windowId: result.windowId } : {}), result };
    }
    return result;
  }

  /**
   * Arm the helper's local emergency interrupt guard for a whole session: double Esc within 1s or
   * physical mouse movement past the deadzone aborts the next/current batch with
   * GUI_USER_INTERRUPTED. The helper reports `armed:false, available:false` when hooks are unavailable.
   */
  async armInterrupt(leaseMs?: number): Promise<{ armed: boolean; available: boolean; reason?: string }> {
    const response = await this.request({ cmd: 'interrupt_arm', ...(leaseMs !== undefined ? { leaseMs } : {}) });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_INTERRUPT_UNAVAILABLE');
    return {
      armed: header.armed === true,
      available: header.available === true,
      ...(typeof header.note === 'string' ? { reason: header.note } : {}),
    };
  }

  /** Visible top-level desktop windows (`list_windows`), foreground first. */
  async listWindows(): Promise<GuiWindowInfo[]> {
    const response = await this.request({ cmd: 'list_windows' });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_LIST_WINDOWS_FAILED');
    const rawWindows = Array.isArray(header.windows) ? header.windows as Array<Record<string, unknown>> : [];
    const windows: GuiWindowInfo[] = [];
    for (const raw of rawWindows) {
      if (raw?.windowId === undefined || raw.windowId === null) continue;
      const rectRaw = raw.rect && typeof raw.rect === 'object' ? raw.rect as Record<string, unknown> : undefined;
      const x = finiteNumber(rectRaw?.x) ?? 0; const y = finiteNumber(rectRaw?.y) ?? 0;
      const width = finiteNumber(rectRaw?.width) ?? 0; const height = finiteNumber(rectRaw?.height) ?? 0;
      windows.push({
        windowId: String(raw.windowId),
        title: typeof raw.title === 'string' ? raw.title : '',
        rect: { x, y, width, height },
        isForeground: raw.isForeground === true,
        ...(raw.minimized === true ? { minimized: true } : {}),
      });
    }
    return windows;
  }

  /** Foreground a visible top-level window without a blocked system shortcut. */
  async focusWindow(windowId: string): Promise<GuiWindowFocusResult> {
    const response = await this.request({ cmd: 'focus_window', windowId });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_FOCUS_WINDOW_FAILED');
    return {
      windowId: typeof header.windowId === 'string' ? header.windowId : windowId,
      focused: header.focused === true,
      ...(typeof header.windowTitle === 'string' ? { title: header.windowTitle } : {}),
      ...(header.foregroundWindowId !== undefined && header.foregroundWindowId !== null ? { foregroundWindowId: String(header.foregroundWindowId) } : {}),
      ...(typeof header.minimized === 'boolean' ? { minimized: header.minimized } : {}),
      ...(typeof header.reason === 'string' && header.reason ? { reason: header.reason } : {}),
    };
  }

  /** Gracefully close a top-level window (WM_CLOSE, not an Alt+F4 bypass). */
  async closeWindow(windowId: string): Promise<GuiWindowCloseResult> {
    const response = await this.request({ cmd: 'close_window', windowId });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_CLOSE_WINDOW_FAILED');
    return {
      windowId: typeof header.windowId === 'string' ? header.windowId : windowId,
      posted: header.posted === true,
      ...(typeof header.windowTitle === 'string' ? { title: header.windowTitle } : {}),
      ...(typeof header.reason === 'string' && header.reason ? { reason: header.reason } : {}),
    };
  }

  /** Disarm the local emergency interrupt guard (unhooks the helper's keyboard/mouse hooks). */
  async disarmInterrupt(): Promise<void> {
    if (!this.child) return;
    try { await this.request({ cmd: 'interrupt_disarm' }); } catch { /* best effort */ }
  }

  /** Current interrupt guard + pause/resume + overlay state reported by the helper. */
  async interruptStatus(): Promise<GuiInterruptState> {
    const response = await this.request({ cmd: 'interrupt_status' });
    const header = response.header;
    if (header.ok !== true) throw errorFromHeader(header, 'GUI_HELPER_FAILED');
    const rawSeq = Number(header.resumeSeq);
    const overlay = header.overlay && typeof header.overlay === 'object' ? header.overlay as Record<string, unknown> : undefined;
    const parsedOverlay: GuiOverlayState | undefined = overlay
      ? {
        cursorVisible: overlay.cursorVisible === true,
        controlBarVisible: overlay.controlBarVisible === true,
        barState: typeof overlay.barState === 'string' ? overlay.barState : (overlay.controlBarVisible === true ? 'active' : 'hidden'),
        excludeFromCapture: overlay.excludeFromCapture === true,
      }
      : undefined;
    return {
      armed: header.armed === true,
      explicit: header.explicit === true,
      triggered: header.triggered === true,
      paused: header.paused === true,
      resumeSeq: Number.isFinite(rawSeq) ? rawSeq : 0,
      ...(typeof header.reason === 'string' ? { reason: header.reason } : {}),
      available: header.available === true,
      ...(parsedOverlay ? { overlay: parsedOverlay } : {}),
    };
  }

  /** Stop the helper process (tests and shutdown). The next call respawns it lazily. */
  dispose(): void {
    const child = this.child;
    this.child = undefined;
    this.pending = undefined;
    try { child?.kill(); } catch { /* already gone */ }
  }
}
