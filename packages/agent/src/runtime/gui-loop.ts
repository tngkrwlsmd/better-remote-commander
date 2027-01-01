/**
 * Autonomous GUI run loop: observe -> planner (VLM or stub) -> guard -> execute -> repeat.
 *
 * This is the separate autonomous execution mode. Deterministic gui_act never enters here.
 * Every run is bounded by explicit maxSteps and timeoutMs limits (validated by the Relay and
 * the Agent), checks cancellation before each step/action, escalates on planner escalation,
 * repeat loops and rejected sensitive actions, and releases inputs on cancellation/errors.
 *
 * Phase 3 — streaming line protocol:
 *   - When the planner exposes `planStream()` (OpenAiCompatibleGuiPlanner), each action line is
 *     guarded and dispatched the moment it completes in the SSE stream, while the model is still
 *     generating the rest of the plan.
 *   - Guard order per streamed line, BEFORE dispatch: stale-state probe (first action of a step),
 *     scanGuiSensitivity (`allowSensitive=false`), focused password-field probe for type/key.
 *     A rejected line aborts the stream immediately (fetch cancelled) and escalates; nothing in
 *     that line is executed and `executedBeforeRejection` records earlier normal actions.
 *   - GUI_USER_INTERRUPTED from the driver aborts the stream, releases inputs and stops at once
 *     without retrying.
 *   - Floating control bar pause/resume: `[일시정지]` (helper `GUI_PAUSED` or `paused: true` in the
 *     guard status) aborts the active SSE stream immediately, drops every queued/unexecuted
 *     action, and waits without counting a failure, step or retry; `[재개]` (`resumed`, `resumeSeq`
 *     bumped) wakes the loop to re-observe the FRESH screen and re-plan from current state.
 *     `[중단]` / Esc×2 / physical mouse from either state is a hard stop (GUI_USER_INTERRUPTED).
 *   - Stale-state policy: before the first action of a step a cheap `probe()` checks the active
 *     window and whether the desktop changed since the observation frame ("targets" policy inside
 *     gui_run). A stale result allows ONE re-observe + re-plan; a second window mismatch escalates
 *     with GUI_STALE_STATE. `gui_act` keeps `stalePolicy: 'exact'` as its default.
 *   - Real timing is recorded per step and per run: ttftMs, streamTotalMs, firstActionMs,
 *     actionsExecuted (plus httpMs, tokenChunks, fallbackNonStreaming when available).
 *
 * Phase 4 — hybrid reflex architecture (cheap local reflexes, VLM only when needed):
 *   - `CLICK_COLOR` runs a bounded local loop (backend.findColor + click) inside the active
 *     window and `CLICK_UIA` resolves one control (backend.uiaFind + click) — no VLM round trip.
 *   - The same guard order applies to reflex lines (stale probe before the first input,
 *     sensitivity scan for CLICK_UIA labels, UIA IsPassword flags).
 *   - Every reflex iteration re-checks interruptStatus (`GUI_PAUSED` waits for [재개],
 *     `GUI_USER_INTERRUPTED` releases inputs and stops without retry) and pins the observed
 *     foreground window: if the active window changes mid-reflex the reflex stops at once and
 *     control returns to the VLM to re-plan.
 *   - A colour reflex is capped by `max` (hard cap 50) and also hands control back to the VLM on
 *     not_found / max / sensitive (password field focused) / unchanged — the stream is closed and
 *     the next step re-observes and asks the VLM with the fresh screen.
 *   - Duplicate-click guard + content-hash settle: right after a click the browser has not
 *     repainted yet, so the cached pre-click frame still shows the same target. The loop never
 *     trusts the DXGI "a frame was presented" signal — `probe().changed` is true even for
 *     cursor-only frames whose pixels are identical, so it cannot prove a repaint. After every
 *     reflex click the loop keeps re-scanning with `find_color` (which captures the freshest
 *     frame and returns its content hash `frameId`/`screenHash`) every 16 ms up to 200 ms
 *     (BRC_GUI_REFLEX_SETTLE_POLL_MS / BRC_GUI_REFLEX_SETTLE_MS) until the scanned frame hash
 *     actually differs from the clicked frame (or the target moved past 8 px / disappeared).
 *     A scan that still returns the clicked frame at the same spot (≤ 8 px) is never clicked
 *     again: once the bounded window expires the burst stops (`stop: 'unchanged'`) and hands
 *     control back to the VLM. The scan that proves the repaint is used for the next click, so
 *     the settle adds no extra scan when the frame has already changed.
 *   - Reflex stale policy: `CLICK_COLOR` / `CLICK_UIA` re-scan the live frame right before
 *     clicking, so a same-window repaint while the VLM was thinking is NOT stale (no redundant
 *     staleRetry / second VLM call). A changed active window still aborts (one retry, then
 *     GUI_STALE_STATE), and fixed-coordinate actions keep the strict frame + window check.
 *   - Telemetry: vlmCalls, reflexActions, reflexHits, reflexMisses, reflexMedianMs,
 *     reflexTotalMs in `timing` / `_meta.guiTiming` and step history.
 *   - CLICK_UIA `[not_found]` feedback: the failure note carries a compact, bounded list of the
 *     foreground window's actual interactive control names (control type + name; password fields
 *     skipped; sensitive labels left out unless allowSensitive) so the planner stops guessing
 *     localized labels.
 *   - UIA-first observations: when the driver exposes `uiaList`, every observation includes a
 *     bounded, secret-safe `uiaControls` summary of the foreground window's interactive controls
 *     (password fields masked `[password]`) so the planner knows exact localized names on turn 1.
 *   - Multi-step batching: one streamed VLM reply may carry several deterministic UIA/input lines
 *     (e.g. CLICK_UIA "7", CLICK_UIA "더하기", CLICK_UIA "8", CLICK_UIA "일치") that execute
 *     in order without extra VLM round trips, stopping immediately on the first [not_found],
 *     windowId change, GUI_USER_INTERRUPTED, GUI_PAUSED or sensitive-action block.
 *   - False-DONE guard: a DONE emitted right after an unrecovered [not_found] / failed action is
 *     rejected once (GUI_FALSE_DONE_GUARD) so a fresh observation + re-plan must confirm the goal;
 *     a successful action clears the pending confirmation and a hard per-run cap prevents loops.
 */
import { GUI_LIMITS, scanGuiReflexLabel, scanGuiSensitivity } from 'brc-shared';
import { AgentError } from './errors.js';
import { parseGuiActions } from './gui-action-parser.js';
import type { GuiAction } from './gui-actions.js';
import type { GuiCoordSpaceOption } from './gui-coords.js';
import type {
  GuiBackend, GuiColorResult, GuiInterruptState, GuiObservation, GuiObservationMode, GuiProbeResult, GuiUiaResult,
} from './gui-drivers/types.js';
import { checkPasswordFieldTyping } from './gui-drivers/password-guard.js';
import { GUI_REFLEX_LIMITS, type GuiReflexColorTarget, type GuiReflexUiaTarget } from './gui-line-parser.js';
import { isStreamingGuiPlanner, type GuiPlanHistoryEntry, type GuiPlanTiming, type GuiPlanner, type GuiPlannerInput, type GuiPlannerStreamEvent } from './gui-planner.js';
import { GuiRunner } from './gui-runner.js';

export interface GuiRunOptions {
  goal: string;
  maxSteps: number;
  timeoutMs: number;
  observeMode?: GuiObservationMode;
  repeatLimit?: number;
  planner: GuiPlanner;
  backend: GuiBackend;
  allowSensitive?: boolean;
  /** Stream line-protocol planner events and execute immediately (default true when supported). */
  streaming?: boolean;
  /** Planner coordinate space from policy ('auto' uses the planner's endpoint resolution). */
  coordSpace?: GuiCoordSpaceOption;
  /** Cap on actions accepted from one planning step (default GUI_LIMITS.maxActionsPerCall). */
  maxActionsPerStep?: number;
  now?: () => number;
  signal?: AbortSignal;
  checkCancelled?: () => void;
}

export type GuiRunStatus = 'done' | 'escalated' | 'max_steps' | 'timeout' | 'cancelled' | 'interrupted' | 'error';

/** Real timing breakdown of one gui_run (ms unless noted). */
export interface GuiRunTiming extends GuiPlanTiming {
  actionsExecuted: number;
  staleRetries: number;
  streaming: boolean;
  /** Times the local user paused the run from the floating bar and resumed it ([재개]). */
  pauses?: number;
  /** Planner (VLM) calls made in this run. */
  vlmCalls?: number;
  /** Local reflex directives processed (CLICK_COLOR / CLICK_UIA). */
  reflexActions?: number;
  /** Local reflex clicks that happened (no VLM round trip). */
  reflexHits?: number;
  /** Reflex directives that ended without a target (not_found / window_changed / sensitive / unsupported). */
  reflexMisses?: number;
  /** Median latency of one local reflex round trip (find + click), ms. */
  reflexMedianMs?: number;
  /** Total time spent in local reflex round trips, ms. */
  reflexTotalMs?: number;
}

export interface GuiRunResult {
  status: GuiRunStatus;
  steps: number;
  reason?: string;
  escalationCode?: string;
  history: GuiPlanHistoryEntry[];
  observation?: GuiObservation;
  executedActions: number;
  timing?: GuiRunTiming;
}

/** False-DONE guard bounds: reject a DONE right after an unrecovered failure so the planner has
 * to confirm it with one fresh observation + re-plan, with a hard run-level cap. */
export const GUI_FALSE_DONE_GUARD = {
  /** Rejections allowed for one unrecovered failure episode before DONE is accepted. */
  maxRejectionsPerFailure: 1,
  /** Hard cap on rejected DONEs per run so a fail->DONE loop can never stall the run. */
  maxRejectionsPerRun: 2,
} as const;

/**
 * Build the compact, bounded feedback string attached to a CLICK_UIA `[not_found]` result: the
 * foreground window's actual interactive control names (control type + name), so the planner can
 * pick a real localized name instead of guessing again. Password fields are skipped and, unless
 * `allowSensitive` is set, labels classified as sensitive are left out too.
 */
export function buildUiaNotFoundFeedback(
  targetName: string,
  controls: Array<{ name: string; controlType: string; isPassword?: boolean }> | undefined,
  options: { allowSensitive?: boolean; maxNames?: number; maxChars?: number; total?: number } = {},
): string {
  const maxNames = options.maxNames ?? 24;
  const maxChars = options.maxChars ?? 340;
  const head = `No visible enabled control matches "${targetName.slice(0, 80)}"`;
  if (!controls || !controls.length) {
    return `${head}; no interactive controls were listed for the foreground window. Control returns to the planner.`;
  }
  const seen = new Set<string>();
  const labels: string[] = [];
  let used = 0;
  for (const control of controls) {
    if (!control || typeof control.name !== 'string') continue;
    const name = control.name.replace(/\s+/g, ' ').trim();
    if (!name || control.isPassword === true) continue;
    if (!options.allowSensitive && scanGuiReflexLabel(name).sensitive) continue;
    const label = `[${String(control.controlType ?? 'unknown').slice(0, 24)}] "${name.slice(0, 40)}"`;
    if (seen.has(label)) continue;
    if (labels.length >= maxNames) break;
    const next = used + (labels.length ? 2 : 0) + label.length;
    if (next > maxChars) break;
    seen.add(label);
    labels.push(label);
    used = next;
  }
  if (!labels.length) {
    return `${head}; the foreground window lists no clickable non-sensitive controls. Control returns to the planner.`;
  }
  const omitted = Math.max(0, (options.total ?? controls.length) - labels.length);
  return `${head}. Foreground controls: ${labels.join(', ')}${omitted > 0 ? ` (+${omitted} more)` : ''}. Use one of these exact names in CLICK_UIA; control returns to the planner.`;
}

export function summarizeGuiAction(action: GuiAction): string {
  switch (action.type) {
    case 'click': return `click(${action.x},${action.y},${action.button})`;
    case 'double_click': return `double_click(${action.x},${action.y})`;
    case 'move': return `move(${action.x},${action.y})`;
    case 'drag': return `drag(${action.fromX},${action.fromY}->${action.toX},${action.toY})`;
    case 'scroll': return `scroll(${action.direction},${action.amount})`;
    case 'type': return `type(${action.text.length} chars)`;
    case 'key': return `key(${action.keys})`;
    case 'wait': return `wait(${action.ms}ms)`;
    case 'list_windows': return 'list_windows()';
    case 'focus_window': return `focus_window(${action.windowId})`;
    case 'close_window': return `close_window(${action.windowId})`;
    case 'click_control': return `click_control("${action.name.slice(0, 60)}"${action.controlType ? `,type=${action.controlType}` : ''})`;
    case 'disarm': return 'disarm()';
  }
}

function isAbortLike(error: unknown): boolean {
  const e = error as { name?: string; code?: string } | null;
  return e?.name === 'AbortError' || e?.name === 'TimeoutError' || e?.code === 'ABORT_ERR' || e?.code === 'CANCELLED' || e?.code === 'GUI_EMERGENCY_STOP';
}

/** Median of a list of millisecond measurements (linear midpoint for even counts). */
export function medianMs(values: number[]): number | undefined {
  if (!values.length) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/** Outcome of one local reflex directive (CLICK_COLOR loop or CLICK_UIA single click). */
interface ReflexOutcome {
  status: 'done' | 'blocked' | 'paused' | 'interrupted' | 'failed' | 'unsupported';
  hits: number;
  misses: number;
  latencies: number[];
  stop?: 'max' | 'not_found' | 'window_changed' | 'sensitive' | 'unchanged' | 'clicked';
  detail?: string;
  code?: string;
  reason?: string;
  error?: string;
}

/**
 * Bound one planner call by the remaining gui_run time and the cancellation signal.
 * The planner receives an AbortSignal; even a planner that ignores it cannot stall the loop.
 */
async function planWithLimits(
  planner: GuiPlanner,
  input: GuiPlannerInput,
  remainingMs: number,
  outerSignal?: AbortSignal,
  coordSpace?: GuiCoordSpaceOption,
): Promise<Awaited<ReturnType<GuiPlanner['plan']>>> {
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const error = new AgentError('GUI_TIMEOUT', `gui_run timed out after the remaining ${Math.max(0, Math.round(remainingMs))} ms while waiting for the planner.`);
        controller.abort(error);
        reject(error);
      }, Math.max(1, remainingMs));
    });
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => {
        controller.abort(outerSignal?.reason);
        reject(outerSignal?.reason ?? new DOMException('Cancelled.', 'AbortError'));
      };
      if (outerSignal) {
        if (outerSignal.aborted) onAbort();
        else outerSignal.addEventListener('abort', onAbort, { once: true });
      }
    });
    return await Promise.race([planner.plan(input, { signal: controller.signal, ...(coordSpace ? { coordSpace } : {}) }), timeout, aborted]);
  } finally {
    if (timer) clearTimeout(timer);
    if (outerSignal && onAbort) outerSignal.removeEventListener('abort', onAbort);
  }
}

/** Poll interval (ms) for the floating-bar pause/resume state while paused or streaming. */
function guiPausePollMs(): number {
  const raw = Number.parseInt(process.env.BRC_GUI_PAUSE_POLL_MS ?? '', 10);
  return Number.isFinite(raw) && raw >= 5 ? Math.min(1000, raw) : 120;
}

/**
 * Read the helper's local guard status (paused / resumeSeq / triggered). Undefined when the
 * backend has no guard (drivers without interruptStatus keep their old behavior).
 */
export async function readGuiInterrupt(backend: GuiBackend): Promise<GuiInterruptState | undefined> {
  if (typeof backend.interruptStatus !== 'function') return undefined;
  try {
    const status = await backend.interruptStatus();
    if (!status || typeof status !== 'object') return undefined;
    const rawSeq = Number(status.resumeSeq);
    return {
      ...status,
      paused: status.paused === true,
      triggered: status.triggered === true,
      resumeSeq: Number.isFinite(rawSeq) ? rawSeq : 0,
    };
  } catch {
    return undefined;
  }
}

/** Outcome of waiting while the local user paused GUI control from the floating bar. */
export type GuiPauseWait =
  | { kind: 'resumed'; resumeSeq: number }
  | { kind: 'interrupted'; reason?: string }
  | { kind: 'timeout' };

/**
 * Wait while paused ([일시정지]): polls the helper's guard status. Resolves on resume ([재개]),
 * hard stop ([중단] / Esc×2 / mouse → interrupted), or the run deadline (timeout); cancellation
 * (abort / CANCELLED) throws from `check()`. Pausing never counts as a failure or retry.
 */
async function waitWhilePaused(
  backend: GuiBackend,
  now: () => number,
  deadline: number,
  check: () => void,
  pollMs: number,
): Promise<GuiPauseWait> {
  for (;;) {
    check();
    if (now() > deadline) return { kind: 'timeout' };
    const status = await readGuiInterrupt(backend);
    if (status?.triggered) return { kind: 'interrupted', ...(status.reason ? { reason: status.reason } : {}) };
    if (status && !status.paused) return { kind: 'resumed', resumeSeq: status.resumeSeq };
    const remaining = Math.max(0, deadline - now());
    await new Promise<void>((resolve) => setTimeout(resolve, Math.min(pollMs, Math.max(1, remaining))));
  }
}

type StreamNextOutcome =
  | { kind: 'event'; result: IteratorResult<GuiPlannerStreamEvent> }
  | { kind: 'paused' }
  | { kind: 'stopped'; reason?: string };

/**
 * Await the next streamed planner event while also noticing a floating-bar pause / hard stop
 * during an idle wait (the SSE stream may be silent while the model thinks).
 */
async function nextWithPauseCheck(
  iterator: AsyncIterator<GuiPlannerStreamEvent>,
  signal: AbortSignal,
  backend: GuiBackend,
  pollMs: number,
): Promise<StreamNextOutcome> {
  const next = iterator.next();
  let settled = false;
  next.then(() => { settled = true; }, () => { settled = true; });
  const aborted = new Promise<never>((_, reject) => {
    if (signal.aborted) { reject(signal.reason ?? new DOMException('Aborted.', 'AbortError')); return; }
    signal.addEventListener('abort', () => reject(signal.reason ?? new DOMException('Aborted.', 'AbortError')), { once: true });
  });
  // Keep the rejection observed even when the event wins the race (no unhandled rejection).
  aborted.catch(() => undefined);
  for (;;) {
    const outcome = await Promise.race([
      next.then((result) => ({ kind: 'event' as const, result })),
      aborted,
      new Promise<{ kind: 'tick' }>((resolve) => setTimeout(() => resolve({ kind: 'tick' }), pollMs)),
    ]);
    if (outcome.kind === 'event') return outcome;
    if (signal.aborted) throw signal.reason ?? new DOMException('Aborted.', 'AbortError');
    if (settled) {
      // The event resolved while the timer ticked; chain to it instead of polling again.
      const result = await next;
      return { kind: 'event', result };
    }
    const status = await readGuiInterrupt(backend);
    if (status?.triggered) return { kind: 'stopped', ...(status.reason ? { reason: status.reason } : {}) };
    if (status?.paused) return { kind: 'paused' };
  }
}

export interface StaleProbeResult {
  stale: boolean;
  /** True when the active window itself changed (escalates after the single retry). */
  window: boolean;
  reason?: string;
}

/**
 * Cheap stale-state probe before dispatching a step's first action ("targets" policy inside
 * gui_run): the active window and whether the desktop changed since the observed frame.
 * A missing or failing probe never blocks (drivers without probe() keep the old behavior).
 *
 * `windowOnly` is used for local reflex lines (`CLICK_COLOR` / `CLICK_UIA`): the reflex re-scans
 * the live frame right before clicking, so a repaint inside the same window while the VLM was
 * thinking does not invalidate the plan — only a changed active window does. Fixed-coordinate
 * actions keep the strict frame + window check.
 */
export async function probeStaleState(
  backend: GuiBackend,
  observation: GuiObservation,
  options: { windowOnly?: boolean } = {},
): Promise<StaleProbeResult> {
  if (typeof backend.probe !== 'function') return { stale: false, window: false };
  let probe: GuiProbeResult;
  try { probe = await backend.probe(); } catch { return { stale: false, window: false }; }
  if (observation.windowId && probe.windowId && probe.windowId !== observation.windowId) {
    return { stale: true, window: true, reason: `The active window changed before acting (observed ${observation.windowId}, current ${probe.windowId}).` };
  }
  if (options.windowOnly) return { stale: false, window: false };
  if (probe.frameId && observation.frameId && probe.frameId !== observation.frameId) {
    return { stale: true, window: false, reason: `The screen frame changed before acting (observed ${observation.frameId}, current ${probe.frameId}).` };
  }
  if (probe.changed === true) {
    return { stale: true, window: false, reason: 'The desktop changed after the observation frame was captured.' };
  }
  return { stale: false, window: false };
}

/** Post-click content-settle tuning for the local colour reflex (ms / px). */
export const GUI_REFLEX_SETTLE = {
  /** Bounded wait for the repaint after a click before the burst gives up with [unchanged]. */
  defaultCapMs: 200,
  defaultPollMs: 16,
  maxCapMs: 1000,
  maxPollMs: 250,
  /** Same-coordinate debounce radius around the just-clicked point. */
  duplicateRadiusPx: 8,
} as const;

/** Resolve the bounded post-click settle wait from env (tests shorten it). */
export function guiReflexSettleConfig(env: NodeJS.ProcessEnv = process.env): { pollMs: number; capMs: number } {
  const read = (name: string, fallback: number, max: number): number => {
    const raw = Number.parseInt(env[name] ?? '', 10);
    return Number.isFinite(raw) ? Math.max(0, Math.min(max, raw)) : fallback;
  };
  return {
    pollMs: Math.max(1, read('BRC_GUI_REFLEX_SETTLE_POLL_MS', GUI_REFLEX_SETTLE.defaultPollMs, GUI_REFLEX_SETTLE.maxPollMs)),
    capMs: read('BRC_GUI_REFLEX_SETTLE_MS', GUI_REFLEX_SETTLE.defaultCapMs, GUI_REFLEX_SETTLE.maxCapMs),
  };
}

/** Frame identity of a reflex scan / probe (frameId, or screenHash when frameId is absent). */
export interface ReflexFrameSnapshot {
  frameId?: string;
  screenHash?: string;
}

function reflexFrameSnapshot(frame: { frameId?: string; screenHash?: string } | undefined): ReflexFrameSnapshot {
  return {
    ...(frame?.frameId ? { frameId: frame.frameId } : {}),
    ...(frame?.screenHash ? { screenHash: frame.screenHash } : {}),
  };
}

/** true/false when both sides report a frame identity; undefined when the driver does not. */
export function isSameReflexFrame(a: ReflexFrameSnapshot, b: ReflexFrameSnapshot): boolean | undefined {
  if (a.frameId && b.frameId) return a.frameId === b.frameId;
  if (a.screenHash && b.screenHash) return a.screenHash === b.screenHash;
  return undefined;
}

/** True when (ax, ay) is within the duplicate-click radius of (bx, by). */
export function isSameReflexPoint(ax: number, ay: number, bx: number, by: number, radius = GUI_REFLEX_SETTLE.duplicateRadiusPx): boolean {
  const dx = ax - bx;
  const dy = ay - by;
  return dx * dx + dy * dy <= radius * radius;
}

/** The just-clicked point and the content identity (frameId/screenHash) of the frame it was on. */
export interface ReflexClickAnchor extends ReflexFrameSnapshot {
  x: number;
  y: number;
}

/** Anchor plus the wall-clock deadline of the bounded post-click content settle. */
interface ReflexClickAnchorState extends ReflexClickAnchor {
  settleDeadline: number;
}

/**
 * True when a `find_color` scan is still looking at the frame that was just clicked: the scanned
 * centroid is within the duplicate radius of the clicked point AND the scanned frame has the same
 * content identity (`frameId`/`screenHash`). A driver that reports no frame identity (undefined)
 * cannot prove the screen repainted, so it is treated as unchanged too.
 *
 * The DXGI "a frame was presented" signal is deliberately NOT an input here: cursor movement and
 * other metadata-only presents report `changed: true` with pixel-identical content, which is what
 * made the earlier probe-based settle exit on the stale pre-click frame.
 */
export function isStaleReflexScan(found: ReflexFrameSnapshot, x: number, y: number, anchor: ReflexClickAnchor): boolean {
  if (!isSameReflexPoint(x, y, anchor.x, anchor.y)) return false;
  return isSameReflexFrame(found, anchor) !== false;
}

export async function runGuiLoop(options: GuiRunOptions): Promise<GuiRunResult> {
  const { backend, planner, goal, maxSteps, timeoutMs } = options;
  const now = options.now ?? Date.now;
  const deadline = now() + timeoutMs;
  const streamingEnabled = options.streaming !== false && isStreamingGuiPlanner(planner);
  const maxActionsPerStep = Math.max(1, Math.min(GUI_LIMITS.maxActionsPerCall, options.maxActionsPerStep ?? GUI_LIMITS.maxActionsPerCall));
  const check = (): void => {
    options.checkCancelled?.();
    if (options.signal?.aborted) options.signal.throwIfAborted();
  };
  const runner = new GuiRunner(backend, { repeatLimit: options.repeatLimit, checkCancelled: check, now, deadline });
  const history: GuiPlanHistoryEntry[] = [];
  const mode: GuiObservationMode = options.observeMode ?? 'hybrid';
  const pausePollMs = guiPausePollMs();
  const reflexSettle = guiReflexSettleConfig();
  let lastObservation: GuiObservation | undefined;
  let lastFrameId: string | undefined;
  let executedActions = 0;
  const runTiming: GuiRunTiming = {
    actionsExecuted: 0, staleRetries: 0, streaming: streamingEnabled,
    vlmCalls: 0, reflexActions: 0, reflexHits: 0, reflexMisses: 0, reflexTotalMs: 0,
  };
  const reflexLatencies: number[] = [];
  // Unrecovered failure ([not_found] / failed action): a following DONE must survive one fresh
  // observation + re-plan (false-DONE guard) before the run is accepted as done.
  let unrecoveredFailure: { step: number; detail: string; rejected: number } | undefined;
  let doneRejections = 0;

  const finish = (result: Omit<GuiRunResult, 'history' | 'observation' | 'executedActions' | 'timing'>): GuiRunResult => ({
    ...result, history, observation: lastObservation, executedActions, timing: runTiming,
  });

  const observeStep = async (step: number, when: string, fresh = false): Promise<GuiObservation | GuiRunResult> => {
    check();
    // `fresh` drops sinceFrameId: after a pause/resume the screen is re-observed from scratch.
    const observation = await runner.observe({ mode, includeImage: true, ...(!fresh && lastFrameId ? { sinceFrameId: lastFrameId } : {}) });
    lastObservation = observation;
    lastFrameId = observation.frameId;
    if (now() > deadline) return finish({ status: 'timeout', steps: step, reason: `gui_run timed out after ${timeoutMs} ms while ${when} ${step}.` });
    return observation;
  };

  try {
    for (let step = 1; step <= maxSteps; step++) {
      if (now() > deadline) return finish({ status: 'timeout', steps: step - 1, reason: `gui_run timed out after ${timeoutMs} ms before step ${step}.` });
      const firstObservation = await observeStep(step, 'observing step');
      if ('status' in firstObservation) return firstObservation;
      let observation = firstObservation;
      let staleRetryUsed = false;

      // One step attempt. A stale-state probe allows exactly one re-observe + re-plan here.
      for (;;) {
        const planInput: GuiPlannerInput = { goal, step, maxSteps, observation, history };
        const planStarted = now();
        const stepTiming: GuiPlanTiming = {};
        const stepActions: string[] = [];
        let stepExecuted = 0;
        let stepFailed = false;
        let stepFailureError: string | undefined;
        let stepUnrecoveredFailure: string | undefined;
        let stepNote: string | undefined;
        let stepDone = false;
        let stepEscalated: { code: string; reason: string; executedBeforeRejection?: number } | undefined;
        let staleAgain = false;
        let pausedDuringStep = false;
        let pausedResumed = false;
        const stepReflex = { vlmCalls: 0, actions: 0, hits: 0, misses: 0, totalMs: 0, latencies: [] as number[] };

        const staleDecision = (st: StaleProbeResult): 'retry' | 'escalate' | 'proceed' => {
          if (!st.stale) return 'proceed';
          if (!staleRetryUsed) { staleRetryUsed = true; runTiming.staleRetries += 1; return 'retry'; }
          if (st.window) return 'escalate';
          return 'proceed';
        };

        if (streamingEnabled) {
          const controller = new AbortController();
          let iterator: AsyncIterator<GuiPlannerStreamEvent> | undefined;
          let streamClosed = false;
          let deadlineTimer: NodeJS.Timeout | undefined;
          let outerCleanup: (() => void) | undefined;
          const onTiming = (patch: GuiPlanTiming): void => {
            for (const [key, value] of Object.entries(patch)) {
              if (value !== undefined) (stepTiming as Record<string, unknown>)[key] = value;
            }
          };
          const closeStream = async (): Promise<void> => {
            if (streamClosed) return;
            streamClosed = true;
            if (!iterator) return;
            try { controller.abort(new DOMException('The plan stream was closed.', 'AbortError')); } catch { /* ignore */ }
            try {
              await Promise.race([
                Promise.resolve(iterator.return?.()).catch(() => undefined),
                new Promise<void>((resolve) => setTimeout(resolve, 500)),
              ]);
            } catch { /* iterator already finished */ }
          };

          // --- Local reflex helpers (Phase 4): every click re-checks the local guard and window ---
          const reflexGuard = async (): Promise<{ interrupted?: string; paused?: boolean }> => {
            check();
            if (now() > deadline) throw new AgentError('GUI_TIMEOUT', `gui_run timed out after ${timeoutMs} ms inside a local reflex; held inputs were released.`);
            const status = await readGuiInterrupt(backend);
            if (status?.triggered) return { interrupted: status.reason ?? 'user_button' };
            if (status?.paused) return { paused: true };
            return {};
          };
          const reflexClick = async (x: number, y: number): Promise<{ ok: true } | { ok: false; paused?: boolean; interrupted?: string; error?: string }> => {
            try {
              const outcomes = await backend.execute([{ type: 'click', x, y, button: 'left' }]);
              const outcome = outcomes[0];
              if (!outcome || !outcome.ok) return { ok: false, error: (outcome?.error ?? 'The reflex click failed.').slice(0, 300) };
              return { ok: true };
            } catch (error) {
              const code = (error as { code?: string } | null)?.code;
              const message = error instanceof Error ? error.message : String(error);
              if (code === 'GUI_PAUSED') return { ok: false, paused: true };
              if (code === 'GUI_USER_INTERRUPTED') return { ok: false, interrupted: message };
              throw error;
            }
          };
          const runColorReflex = async (target: GuiReflexColorTarget, current: GuiObservation): Promise<ReflexOutcome> => {
            const latencies: number[] = [];
            let hits = 0;
            const result = (patch: Omit<ReflexOutcome, 'hits' | 'latencies'>): ReflexOutcome => ({ ...patch, hits, latencies });
            if (typeof backend.findColor !== 'function') {
              return result({ status: 'unsupported', misses: 1, detail: 'The active GUI driver does not provide a local find_color reflex.' });
            }
            const expectedWindow = current.windowId;
            const maxClicks = Math.max(1, Math.min(GUI_REFLEX_LIMITS.maxClicksCap, target.maxClicks ?? GUI_REFLEX_LIMITS.defaultMaxClicks));
            // Post-click content settle: after a click the next scan may still return the cached
            // pre-click frame (same frameId/screenHash at the same spot). That scan is not clicked
            // again; the loop re-scans every pollMs until the frame content actually changes
            // (new frameId/screenHash, or the target moved past 8 px / disappeared) or the bounded
            // settle window (`anchor.settleDeadline`, wall clock) expires with [unchanged].
            let lastClick: ReflexClickAnchorState | undefined;
            for (let i = 0; i < maxClicks; i++) {
              let found: GuiColorResult;
              let x = 0;
              let y = 0;
              let scanStartedAt = now();
              // Scan the freshest frame; while a post-click settle is pending, keep polling until
              // the scanned content differs from the frame that was clicked.
              for (;;) {
                const guard = await reflexGuard();
                if (guard.interrupted) return result({ status: 'interrupted', misses: 0, reason: guard.interrupted });
                if (guard.paused) return result({ status: 'paused', misses: 0 });
                scanStartedAt = now();
                const scanWallStartedAt = Date.now(); // wall clock for the poll cadence
                found = await backend.findColor({
                  rgb: target.rgb,
                  tolerance: target.tolerance,
                  minPixels: target.minPixels,
                  clusterRadius: target.clusterRadius,
                  prefer: target.prefer,
                  maxResults: 1,
                  ...(target.roi ? { roi: target.roi } : {}),
                });
                if (expectedWindow && found.windowId && found.windowId !== expectedWindow) {
                  return result({
                    status: 'done', stop: 'window_changed', misses: 1,
                    detail: `The active window changed during the colour reflex (expected ${expectedWindow}, current ${found.windowId}); control returns to the planner.`,
                  });
                }
                const match = found.found ? found.matches?.[0] : undefined;
                if (!match) return result({ status: 'done', stop: 'not_found', misses: 1, detail: 'The colour reflex found no matching target and returned control to the planner.' });
                if (found.isPassword && !options.allowSensitive) {
                  return result({ status: 'done', stop: 'sensitive', misses: 1, detail: 'A password field is focused; the colour reflex stopped and returned control to the planner.' });
                }
                x = Math.round(match.x);
                y = Math.round(match.y);
                const width = current.screen?.width ?? found.width;
                const height = current.screen?.height ?? found.height;
                if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || (width !== undefined && x >= width) || (height !== undefined && y >= height)) {
                  return result({ status: 'done', stop: 'not_found', misses: 1, detail: 'The colour match is outside the screen bounds; control returns to the planner.' });
                }
                // Duplicate-click guard: a scan that still returns the clicked frame at the same
                // spot (≤ 8 px) is the stale pre-click frame, not a new target. Never click it.
                if (!lastClick || !isStaleReflexScan(reflexFrameSnapshot(found), x, y, lastClick)) break;
                const remaining = lastClick.settleDeadline - Date.now();
                if (remaining <= 0) {
                  return result({
                    status: 'done', stop: 'unchanged', misses: 1,
                    detail: `The screen did not change after the reflex click at (${lastClick.x}, ${lastClick.y}) and the same target is still at (${x}, ${y}); the reflex stopped instead of clicking it again.`,
                  });
                }
                // Keep the poll cadence: wait only for the remainder of this poll interval and
                // never past the settle deadline. The repaint usually lands within a few polls,
                // and the scan that sees it is reused for the click below.
                const wait = Math.max(0, Math.min(scanWallStartedAt + reflexSettle.pollMs - Date.now(), remaining));
                if (wait > 0) await new Promise<void>((resolve) => setTimeout(resolve, wait));
              }
              const clicked = await reflexClick(x, y);
              latencies.push(Math.max(0, now() - scanStartedAt));
              if (!clicked.ok) {
                if (clicked.paused) return result({ status: 'paused', misses: 0 });
                if (clicked.interrupted) return result({ status: 'interrupted', misses: 0, reason: clicked.interrupted });
                return result({ status: 'failed', misses: 0, error: clicked.error });
              }
              hits += 1;
              lastClick = { x, y, ...reflexFrameSnapshot(found), settleDeadline: Date.now() + reflexSettle.capMs };
            }
            return result({ status: 'done', stop: 'max', misses: 0, detail: `The colour reflex reached its click cap (${maxClicks}); control returns to the planner.` });
          };
          const runUiaReflex = async (target: GuiReflexUiaTarget, current: GuiObservation): Promise<ReflexOutcome> => {
            const latencies: number[] = [];
            if (typeof backend.uiaFind !== 'function') {
              return { status: 'unsupported', hits: 0, misses: 1, latencies, detail: 'The active GUI driver does not provide a local uia_find reflex.' };
            }
            const guard = await reflexGuard();
            if (guard.interrupted) return { status: 'interrupted', hits: 0, misses: 0, latencies, reason: guard.interrupted };
            if (guard.paused) return { status: 'paused', hits: 0, misses: 0, latencies };
            const startedAt = now();
            const found: GuiUiaResult = await backend.uiaFind({
              name: target.name,
              exact: target.exact,
              ...(target.controlType ? { controlType: target.controlType } : {}),
              ...(current.windowId ? { windowId: current.windowId } : {}),
              maxResults: 1,
            });
            if (found.windowMatched === false || (current.windowId && found.windowId && found.windowId !== current.windowId)) {
              return {
                status: 'done', stop: 'window_changed', hits: 0, misses: 1, latencies,
                detail: `The active window changed before the UIA reflex (expected ${current.windowId ?? '?'}, current ${found.windowId ?? '?'}); control returns to the planner.`,
              };
            }
            const match = found.matches?.[0];
            if (!match) {
              // Feedback: attach the foreground window's actual interactive control names so the
              // VLM can pick a real localized name instead of guessing again.
              let detail = `No visible enabled control matches "${target.name.slice(0, 80)}"; control returns to the planner.`;
              if (typeof backend.uiaList === 'function') {
                try {
                  const listed = await backend.uiaList({ ...(current.windowId ? { windowId: current.windowId } : {}), maxControls: 48 });
                  if (listed && listed.windowMatched === false) {
                    return {
                      status: 'done', stop: 'window_changed', hits: 0, misses: 1, latencies,
                      detail: `The active window changed before the UIA reflex (expected ${current.windowId ?? '?'}, current ${listed.windowId ?? '?'}); control returns to the planner.`,
                    };
                  }
                  detail = buildUiaNotFoundFeedback(target.name, listed?.controls, {
                    allowSensitive: options.allowSensitive === true,
                    ...(typeof listed?.total === 'number' ? { total: listed.total } : {}),
                  });
                } catch { /* keep the base feedback when the control list is unavailable */ }
              }
              return { status: 'done', stop: 'not_found', hits: 0, misses: 1, latencies, detail };
            }
            if (!options.allowSensitive) {
              if (match.isPassword) {
                return {
                  status: 'blocked', hits: 0, misses: 0, latencies, code: 'GUI_CONFIRMATION_REQUIRED',
                  reason: 'The UIA reflex target is a password field (UIA IsPassword); owner confirmation is required (guiControl.allowSensitive).',
                };
              }
              const label = scanGuiReflexLabel(match.name || target.name);
              if (label.sensitive) {
                return {
                  status: 'blocked', hits: 0, misses: 0, latencies, code: 'GUI_CONFIRMATION_REQUIRED',
                  reason: `The UIA reflex target "${(match.name || target.name).slice(0, 60)}" is a sensitive control (${label.reasons.join(', ')}); owner confirmation is required (guiControl.allowSensitive).`,
                };
              }
            }
            const x = Math.round(Number.isFinite(match.centerX) ? match.centerX : match.x + match.width / 2);
            const y = Math.round(Number.isFinite(match.centerY) ? match.centerY : match.y + match.height / 2);
            const width = current.screen?.width;
            const height = current.screen?.height;
            if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || (width !== undefined && x >= width) || (height !== undefined && y >= height)) {
              return { status: 'done', stop: 'not_found', hits: 0, misses: 1, latencies, detail: 'The UIA control center is outside the screen bounds; control returns to the planner.' };
            }
            const clicked = await reflexClick(x, y);
            latencies.push(Math.max(0, now() - startedAt));
            if (!clicked.ok) {
              if (clicked.paused) return { status: 'paused', hits: 0, misses: 0, latencies };
              if (clicked.interrupted) return { status: 'interrupted', hits: 0, misses: 0, latencies, reason: clicked.interrupted };
              return { status: 'failed', hits: 0, misses: 0, latencies, error: clicked.error };
            }
            return { status: 'done', stop: 'clicked', hits: 1, misses: 0, latencies, detail: `clicked UIA control "${(match.name || target.name).slice(0, 60)}" at (${x}, ${y})` };
          };
          const applyReflexOutcome = (outcome: ReflexOutcome): void => {
            runTiming.reflexActions = (runTiming.reflexActions ?? 0) + 1;
            stepReflex.actions += 1;
            if (outcome.hits > 0) {
              runTiming.reflexHits = (runTiming.reflexHits ?? 0) + outcome.hits;
              stepReflex.hits += outcome.hits;
              stepExecuted += outcome.hits;
              executedActions += outcome.hits;
              runTiming.actionsExecuted = executedActions;
              stepTiming.actionsExecuted = stepExecuted;
            }
            if (outcome.misses > 0) {
              runTiming.reflexMisses = (runTiming.reflexMisses ?? 0) + outcome.misses;
              stepReflex.misses += outcome.misses;
            }
            for (const ms of outcome.latencies) {
              stepReflex.latencies.push(ms);
              stepReflex.totalMs += ms;
              reflexLatencies.push(ms);
              runTiming.reflexTotalMs = (runTiming.reflexTotalMs ?? 0) + ms;
              runTiming.reflexMedianMs = medianMs(reflexLatencies);
            }
          };
          try {
            const remaining = Math.max(1, deadline - now());
            deadlineTimer = setTimeout(() => {
              controller.abort(new AgentError('GUI_TIMEOUT', `gui_run timed out after the remaining ${Math.round(remaining)} ms while streaming the plan for step ${step}.`));
            }, remaining);
            const outer = options.signal;
            const onOuterAbort = (): void => controller.abort(outer?.reason ?? new DOMException('Cancelled.', 'AbortError'));
            if (outer) {
              if (outer.aborted) onOuterAbort();
              else outer.addEventListener('abort', onOuterAbort, { once: true });
              outerCleanup = () => outer.removeEventListener('abort', onOuterAbort);
            }
            runTiming.vlmCalls = (runTiming.vlmCalls ?? 0) + 1;
            stepReflex.vlmCalls += 1;
            const stream = planner.planStream!(planInput, { signal: controller.signal, onTiming, ...(options.coordSpace ? { coordSpace: options.coordSpace } : {}) });
            iterator = stream[Symbol.asyncIterator]();
            let staleCheckPending = true; // before the first action dispatch of this attempt

            streamLoop: for (;;) {
              check();
              if (now() > deadline) throw new AgentError('GUI_TIMEOUT', `gui_run timed out after ${timeoutMs} ms while streaming step ${step}.`);
              // Floating bar [일시정지] / [중단] between streamed lines without waiting for a tick.
              const guardNow = await readGuiInterrupt(backend);
              if (guardNow?.triggered) {
                throw new AgentError('GUI_USER_INTERRUPTED', `The local user stopped GUI control (${guardNow.reason ?? 'user_button'}); held inputs were released and the run was stopped.`);
              }
              if (guardNow?.paused) { pausedDuringStep = true; break; }
              let next: IteratorResult<GuiPlannerStreamEvent>;
              try {
                const outcome = await nextWithPauseCheck(iterator, controller.signal, backend, pausePollMs);
                if (outcome.kind === 'paused') { pausedDuringStep = true; break; }
                if (outcome.kind === 'stopped') {
                  throw new AgentError('GUI_USER_INTERRUPTED', `The local user stopped GUI control (${outcome.reason ?? 'user_button'}); held inputs were released and the run was stopped.`);
                }
                next = outcome.result;
              } catch (error) {
                if (controller.signal.aborted) throw controller.signal.reason ?? error;
                throw error;
              }
              if (next.done) break;
              const event = next.value;
              if (!event) continue;
              if (event.type === 'note') { if (event.text) stepNote = event.text.slice(0, 500); continue; }
              if (event.type === 'done') { stepDone = true; if (event.summary) stepNote = event.summary.slice(0, 500); break; }
              if (event.type === 'escalate') {
                stepEscalated = { code: 'GUI_PLANNER_ESCALATED', reason: event.reason || 'The GUI planner escalated to the controlling AI.' };
                break;
              }
              if (event.type === 'invalid') {
                stepEscalated = {
                  code: 'GUI_PLANNER_FAILED',
                  reason: `The GUI planner sent an invalid line (${event.message})${stepExecuted ? ` after ${stepExecuted} action(s) were executed` : ''}.`,
                  ...(stepExecuted ? { executedBeforeRejection: stepExecuted } : {}),
                };
                break;
              }
              if (event.type !== 'action' && event.type !== 'reflex_color' && event.type !== 'reflex_uia') continue;
              if (stepActions.length >= maxActionsPerStep) {
                stepEscalated = {
                  code: 'GUI_PLANNER_FAILED',
                  reason: `The GUI planner exceeded ${maxActionsPerStep} actions in step ${step}.`,
                  ...(stepExecuted ? { executedBeforeRejection: stepExecuted } : {}),
                };
                break;
              }

              // Stale-state probe before the first input of the step (actions and reflex lines).
              // Reflex lines re-scan the live frame, so only a changed active window makes them
              // stale; fixed-coordinate actions keep the strict frame + window check.
              if (staleCheckPending) {
                staleCheckPending = false;
                const reflexLine = event.type === 'reflex_color' || event.type === 'reflex_uia';
                let stale: StaleProbeResult = { stale: false, window: false };
                try { stale = await probeStaleState(backend, observation, reflexLine ? { windowOnly: true } : {}); } catch { /* probe failures never block */ }
                const decision = staleDecision(stale);
                if (decision === 'retry') { staleAgain = true; break; }
                if (decision === 'escalate') {
                  stepEscalated = {
                    code: 'GUI_STALE_STATE',
                    reason: `${stale.reason ?? 'The screen changed before acting.'} Re-observing and re-planning once was not enough.`,
                  };
                  break;
                }
                stepTiming.firstActionMs = now() - planStarted;
              }

              // Local reflex lines (CLICK_COLOR / CLICK_UIA): executed without a VLM round trip.
              if (event.type === 'reflex_color') {
                const target = event.target;
                const summary = `click_color(${target.rgb.join(',')},tol=${target.tolerance},min=${target.minPixels},max=${target.maxClicks})`;
                const outcome = await runColorReflex(target, observation);
                applyReflexOutcome(outcome);
                stepActions.push(`${summary}${outcome.hits ? ` -> ${outcome.hits} click(s)` : ''}${outcome.stop ? ` [${outcome.stop}]` : ''}`);
                if (outcome.detail) stepNote = outcome.detail.slice(0, 500);
                if (outcome.status === 'paused') { pausedDuringStep = true; break; }
                if (outcome.status === 'interrupted') {
                  throw new AgentError('GUI_USER_INTERRUPTED', outcome.reason ?? 'The local user interrupted GUI control; held inputs were released.');
                }
                if (outcome.status === 'failed') { stepFailed = true; stepFailureError = (outcome.error ?? 'GUI_ACTION_FAILED').slice(0, 200); break; }
                if (outcome.status === 'done' && outcome.stop === 'not_found' && outcome.hits === 0) {
                  stepUnrecoveredFailure = outcome.detail ?? 'The colour reflex found no matching target.';
                }
                // done (not_found / window_changed / sensitive / max) or unsupported: the colour reflex
                // hands control back to the VLM — close this stream, the next step re-observes and re-plans.
                break;
              }
              if (event.type === 'reflex_uia') {
                const target = event.target;
                const summary = `click_uia("${target.name.slice(0, 60)}"${target.controlType ? `,type=${target.controlType}` : ''})`;
                if (!options.allowSensitive) {
                  const labelFinding = scanGuiReflexLabel(target.name);
                  if (labelFinding.sensitive) {
                    stepActions.push(summary);
                    stepEscalated = {
                      code: 'GUI_CONFIRMATION_REQUIRED',
                      reason: `The planner proposed a sensitive UIA control (${labelFinding.reasons.join(', ')}) which the agent rejected; owner confirmation is required (guiControl.allowSensitive).`,
                      executedBeforeRejection: stepExecuted,
                    };
                    break;
                  }
                }
                const outcome = await runUiaReflex(target, observation);
                applyReflexOutcome(outcome);
                stepActions.push(`${summary}${outcome.hits ? ` -> ${outcome.hits} click(s)` : ''}${outcome.stop ? ` [${outcome.stop}]` : ''}`);
                if (outcome.status === 'blocked') {
                  stepEscalated = {
                    code: outcome.code ?? 'GUI_CONFIRMATION_REQUIRED',
                    reason: outcome.reason ?? 'The UIA reflex target needs owner confirmation.',
                    executedBeforeRejection: stepExecuted,
                  };
                  break;
                }
                if (outcome.status === 'paused') { pausedDuringStep = true; break; }
                if (outcome.status === 'interrupted') {
                  throw new AgentError('GUI_USER_INTERRUPTED', outcome.reason ?? 'The local user interrupted GUI control; held inputs were released.');
                }
                if (outcome.status === 'failed') { stepFailed = true; stepFailureError = (outcome.error ?? 'GUI_ACTION_FAILED').slice(0, 200); break; }
                if (outcome.status === 'done' && outcome.stop === 'clicked') continue; // keep reading this plan (DONE may follow)
                if (outcome.status === 'done' && outcome.stop === 'not_found') {
                  stepUnrecoveredFailure = outcome.detail ?? `No visible enabled control matches "${target.name.slice(0, 80)}"; control returns to the planner.`;
                }
                if (outcome.detail) stepNote = outcome.detail.slice(0, 500);
                // not_found / window_changed / unsupported: hand control back to the VLM.
                break;
              }
              const action = event.action;

              // Guards run on EVERY line BEFORE dispatch.
              if (!options.allowSensitive) {
                const finding = scanGuiSensitivity({ actions: [action] });
                if (finding.sensitive) {
                  stepActions.push(summarizeGuiAction(action));
                  stepEscalated = {
                    code: 'GUI_CONFIRMATION_REQUIRED',
                    reason: `The planner proposed a sensitive GUI action (${finding.reasons.join(', ')}) which the agent rejected; owner confirmation is required (guiControl.allowSensitive).`,
                    executedBeforeRejection: stepExecuted,
                  };
                  break;
                }
                const passwordGuard = await checkPasswordFieldTyping(backend, [action], false);
                if (passwordGuard.blocked) {
                  stepActions.push(summarizeGuiAction(action));
                  stepEscalated = {
                    code: 'GUI_CONFIRMATION_REQUIRED',
                    reason: passwordGuard.reason ?? 'A password field is focused; typing is blocked unless the owner allowed sensitive GUI actions.',
                    executedBeforeRejection: stepExecuted,
                  };
                  break;
                }
              }

              let report: Awaited<ReturnType<GuiRunner['execute']>>;
              try {
                report = await runner.execute([action], { stopOnError: true, allowSensitive: options.allowSensitive });
              } catch (error) {
                if ((error as { code?: string } | null)?.code === 'GUI_PAUSED') {
                  // Paused from the floating bar: drop the rest of this stream (never replay it).
                  pausedDuringStep = true;
                  break;
                }
                if ((error as { code?: string } | null)?.code === 'GUI_STALE_STATE') {
                  const decision = staleDecision({ stale: true, window: false, reason: error instanceof Error ? error.message : undefined });
                  if (decision === 'retry') { staleAgain = true; break; }
                  stepEscalated = { code: 'GUI_STALE_STATE', reason: error instanceof Error ? error.message : 'The screen changed before acting.' };
                  break;
                }
                throw error;
              }
              stepExecuted += report.outcomes.length;
              executedActions += report.outcomes.length;
              runTiming.actionsExecuted = executedActions;
              stepTiming.actionsExecuted = stepExecuted;
              stepActions.push(summarizeGuiAction(action));
              if (report.escalation) {
                stepEscalated = { code: report.escalation.code, reason: report.escalation.reason };
                break;
              }
              const failedOutcome = report.outcomes.find((item) => !item.ok);
              if (failedOutcome) {
                stepFailed = true;
                stepFailureError = (failedOutcome.error ?? 'GUI_ACTION_FAILED').slice(0, 200);
                break;
              }
            }
          } finally {
            if (deadlineTimer) clearTimeout(deadlineTimer);
            outerCleanup?.();
            await closeStream();
          }
        } else {
          // Buffered (non-streaming) planner: whole-batch guards keep the atomic semantics.
          runTiming.vlmCalls = (runTiming.vlmCalls ?? 0) + 1;
          stepReflex.vlmCalls += 1;
          const plan = await planWithLimits(planner, planInput, Math.max(1, deadline - now()), options.signal, options.coordSpace);
          stepTiming.ttftMs = now() - planStarted;
          stepTiming.streamTotalMs = now() - planStarted;
          stepNote = plan.note;
          stepDone = plan.done === true;
          const plannedActions = Array.isArray(plan.actions) ? plan.actions : [];
          if (plan.escalate) {
            stepEscalated = { code: 'GUI_PLANNER_ESCALATED', reason: plan.escalationReason ?? plan.note ?? 'The GUI planner escalated to the controlling AI.' };
          } else if (plan.done && !plannedActions.length) {
            // done without actions: finish after the common evaluation below.
          } else if (!plannedActions.length) {
            stepEscalated = { code: 'GUI_PLANNER_EMPTY', reason: 'The GUI planner returned no actions and did not mark the goal done.' };
          } else {
            const actions = parseGuiActions(plannedActions);
            const summaries = actions.map(summarizeGuiAction);
            if (!options.allowSensitive) {
              const finding = scanGuiSensitivity({ actions });
              if (finding.sensitive) {
                stepEscalated = { code: 'GUI_CONFIRMATION_REQUIRED', reason: `The planner proposed a sensitive GUI action (${finding.reasons.join(', ')}) which the agent rejected; owner confirmation is required (guiControl.allowSensitive).` };
                stepActions.push(...summaries);
              }
            }
            if (!stepEscalated) {
              const passwordGuard = options.allowSensitive === true ? { blocked: false } : await checkPasswordFieldTyping(backend, actions, false);
              if (passwordGuard.blocked) {
                stepEscalated = { code: 'GUI_CONFIRMATION_REQUIRED', reason: passwordGuard.reason ?? 'A password field is focused; typing is blocked unless the owner allowed sensitive GUI actions.' };
                stepActions.push(...summaries);
              }
            }
            if (!stepEscalated) {
              let stale: StaleProbeResult = { stale: false, window: false };
              try { stale = await probeStaleState(backend, observation); } catch { /* probe failures never block */ }
              const decision = staleDecision(stale);
              if (decision === 'retry') staleAgain = true;
              else if (decision === 'escalate') {
                stepEscalated = { code: 'GUI_STALE_STATE', reason: `${stale.reason ?? 'The screen changed before acting.'} Re-observing and re-planning once was not enough.` };
              } else {
                stepTiming.firstActionMs = now() - planStarted;
                let report: Awaited<ReturnType<GuiRunner['execute']>> | undefined;
                try {
                  report = await runner.execute(actions, { stopOnError: true, allowSensitive: options.allowSensitive });
                } catch (error) {
                  if ((error as { code?: string } | null)?.code === 'GUI_PAUSED') {
                    // Paused from the floating bar: the remaining batch is dropped, never replayed.
                    pausedDuringStep = true;
                  } else if ((error as { code?: string } | null)?.code === 'GUI_STALE_STATE') {
                    const again = staleDecision({ stale: true, window: false, reason: error instanceof Error ? error.message : undefined });
                    if (again === 'retry') staleAgain = true;
                    else stepEscalated = { code: 'GUI_STALE_STATE', reason: error instanceof Error ? error.message : 'The screen changed before acting.' };
                  } else throw error;
                }
                if (report) {
                  stepExecuted += report.outcomes.length;
                  executedActions += report.outcomes.length;
                  runTiming.actionsExecuted = executedActions;
                  stepTiming.actionsExecuted = stepExecuted;
                  stepActions.push(...summaries);
                  if (report.escalation) {
                    stepEscalated = { code: report.escalation.code, reason: report.escalation.reason };
                  } else {
                    const failedOutcome = report.outcomes.find((item) => !item.ok);
                    if (failedOutcome) {
                      stepFailed = true;
                      stepFailureError = (failedOutcome.error ?? 'GUI_ACTION_FAILED').slice(0, 200);
                    }
                  }
                }
              }
            }
          }
        }

        if (pausedDuringStep) {
          // [일시정지]: the stream was aborted and its queued actions dropped. Wait for [재개]
          // (resume) without counting a failure, step or retry; [중단] while paused is a hard stop.
          runTiming.pauses = (runTiming.pauses ?? 0) + 1;
          const waited = await waitWhilePaused(backend, now, deadline, check, pausePollMs);
          if (waited.kind === 'interrupted') {
            throw new AgentError('GUI_USER_INTERRUPTED', `The local user stopped GUI control (${waited.reason ?? 'user_button'}); held inputs were released and the run was stopped.`);
          }
          if (waited.kind === 'timeout') {
            return finish({ status: 'timeout', steps: step, reason: `gui_run timed out after ${timeoutMs} ms while paused by the local user.` });
          }
          // Resumed: hand control back to the AI with a FRESH observation and a fresh plan.
          pausedResumed = true;
        }

        // Merge this attempt's timing into the run-level breakdown.
        if (stepTiming.httpMs !== undefined && runTiming.httpMs === undefined) runTiming.httpMs = stepTiming.httpMs;
        if (stepTiming.ttftMs !== undefined && runTiming.ttftMs === undefined) runTiming.ttftMs = stepTiming.ttftMs;
        if (stepTiming.firstActionMs !== undefined && runTiming.firstActionMs === undefined) runTiming.firstActionMs = stepTiming.firstActionMs;
        if (stepTiming.streamTotalMs !== undefined) runTiming.streamTotalMs = (runTiming.streamTotalMs ?? 0) + stepTiming.streamTotalMs;
        if (stepTiming.tokenChunks !== undefined) runTiming.tokenChunks = (runTiming.tokenChunks ?? 0) + stepTiming.tokenChunks;
        if (stepTiming.fallbackNonStreaming) runTiming.fallbackNonStreaming = true;

        if (pausedResumed) {
          // Re-observe the fresh screen and re-plan from current state in the same step.
          const refreshed = await observeStep(step, 're-observing after resume in step', true);
          if ('status' in refreshed) return refreshed;
          observation = refreshed;
          continue;
        }

        if (staleAgain) {
          const refreshed = await observeStep(step, 're-observing step');
          if ('status' in refreshed) return refreshed;
          observation = refreshed;
          continue; // re-plan once with the fresh frame
        }

        // False-DONE guard: a DONE emitted while the last action is an unrecovered failure
        // ([not_found] / failed action) is not accepted on the spot. The loop re-observes and
        // re-plans once so the goal is confirmed by a fresh observation; a hard run-level cap
        // (GUI_FALSE_DONE_GUARD.maxRejectionsPerRun) keeps a stuck planner from looping.
        const failedThisStep = stepFailed || !!stepUnrecoveredFailure;
        const failureDetail = stepUnrecoveredFailure ?? (stepFailed ? (stepFailureError ?? 'The previous GUI action failed.') : undefined);
        // Any successful action after the failure recovers it (no confirmation needed then).
        if (!failedThisStep && stepExecuted > 0) unrecoveredFailure = undefined;
        let rejectedDone: string | undefined;
        if (stepDone) {
          if (failedThisStep && failureDetail && doneRejections < GUI_FALSE_DONE_GUARD.maxRejectionsPerRun) {
            // DONE in the same step as a failure (buffered plan): never accept it directly.
            rejectedDone = failureDetail;
            doneRejections += 1;
            stepDone = false;
          } else if (unrecoveredFailure && !failedThisStep
            && unrecoveredFailure.rejected < GUI_FALSE_DONE_GUARD.maxRejectionsPerFailure
            && doneRejections < GUI_FALSE_DONE_GUARD.maxRejectionsPerRun) {
            rejectedDone = unrecoveredFailure.detail;
            unrecoveredFailure.rejected += 1;
            doneRejections += 1;
            stepDone = false;
          } else {
            unrecoveredFailure = undefined;
          }
        }
        if (failedThisStep && failureDetail) {
          unrecoveredFailure = { step, detail: failureDetail.slice(0, 400), rejected: rejectedDone ? 1 : 0 };
        }
        if (rejectedDone) {
          const claimed = stepNote ? ` Planner said DONE: "${stepNote.slice(0, 160)}"` : ' Planner said DONE.';
          stepNote = `DONE was not accepted because the previous action did not succeed (${rejectedDone.slice(0, 200)}). Observe the fresh screen and confirm the goal is achieved or retry.${claimed}`;
        }

        const stepEntry: GuiPlanHistoryEntry = {
          step,
          actions: stepActions,
          ok: false,
          screenHash: observation.screenHash,
          changed: observation.changed,
          ...(stepNote ? { note: stepNote.slice(0, 500) } : {}),
          ...(staleRetryUsed ? { staleRetry: true } : {}),
          ...(rejectedDone ? { doneRejected: true } : {}),
          timing: {
            ...stepTiming,
            actionsExecuted: stepExecuted,
            ...(stepReflex.vlmCalls ? { vlmCalls: stepReflex.vlmCalls } : {}),
            ...(stepReflex.actions ? {
              reflexActions: stepReflex.actions,
              reflexHits: stepReflex.hits,
              reflexMisses: stepReflex.misses,
              reflexTotalMs: stepReflex.totalMs,
              ...(stepReflex.latencies.length ? { reflexMedianMs: medianMs(stepReflex.latencies) } : {}),
            } : {}),
          },
        };
        if (stepEscalated) {
          stepEntry.error = stepEscalated.code;
          if (stepEscalated.executedBeforeRejection !== undefined) stepEntry.executedBeforeRejection = stepEscalated.executedBeforeRejection;
          history.push(stepEntry);
          return finish({ status: 'escalated', steps: step, escalationCode: stepEscalated.code, reason: stepEscalated.reason });
        }
        if (stepFailed) {
          stepEntry.error = stepFailureError;
          history.push(stepEntry);
          if (stepDone) return finish({ status: 'done', steps: step, reason: stepNote });
          break; // failed action: observe again and try the next step
        }
        stepEntry.ok = true;
        history.push(stepEntry);
        if (stepDone) return finish({ status: 'done', steps: step, reason: stepNote });
        // Actions executed but no DONE yet: observe again and continue with the next step.
        break;
      }
    }
    return finish({ status: 'max_steps', steps: maxSteps, reason: `gui_run reached the maxSteps limit (${maxSteps}) before the planner reported the goal done.` });
  } catch (error) {
    if ((error as { code?: string } | null)?.code === 'GUI_USER_INTERRUPTED') {
      // The local user took over (double Esc or physical mouse movement): release held inputs,
      // stop the run immediately and never retry or fight the user.
      try { await backend.releaseAllInputs(); } catch { /* best effort */ }
      history.push({
        step: Math.max(1, history.length + 1), actions: [], ok: false,
        ...(lastObservation ? { screenHash: lastObservation.screenHash, changed: lastObservation.changed } : {}),
        error: 'GUI_USER_INTERRUPTED',
        note: 'The local user interrupted GUI control; the run stopped without retrying and held inputs were released.',
      });
      return finish({
        status: 'interrupted', steps: history.length, escalationCode: 'GUI_USER_INTERRUPTED',
        reason: error instanceof Error ? error.message : 'The local user interrupted GUI control; held inputs were released.',
      });
    }
    if (isAbortLike(error)) {
      try { await backend.releaseAllInputs(); } catch { /* best effort */ }
      return finish({ status: 'cancelled', steps: history.length, reason: 'gui_run was cancelled; held inputs were released.' });
    }
    if ((error as { code?: string } | null)?.code === 'GUI_TIMEOUT') {
      try { await backend.releaseAllInputs(); } catch { /* best effort */ }
      return finish({ status: 'timeout', steps: history.length, reason: `gui_run timed out after ${timeoutMs} ms; held inputs were released.` });
    }
    const message = error instanceof Error ? error.message : String(error);
    const code = (error as { code?: string } | null)?.code;
    return finish({ status: 'error', steps: history.length, reason: `${code ? code + ': ' : ''}${message.slice(0, 600)}` });
  }
}
