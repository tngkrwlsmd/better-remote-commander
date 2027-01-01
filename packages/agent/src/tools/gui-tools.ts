/**
 * GUI direct-control tools (device side).
 *
 *   gui_observe - read-only screen observation (frame id/hash, screen metadata, compressed frame,
 *                 cropped ROI or opt-in dirty-rect diff metadata)
 *   gui_act     - deterministic batch input control (compact strings or structured actions);
 *                 no local VLM is required
 *   gui_run     - autonomous observe/plan/act loop (requires explicit maxSteps/timeoutMs and a
 *                 configured planner; added in the final phase)
 *
 * The Agent enforces its own permission policy (runtime/gui-policy.ts) on top of the Relay's
 * connection-scope check: observe / input control / autonomous run / sensitive actions are
 * separate switches, GUI control is off by default, and sensitive actions are rejected unless
 * the owner allowed them.
 */
import { z } from 'zod';
import type { ContentBlock, ToolResult } from 'brc-shared';
import { GUI_LIMITS, scanGuiSensitivity } from 'brc-shared';
import { checkCancelled, getCallContext } from '../context.js';
import { maxResultFrameBytes } from '../transport/result-budget.js';
import { guiRedactionOf, markGuiRedactedResult, observationPrivacyOf } from '../transport/gui-redaction.js';
import { AgentError, result } from '../runtime/errors.js';
import { GuiActionSchema } from '../runtime/gui-actions.js';
import { parseGuiActions } from '../runtime/gui-action-parser.js';
import { loadGuiPolicy, type GuiPolicy } from '../runtime/gui-policy.js';
import { guiRunner } from '../runtime/gui-runner.js';
import { guiPlanner } from '../runtime/gui-planner.js';
import { runGuiLoop } from '../runtime/gui-loop.js';
import {
  guiBackend, checkPasswordFieldTyping, type GuiActionOutcome, type GuiBackend, type GuiCapabilities, type GuiFrameImage, type GuiImageDelivery, type GuiObservation, type GuiObserveRequest, type GuiOverlayInfo, type GuiRect, type GuiTiming,
} from '../runtime/gui-drivers/index.js';

const IntCoord = z.number().int().min(0).max(100_000);

export const GuiRunArgsSchema = z.object({
  goal: z.string().min(1).max(2000).describe('What the planner should accomplish on the desktop, e.g. "Open Settings and turn on Dark mode".'),
  maxSteps: z.number().int().min(1).max(GUI_LIMITS.maxSteps).describe('REQUIRED hard limit on observe/plan/act steps (1-50).'),
  timeoutMs: z.number().int().min(GUI_LIMITS.minTimeoutMs).max(GUI_LIMITS.maxTimeoutMs).describe('REQUIRED hard time limit in milliseconds (1000-300000).'),
  observeMode: z.enum(['hybrid', 'tree', 'image']).default('hybrid').describe('Observation mode for each planning round.'),
  repeatLimit: z.number().int().min(1).max(GUI_LIMITS.maxRepeatLimit).default(GUI_LIMITS.defaultRepeatLimit).describe('Stop and escalate when the same (screen, action) repeats beyond this count (default 3).'),
}).strict();

export const GuiRegionSchema = z.object({
  x: IntCoord, y: IntCoord,
  width: z.number().int().min(1).max(10_000),
  height: z.number().int().min(1).max(10_000),
}).strict();

export const GuiObserveArgsSchema = z.object({
  mode: z.enum(['hybrid', 'tree', 'image']).default('hybrid').describe('hybrid/tree prefer the accessibility tree and fall back to an image; image captures a screenshot.'),
  sinceFrameId: z.string().min(1).max(120).optional().describe('Previous frameId; the result reports whether the screen changed, the changed UI element delta (tree mode) and enables diff delivery.'),
  includeImage: z.boolean().default(true).describe('Include the compressed screenshot (false returns frame metadata only).'),
  region: GuiRegionSchema.optional().describe('ROI delivery: return only this region of the screen as a compressed image (default delivery for external MCP clients alongside full frames).'),
  diff: z.boolean().default(false).describe('Dedicated VLM servers only (opt-in on the agent with BRC_GUI_ALLOW_DIFF=1): return the full base frame (sinceFrameId) plus dirty-rect metadata.'),
  maxElements: z.number().int().min(1).max(GUI_LIMITS.maxObservationElements).default(100).describe('Maximum UI-tree elements returned in tree/hybrid mode.'),
}).strict();

export const GuiActArgsSchema = z.object({
  actions: z.array(z.union([GuiActionSchema, z.string().min(1).max(2000)])).min(1).max(GUI_LIMITS.maxActionsPerCall)
    .describe('Actions in order: structured objects or compact strings (C x y, DC x y, T "text", K ctrl+c, S dy, W ms, D x1 y1 x2 y2, ...).'),
  stopOnError: z.boolean().default(true).describe('Stop the batch at the first failed action (default true).'),
  observe: z.boolean().default(true).describe('Capture the final screen state after the batch.'),
  expectedFrameId: z.string().min(1).max(120).optional().describe('Stale-state guard: reject the batch if the current frameId differs (from gui_observe).'),
  expectedWindowId: z.string().min(1).max(200).optional().describe('Stale-state guard: reject the batch if the active window differs (needs a driver that reports windowId).'),
  stalePolicy: z.enum(['exact', 'window']).default('exact').describe('How the stale-state guard compares the screen: exact (default) requires the frameId to match exactly; window ignores frameId changes and only verifies the active window (expectedWindowId, or the window recorded for expectedFrameId by gui_observe).'),
  keepArmed: z.boolean().default(true).describe('Keep the control session armed after the batch (default true): the visible AI control bar/cursor and Esc×2 / mouse-move guard stay on across gui_act and gui_observe calls for a 45 s idle lease refreshed on every call. Set false (or send a structured {type:"disarm"} action) to end the session and hide the overlay.'),
}).strict();

export function guiError(code: string, message: string, extra: Record<string, unknown> = {}): ToolResult {
  const data: Record<string, unknown> = { status: 'error', ...extra, error: { code, message, retryable: false } };
  return { isError: true, content: [{ type: 'text', text: `${code}: ${message}` }], structuredContent: data };
}

function messageOf(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 800);
}

export function policyFailure(policy: GuiPolicy, tool: 'observe' | 'act' | 'run'): ToolResult | undefined {
  if (!policy.enabled) {
    return guiError('GUI_DISABLED', 'GUI control is disabled on this device. The owner can enable it in the agent config (guiEnabled: true) or with BRC_GUI_ENABLED=1.');
  }
  if (tool === 'observe' && !policy.observe) return guiError('GUI_OBSERVE_DISABLED', 'GUI screen observation is disabled by the agent config (guiControl.observe).');
  if (tool === 'act' && !policy.act) return guiError('GUI_ACT_DISABLED', 'GUI input control is disabled by the agent config (guiControl.act).');
  if (tool === 'run' && !policy.run) return guiError('GUI_RUN_DISABLED', 'Autonomous gui_run is disabled by the agent config. Enable guiControl.run=true (or BRC_GUI_RUN=1) and configure a GUI planner first.');
  return undefined;
}

type Ready = { backend: GuiBackend; capabilities: GuiCapabilities };
export async function requireGuiBackend(): Promise<Ready | { failure: ToolResult }> {
  const backend = guiBackend();
  let capabilities: GuiCapabilities;
  try { capabilities = await backend.capabilities(); }
  catch (error) { return { failure: guiError('GUI_UNAVAILABLE', `GUI driver capability check failed: ${messageOf(error)}`) }; }
  if (capabilities.status === 'needs-user') {
    return { failure: guiError('GUI_NEEDS_USER', capabilities.userAction ?? capabilities.reason ?? 'GUI access needs a user action on this device.', { capabilities, userAction: capabilities.userAction }) };
  }
  if (capabilities.status !== 'ready') {
    return { failure: guiError('GUI_UNSUPPORTED', capabilities.reason ?? 'GUI control is not supported on this device.', { capabilities, userAction: capabilities.userAction }) };
  }
  return { backend, capabilities };
}

// ---------------------------------------------------------------------------
// Control-session lease (P0-2): the visible `AI 제어 중` bar, AI cursor and Esc×2/mouse-move
// guard stay armed between gui_act / gui_observe calls and end on [중단]/Esc×2/mouse-move, an
// explicit disarm action, keepArmed:false, or 45 s of inactivity.
// ---------------------------------------------------------------------------
const DEFAULT_GUI_SESSION_LEASE_MS = 45_000;

interface GuiSessionState {
  backend: GuiBackend;
  armed: boolean;
  expiresAt: number;
  leaseMs: number;
  timer?: NodeJS.Timeout;
}

let guiSession: GuiSessionState | undefined;

export function guiSessionLeaseMs(): number {
  const raw = Number.parseInt(process.env.BRC_GUI_SESSION_LEASE_MS ?? '', 10);
  if (Number.isFinite(raw) && raw >= 50) return Math.max(50, Math.min(300_000, raw));
  return DEFAULT_GUI_SESSION_LEASE_MS;
}

function clearSessionTimer(session: GuiSessionState): void {
  if (session.timer) { clearTimeout(session.timer); session.timer = undefined; }
}

function scheduleSessionExpiry(session: GuiSessionState): void {
  clearSessionTimer(session);
  const delay = Math.max(1, session.expiresAt - Date.now());
  session.timer = setTimeout(() => { void expireGuiSession(session); }, delay);
  session.timer.unref?.();
}

async function expireGuiSession(session: GuiSessionState): Promise<void> {
  if (guiSession !== session) return;
  if (Date.now() < session.expiresAt) { scheduleSessionExpiry(session); return; }
  try {
    if (typeof session.backend.interruptStatus === 'function') {
      const status = await session.backend.interruptStatus();
      if (guiSession !== session) return;
      if (status.triggered === true) { await endGuiSession(session.backend); return; }
      // A paused bar stays up for [재개] / [중단] until the owner acts.
      if (status.paused === true) { session.expiresAt = Date.now() + session.leaseMs; scheduleSessionExpiry(session); return; }
    }
  } catch { /* fall through: expiry still disarms */ }
  await endGuiSession(session.backend);
}

async function endGuiSession(backend: GuiBackend): Promise<void> {
  const session = guiSession;
  if (!session || session.backend !== backend) return;
  clearSessionTimer(session);
  guiSession = undefined;
  if (typeof backend.disarmInterrupt === 'function') {
    try { await backend.disarmInterrupt(); } catch { /* best effort */ }
  }
}

function noteGuiSessionDisarmed(backend: GuiBackend): void {
  const session = guiSession;
  if (!session || session.backend !== backend) return;
  clearSessionTimer(session);
  guiSession = undefined;
}

async function ensureGuiSession(backend: GuiBackend, leaseMs: number): Promise<GuiSessionState | undefined> {
  if (guiSession && guiSession.backend !== backend) await endGuiSession(guiSession.backend);
  if (typeof backend.armInterrupt !== 'function') return undefined;
  if (guiSession?.backend === backend && guiSession.armed) {
    refreshGuiSession(backend, leaseMs);
    return guiSession;
  }
  let armed = false;
  try {
    const outcome = await backend.armInterrupt(leaseMs) as { armed?: boolean } | undefined;
    armed = !outcome || outcome.armed !== false;
  } catch { armed = false; }
  if (!armed) { noteGuiSessionDisarmed(backend); return undefined; }
  const session: GuiSessionState = { backend, armed: true, expiresAt: Date.now() + leaseMs, leaseMs };
  guiSession = session;
  scheduleSessionExpiry(session);
  return session;
}

function refreshGuiSession(backend: GuiBackend, leaseMs = guiSessionLeaseMs()): void {
  const session = guiSession;
  if (!session || session.backend !== backend || !session.armed) return;
  session.expiresAt = Date.now() + leaseMs;
  scheduleSessionExpiry(session);
}

/** Test helper: drop any tracked control-session lease without calling the backend. */
export function resetGuiSessionState(): void {
  if (guiSession) clearSessionTimer(guiSession);
  guiSession = undefined;
}

/** Current overlay/guard state for result reporting (armed + visible). */
async function collectOverlayInfo(backend: GuiBackend): Promise<GuiOverlayInfo | undefined> {
  if (typeof backend.interruptStatus !== 'function') return undefined;
  let status;
  try { status = await backend.interruptStatus(); } catch { return undefined; }
  const session = guiSession && guiSession.backend === backend ? guiSession : undefined;
  const armed = session ? session.armed && status.triggered !== true : status.armed === true;
  const overlay = status.overlay;
  const visible = overlay ? overlay.controlBarVisible === true || overlay.cursorVisible === true : armed;
  return {
    armed,
    visible: armed && visible,
    ...(overlay ? {
      controlBarVisible: overlay.controlBarVisible === true,
      cursorVisible: overlay.cursorVisible === true,
      barState: overlay.barState,
    } : {}),
    ...(status.paused ? { paused: true } : {}),
  };
}

/** Observation for the model: metadata only in structuredContent; image bytes as an MCP image block. */
export function publicObservation(observation: GuiObservation): Record<string, unknown> {
  const { image: _image, ...rest } = observation;
  return rest;
}

/** Typed text is redacted from the echoed action list: the model already knows what it sent. */
export function redactGuiOutcome(outcome: GuiActionOutcome): Record<string, unknown> {
  const action = outcome.action as unknown as Record<string, unknown>;
  const redacted = action && action.type === 'type' && typeof action.text === 'string'
    ? { ...action, text: `<${action.text.length} chars redacted>` }
    : action;
  return { ...outcome, action: redacted };
}

/**
 * Build a GUI tool result and guarantee its serialized WebSocket frame stays under the agent
 * result budget (512 KiB): drop the image first, then UI-tree/diff metadata, then old history.
 */
export function finalizeGuiResult(summary: Record<string, unknown>, image: GuiFrameImage | undefined, isError = false): ToolResult {
  const limit = maxResultFrameBytes();
  const build = (data: Record<string, unknown>, img: GuiFrameImage | undefined): ToolResult => {
    const content: ContentBlock[] = [{ type: 'text', text: JSON.stringify(data) }];
    if (img?.data) content.push({ type: 'image', data: img.data, mimeType: img.mimeType });
    return { content, ...(isError ? { isError: true } : {}), structuredContent: data };
  };
  let data = summary;
  let img = image;
  let out = build(data, img);
  if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= limit) return out;
  const observationOf = (d: Record<string, unknown>): Record<string, unknown> | undefined =>
    d.observation && typeof d.observation === 'object' && !Array.isArray(d.observation) ? d.observation as Record<string, unknown> : undefined;
  if (img) {
    img = undefined;
    const obs = observationOf(data);
    data = {
      ...data, image: { included: false, omitted: 'frame_budget' },
      ...(obs ? {
        observation: {
          ...obs,
          ...(obs.imageMeta && typeof obs.imageMeta === 'object' ? { imageMeta: { ...(obs.imageMeta as Record<string, unknown>), omitted: 'frame_budget' } } : {}),
          notes: [...((Array.isArray(obs.notes) ? obs.notes as string[] : [])), 'Image omitted to stay under the 512 KiB result frame budget.'],
        },
      } : {}),
    };
    out = build(data, img);
    if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= limit) return out;
  }
  const obs = observationOf(data);
  if (obs && (obs.tree || obs.diff)) {
    const { tree, diff, ...rest } = obs;
    data = {
      ...data,
      observation: {
        ...rest,
        ...(tree ? { treeOmitted: 'frame_budget', treeTruncated: true } : {}),
        ...(diff && typeof diff === 'object' ? { diff: { baseFrameId: (diff as Record<string, unknown>).baseFrameId, changed: (diff as Record<string, unknown>).changed, note: 'diff_metadata_omitted_for_frame_budget' } } : {}),
      },
    };
    out = build(data, img);
    if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= limit) return out;
  }
  if (Array.isArray(data.history) && data.history.length > 5) {
    data = { ...data, history: data.history.slice(-5), historyOmitted: true };
    out = build(data, img);
    if (Buffer.byteLength(JSON.stringify(out), 'utf8') <= limit) return out;
  }
  const minimal = {
    status: typeof data.status === 'string' ? data.status : 'ok', omitted: 'frame_budget',
    error: data.error ?? { code: 'RESULT_TOO_LARGE', message: 'GUI metadata exceeded the 512 KiB result frame budget.', retryable: false },
  };
  return build(minimal, undefined);
}

export function observationResult(observation: GuiObservation, extra: Record<string, unknown> = {}, isError = false): ToolResult {
  const image: GuiFrameImage | undefined = observation.image;
  const summary: Record<string, unknown> = {
    ...extra,
    observation: publicObservation(observation),
    ...(image ? { image: { included: true, mimeType: image.mimeType, width: image.width, height: image.height, encodedBytes: image.encodedBytes } } : {}),
  };
  const output = finalizeGuiResult(summary, image, isError);
  const privacy = observationPrivacyOf(observation);
  return privacy ? markGuiRedactedResult(output, { imageRedacted: privacy.imageRedacted }) : output;
}

/** Attach per-stage timings to a GUI tool result as `_meta.guiTiming` (ms, rounded to 0.01). */
export function withGuiTiming(output: ToolResult, timing: GuiTiming): ToolResult {
  const clean: Record<string, number> = {};
  for (const [key, value] of Object.entries(timing)) {
    if (typeof value === 'number' && Number.isFinite(value)) clean[key] = Math.round(value * 100) / 100;
  }
  if (!Object.keys(clean).length) return output;
  const attested = guiRedactionOf(output);
  const timed: ToolResult = { ...output, _meta: { ...(output._meta ?? {}), guiTiming: clean } };
  return attested ? markGuiRedactedResult(timed, attested) : timed;
}

/** Compare the freshly observed state with the caller's expected state before any input is sent. */
export function staleStateError(
  current: Pick<GuiObservation, 'frameId' | 'windowId' | 'screenHash'>,
  expected: { expectedFrameId?: string; expectedWindowId?: string },
): ToolResult | undefined {
  if (expected.expectedFrameId && current.frameId !== expected.expectedFrameId) {
    return guiError('GUI_STALE_STATE', `The screen changed before the action: expected frameId ${expected.expectedFrameId}, current frameId ${current.frameId}. Call gui_observe again and re-plan.`, {
      expected: { frameId: expected.expectedFrameId },
      current: { frameId: current.frameId, windowId: current.windowId ?? null, screenHash: current.screenHash },
    });
  }
  if (expected.expectedWindowId) {
    if (!current.windowId) {
      return guiError('GUI_STALE_STATE', 'expectedWindowId cannot be verified: this driver does not report the active window. Call gui_observe and retry without expectedWindowId.', {
        expected: { windowId: expected.expectedWindowId },
        current: { frameId: current.frameId, windowId: null },
      });
    }
    if (current.windowId !== expected.expectedWindowId) {
      return guiError('GUI_STALE_STATE', `The active window changed before the action: expected ${expected.expectedWindowId}, current ${current.windowId}. Call gui_observe again and re-plan.`, {
        expected: { windowId: expected.expectedWindowId },
        current: { frameId: current.frameId, windowId: current.windowId },
      });
    }
  }
  return undefined;
}

export async function handleGuiObserve(raw: unknown): Promise<ToolResult> {
  const args = GuiObserveArgsSchema.parse(raw);
  const policy = await loadGuiPolicy();
  const denied = policyFailure(policy, 'observe');
  if (denied) return denied;
  if (args.diff && args.region) throw new AgentError('INVALID_ARGUMENT', 'Choose either diff frames or a region (ROI), not both.');
  if (!args.includeImage && (args.diff || args.region)) throw new AgentError('INVALID_ARGUMENT', 'ROI and diff deliveries need includeImage=true.');
  if (args.diff) {
    if (process.env.BRC_GUI_ALLOW_DIFF !== '1') {
      return guiError('GUI_DIFF_NOT_ENABLED', 'Differential frames (full base frame + dirty rects) are opt-in for dedicated VLM servers: set BRC_GUI_ALLOW_DIFF=1 on the agent. External MCP clients should use the default full frame or a region (ROI).');
    }
    if (!args.sinceFrameId) throw new AgentError('INVALID_ARGUMENT', 'diff delivery requires sinceFrameId from a previous observation.');
  }
  const ready = await requireGuiBackend();
  if ('failure' in ready) return ready.failure;
  checkCancelled();
  const delivery: GuiImageDelivery = args.diff ? 'diff' : args.region ? 'roi' : 'full';
  const request: GuiObserveRequest = {
    mode: args.mode, includeImage: args.includeImage, maxElements: args.maxElements,
    ...(args.sinceFrameId ? { sinceFrameId: args.sinceFrameId } : {}),
    ...(delivery !== 'full' ? { imageDelivery: delivery } : {}),
    ...(args.region ? { roi: args.region as GuiRect } : {}),
  };
  try {
    const observeStarted = Date.now();
    const observation = await guiRunner(ready.backend).observe(request);
    const observeMs = Date.now() - observeStarted;
    refreshGuiSession(ready.backend);
    const overlay = await collectOverlayInfo(ready.backend);
    return withGuiTiming(observationResult(observation, { status: 'ok', driver: ready.capabilities.driver, ...(overlay ? { overlay } : {}) }), { ...(observation.timing ?? {}), observeMs });
  } catch (error) {
    checkCancelled();
    if (error instanceof AgentError) throw error;
    return guiError('GUI_CAPTURE_FAILED', `Screen observation failed: ${messageOf(error)}`, { driver: ready.capabilities.driver });
  }
}

export async function handleGuiAct(raw: unknown): Promise<ToolResult> {
  const args = GuiActArgsSchema.parse(raw);
  const policy = await loadGuiPolicy();
  const denied = policyFailure(policy, 'act');
  if (denied) return denied;
  const actions = parseGuiActions(args.actions);
  const finding = scanGuiSensitivity({ actions });
  if (finding.sensitive && !policy.allowSensitive) {
    return guiError('GUI_CONFIRMATION_REQUIRED', `Sensitive GUI action rejected (${finding.reasons.join(', ')}). Ask the owner to confirm, then enable guiControl.allowSensitive (or BRC_GUI_ALLOW_SENSITIVE=1) on the agent.`, { reasons: finding.reasons });
  }
  const ready = await requireGuiBackend();
  if ('failure' in ready) return ready.failure;
  const runner = guiRunner(ready.backend);

  // Focused password-field guard (UIA IsPassword): block typing before any keystroke is sent.
  const passwordGuard = await checkPasswordFieldTyping(ready.backend, actions, policy.allowSensitive);
  if (passwordGuard.blocked) {
    return guiError('GUI_CONFIRMATION_REQUIRED', passwordGuard.reason ?? 'A password field is focused; typing is blocked unless the owner allowed sensitive GUI actions.', { reasons: ['gui_secret_input'], passwordField: true });
  }

  // Pre-action screen state validation: compare the current state before any input is sent.
  // A driver with a cheap probe() (windows-native) verifies expectedWindowId without a screenshot.
  let baseline: GuiObservation | undefined;
  let preCheckMs: number | undefined;
  if (args.expectedFrameId || args.expectedWindowId) {
    const preCheckStarted = Date.now();
    const windowOnly = args.stalePolicy === 'window';
    let current: Pick<GuiObservation, 'frameId' | 'windowId' | 'screenHash'>;
    const preferProbe = typeof ready.backend.probe === 'function' && (windowOnly || (!args.expectedFrameId && args.expectedWindowId));
    if (preferProbe) {
      try {
        const probe = await ready.backend.probe!();
        current = { frameId: probe.frameId ?? '', windowId: probe.windowId, screenHash: probe.screenHash ?? '' };
      } catch (error) {
        if (error instanceof AgentError) throw error;
        return guiError('GUI_CAPTURE_FAILED', `Screen state could not be verified before acting: ${messageOf(error)}`);
      }
    } else {
      try { baseline = await runner.observe({ mode: 'image', includeImage: false }); }
      catch (error) {
        if (error instanceof AgentError) throw error;
        return guiError('GUI_CAPTURE_FAILED', `Screen state could not be verified before acting: ${messageOf(error)}`);
      }
      current = baseline;
    }
    preCheckMs = Date.now() - preCheckStarted;
    if (windowOnly) {
      // window policy: frameId changes (clock, cursor, spinner) are ignored; only the active window matters.
      const expectedWindow = args.expectedWindowId
        ?? (args.expectedFrameId ? runner.frameWindowId(args.expectedFrameId) : undefined)
        ?? (baseline ? current.windowId : undefined);
      if (expectedWindow) {
        if (!current.windowId) {
          return guiError('GUI_STALE_STATE', 'The active window cannot be verified: this driver does not report the active window. Call gui_observe and retry, or use stalePolicy exact.', {
            expected: { windowId: expectedWindow }, current: { frameId: current.frameId, windowId: null },
          });
        }
        if (current.windowId !== expectedWindow) {
          return guiError('GUI_STALE_STATE', `The active window changed before the action: expected ${expectedWindow}, current ${current.windowId}. Call gui_observe again and re-plan.`, {
            expected: { windowId: expectedWindow }, current: { frameId: current.frameId, windowId: current.windowId, screenHash: current.screenHash },
          });
        }
      } else if (args.expectedFrameId && current.frameId !== args.expectedFrameId) {
        // No window information is available at all: fall back to the exact frameId guard.
        const stale = staleStateError(current, args);
        if (stale) return stale;
      }
    } else {
      const stale = staleStateError(current, args);
      if (stale) return stale;
    }
  }

  // Control-session lease (P0-2): keep the visible control bar/cursor and Esc×2 guard armed
  // across calls unless the caller ends the session (keepArmed:false or a {type:"disarm"} action).
  const containsDisarm = actions.some((action) => action.type === 'disarm');
  const leaseMs = guiSessionLeaseMs();
  const keepSession = args.keepArmed && !containsDisarm;
  if (keepSession) await ensureGuiSession(ready.backend, leaseMs);
  const backendOptions = { keepArmed: keepSession, leaseMs };

  const executeStarted = Date.now();
  let report: Awaited<ReturnType<typeof runner.execute>>;
  try {
    report = await runner.execute(actions, { stopOnError: args.stopOnError, allowSensitive: policy.allowSensitive, backendOptions });
  } catch (error) {
    if (error instanceof AgentError && error.code === 'GUI_USER_INTERRUPTED') {
      // The local user took over ([중단]/Esc×2/mouse-move): the control session ends; never retry.
      noteGuiSessionDisarmed(ready.backend);
      const overlay = await collectOverlayInfo(ready.backend);
      return withGuiTiming(
        guiError('GUI_USER_INTERRUPTED', error.message, { status: 'interrupted', interrupted: true, ...(overlay ? { overlay } : {}) }),
        { ...(preCheckMs !== undefined ? { preCheckMs } : {}), executeMs: Date.now() - executeStarted },
      );
    }
    if (error instanceof AgentError && error.code === 'GUI_PAUSED') {
      // Paused from the floating bar: the helper already released held inputs; never replay.
      refreshGuiSession(ready.backend);
      const overlay = await collectOverlayInfo(ready.backend);
      return withGuiTiming(
        guiError('GUI_PAUSED', error.message, { status: 'paused', paused: true, ...(overlay ? { overlay } : {}) }),
        { ...(preCheckMs !== undefined ? { preCheckMs } : {}), executeMs: Date.now() - executeStarted },
      );
    }
    throw error;
  }
  const executeMs = Date.now() - executeStarted;
  if (containsDisarm) noteGuiSessionDisarmed(ready.backend);
  else if (!keepSession) await endGuiSession(ready.backend);
  const executed = report.outcomes;
  const failed = executed.some((item) => !item.ok);
  const baseExtra: Record<string, unknown> = {
    executed: executed.map(redactGuiOutcome), executedCount: executed.length, stoppedEarly: report.stoppedEarly,
    ...(report.escalation ? { escalation: report.escalation } : {}),
  };
  if (report.escalation) {
    const overlay = await collectOverlayInfo(ready.backend);
    return guiError('GUI_REPEAT_LOOP', report.escalation.message, { ...baseExtra, status: 'escalated', ...(overlay ? { overlay } : {}) });
  }
  if (!args.observe) {
    const overlay = await collectOverlayInfo(ready.backend);
    return withGuiTiming(result({ status: failed ? 'partial' : 'ok', ...baseExtra, ...(overlay ? { overlay } : {}) }, failed || report.stoppedEarly), { ...(preCheckMs !== undefined ? { preCheckMs } : {}), executeMs });
  }
  try {
    const observeStarted = Date.now();
    const observation = await runner.observe({ mode: 'image', includeImage: true, ...(baseline ? { sinceFrameId: baseline.frameId } : {}) });
    const observeMs = Date.now() - observeStarted;
    refreshGuiSession(ready.backend);
    const overlay = await collectOverlayInfo(ready.backend);
    const output = observationResult(observation, { status: failed ? 'partial' : 'ok', ...baseExtra, ...(overlay ? { overlay } : {}) }, failed);
    return withGuiTiming(output, { ...(preCheckMs !== undefined ? { preCheckMs } : {}), executeMs, ...(observation.timing ?? {}), observeMs });
  } catch (error) {
    if (error instanceof AgentError && (error.code === 'GUI_EMERGENCY_STOP' || error.code === 'CANCELLED')) throw error;
    return guiError('GUI_CAPTURE_FAILED', `Actions ran but the final screen state could not be observed: ${messageOf(error)}`, baseExtra);
  }
}

export async function handleGuiRun(raw: unknown): Promise<ToolResult> {
  const args = GuiRunArgsSchema.parse(raw);
  const policy = await loadGuiPolicy();
  const denied = policyFailure(policy, 'run');
  if (denied) return denied;
  const goalFinding = scanGuiSensitivity({ goal: args.goal });
  if (goalFinding.sensitive && !policy.allowSensitive) {
    return guiError('GUI_CONFIRMATION_REQUIRED', `The gui_run goal mentions a sensitive operation (${goalFinding.reasons.join(', ')}). Ask the owner to confirm, then enable guiControl.allowSensitive (or BRC_GUI_ALLOW_SENSITIVE=1) on the agent.`, { reasons: goalFinding.reasons });
  }
  const ready = await requireGuiBackend();
  if ('failure' in ready) return ready.failure;
  const planner = guiPlanner(process.env);
  const context = getCallContext();
  const timeoutMs = typeof context?.deadline === 'number'
    ? Math.max(1, Math.min(args.timeoutMs, context.deadline - Date.now()))
    : args.timeoutMs;
  // Hold the local emergency interrupt guard (Esc×2 / physical mouse) for the whole run so the
  // owner can take over even between steps; it is unhooked right after in the finally block.
  if (typeof ready.backend.armInterrupt === 'function') {
    try { await ready.backend.armInterrupt(); } catch { /* the guard is best effort */ }
  }
  let run: Awaited<ReturnType<typeof runGuiLoop>>;
  try {
    run = await runGuiLoop({
      backend: ready.backend, planner, goal: args.goal, maxSteps: args.maxSteps, timeoutMs,
      observeMode: args.observeMode, repeatLimit: args.repeatLimit, allowSensitive: policy.allowSensitive,
      streaming: policy.streaming, coordSpace: policy.coordSpace,
      signal: context?.signal, checkCancelled,
    });
  } finally {
    if (typeof ready.backend.disarmInterrupt === 'function') {
      try { await ready.backend.disarmInterrupt(); } catch { /* best effort */ }
    }
    noteGuiSessionDisarmed(ready.backend);
  }
  const summary: Record<string, unknown> = {
    status: run.status, steps: run.steps, maxSteps: args.maxSteps, timeoutMs, planner: planner.name,
    driver: ready.capabilities.driver, executedActions: run.executedActions, history: run.history,
    ...(run.timing ? { timing: run.timing } : {}),
    ...(run.reason ? { reason: run.reason } : {}),
    ...(run.escalationCode ? { escalationCode: run.escalationCode } : {}),
    ...(run.observation ? { observation: publicObservation(run.observation) } : {}),
    ...(run.observation?.image ? { image: { included: true, mimeType: run.observation.image.mimeType, width: run.observation.image.width, height: run.observation.image.height, encodedBytes: run.observation.image.encodedBytes } } : {}),
  };
  if (run.status === 'cancelled') return guiError('CANCELLED', run.reason ?? 'gui_run was cancelled.', { ...summary, status: 'cancelled' });
  if (run.status === 'interrupted') {
    return guiError('GUI_USER_INTERRUPTED', run.reason ?? 'The local user interrupted gui_run; held inputs were released and the run was stopped.', { ...summary, status: 'interrupted', interrupted: true });
  }
  if (run.status === 'error') return guiError('GUI_RUN_FAILED', run.reason ?? 'gui_run failed.', summary);
  const runOutput = run.timing ? withGuiTiming(finalizeGuiResult(summary, run.observation?.image, false), run.timing) : finalizeGuiResult(summary, run.observation?.image, false);
  const runPrivacy = observationPrivacyOf(run.observation);
  return runPrivacy ? markGuiRedactedResult(runOutput, { imageRedacted: runPrivacy.imageRedacted }) : runOutput;
}

export type { GuiActionOutcome };
