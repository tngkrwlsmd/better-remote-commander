/**
 * GUI direct-control tools (device side).
 *
 *   gui_observe - read-only screen observation (frame id/hash, screen metadata, optional image)
 *   gui_act     - deterministic batch input control (clicks, typing, keys, waits); no local VLM
 *   gui_run     - autonomous observe/plan/act loop (added with the planner hook; requires explicit
 *                 maxSteps and timeoutMs limits)
 *
 * The Agent enforces its own permission policy (runtime/gui-policy.ts) on top of the Relay's
 * connection-scope check: observe / input control / autonomous run / sensitive actions are
 * separate switches, GUI control is off by default, and sensitive actions are rejected unless
 * the owner allowed them.
 */
import { z } from 'zod';
import type { ContentBlock, ToolResult } from 'brc-shared';
import { GUI_LIMITS, scanGuiSensitivity } from 'brc-shared';
import { checkCancelled } from '../context.js';
import { result } from '../runtime/errors.js';
import { GuiActionSchema, type GuiAction } from '../runtime/gui-actions.js';
import { loadGuiPolicy, type GuiPolicy } from '../runtime/gui-policy.js';
import {
  guiBackend, type GuiActionOutcome, type GuiBackend, type GuiCapabilities, type GuiFrameImage, type GuiObservation, type GuiObserveRequest,
} from '../runtime/gui-drivers/index.js';

export const GuiObserveArgsSchema = z.object({
  mode: z.enum(['hybrid', 'tree', 'image']).default('hybrid').describe('hybrid/tree prefer the accessibility tree and fall back to an image; image captures a screenshot.'),
  sinceFrameId: z.string().min(1).max(120).optional().describe('Previous frameId; the result then reports whether the screen changed.'),
  includeImage: z.boolean().default(true).describe('Include the compressed screenshot (false returns frame metadata only).'),
  maxElements: z.number().int().min(1).max(GUI_LIMITS.maxObservationElements).default(100).describe('Maximum UI-tree elements returned in tree/hybrid mode.'),
}).strict();

export const GuiActArgsSchema = z.object({
  actions: z.array(GuiActionSchema).min(1).max(GUI_LIMITS.maxActionsPerCall),
  stopOnError: z.boolean().default(true).describe('Stop the batch at the first failed action (default true).'),
  observe: z.boolean().default(true).describe('Capture the final screen state after the batch.'),
  expectedFrameId: z.string().min(1).max(120).optional().describe('Stale-state guard: reject the batch if the current frameId differs (from gui_observe).'),
  expectedWindowId: z.string().min(1).max(200).optional().describe('Stale-state guard: reject the batch if the active window differs (needs a driver that reports windowId).'),
}).strict();

const text = (value: unknown): string => JSON.stringify(value);

export function guiError(code: string, message: string, extra: Record<string, unknown> = {}): ToolResult {
  const data: Record<string, unknown> = { status: 'error', ...extra, error: { code, message, retryable: false } };
  return { isError: true, content: [{ type: 'text', text: `${code}: ${message}` }], structuredContent: data };
}

function messageOf(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 800);
}

function policyFailure(policy: GuiPolicy, tool: 'observe' | 'act' | 'run'): ToolResult | undefined {
  if (!policy.enabled) {
    return guiError('GUI_DISABLED', 'GUI control is disabled on this device. The owner can enable it in the agent config (guiEnabled: true) or with BRC_GUI_ENABLED=1.');
  }
  if (tool === 'observe' && !policy.observe) return guiError('GUI_OBSERVE_DISABLED', 'GUI screen observation is disabled by the agent config (guiControl.observe).');
  if (tool === 'act' && !policy.act) return guiError('GUI_ACT_DISABLED', 'GUI input control is disabled by the agent config (guiControl.act).');
  if (tool === 'run' && !policy.run) return guiError('GUI_RUN_DISABLED', 'Autonomous gui_run is disabled by the agent config. Enable guiControl.run=true (or BRC_GUI_RUN=1) and configure a GUI planner first.');
  return undefined;
}

type Ready = { backend: GuiBackend; capabilities: GuiCapabilities };
async function requireBackend(): Promise<Ready | { failure: ToolResult }> {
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

/** Observation for the model: metadata only in structuredContent; image bytes as an MCP image block. */
export function publicObservation(observation: GuiObservation): Record<string, unknown> {
  const { image: _image, ...rest } = observation;
  return rest;
}

export function observationResult(observation: GuiObservation, extra: Record<string, unknown> = {}): ToolResult {
  const image: GuiFrameImage | undefined = observation.image;
  const summary: Record<string, unknown> = {
    ...extra,
    observation: publicObservation(observation),
    ...(image ? { image: { included: true, mimeType: image.mimeType, width: image.width, height: image.height, encodedBytes: image.encodedBytes } } : {}),
  };
  const content: ContentBlock[] = [{ type: 'text', text: text(summary) }];
  if (image?.data) content.push({ type: 'image', data: image.data, mimeType: image.mimeType });
  return { content, structuredContent: summary };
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
  const ready = await requireBackend();
  if ('failure' in ready) return ready.failure;
  checkCancelled();
  const request: GuiObserveRequest = {
    mode: args.mode, includeImage: args.includeImage, maxElements: args.maxElements,
    ...(args.sinceFrameId ? { sinceFrameId: args.sinceFrameId } : {}),
  };
  try {
    const observation = await ready.backend.observe(request);
    return observationResult(observation, { status: 'ok', driver: ready.capabilities.driver });
  } catch (error) {
    checkCancelled();
    return guiError('GUI_CAPTURE_FAILED', `Screen observation failed: ${messageOf(error)}`, { driver: ready.capabilities.driver });
  }
}

export async function handleGuiAct(raw: unknown): Promise<ToolResult> {
  const args = GuiActArgsSchema.parse(raw);
  const policy = await loadGuiPolicy();
  const denied = policyFailure(policy, 'act');
  if (denied) return denied;
  const finding = scanGuiSensitivity({ actions: args.actions });
  if (finding.sensitive && !policy.allowSensitive) {
    return guiError('GUI_CONFIRMATION_REQUIRED', `Sensitive GUI action rejected (${finding.reasons.join(', ')}). Ask the owner to confirm, then enable guiControl.allowSensitive (or BRC_GUI_ALLOW_SENSITIVE=1) on the agent.`, { reasons: finding.reasons });
  }
  const ready = await requireBackend();
  if ('failure' in ready) return ready.failure;
  const backend = ready.backend;

  // Pre-action screen state validation: capture the current state and compare before acting.
  let baseline: GuiObservation | undefined;
  if (args.expectedFrameId || args.expectedWindowId) {
    try { baseline = await backend.observe({ mode: 'image', includeImage: false }); }
    catch (error) { return guiError('GUI_CAPTURE_FAILED', `Screen state could not be verified before acting: ${messageOf(error)}`); }
    const stale = staleStateError(baseline, args);
    if (stale) return stale;
  }

  const executed: GuiActionOutcome[] = [];
  let stoppedEarly = false;
  try {
    for (let index = 0; index < args.actions.length; index++) {
      checkCancelled();
      const action = args.actions[index];
      const outcomes = await backend.execute([action]);
      const outcome = outcomes[0] ?? { index, action, ok: false, ms: 0, error: 'The driver returned no outcome.' };
      executed.push({ ...outcome, index });
      if (!outcome.ok && args.stopOnError) { stoppedEarly = index < args.actions.length - 1; break; }
    }
  } catch (error) {
    await backend.releaseAllInputs().catch(() => { /* best effort before propagating cancellation */ });
    throw error;
  }
  if (!args.observe) {
    return result({ status: 'ok', executed, executedCount: executed.length, stoppedEarly }, stoppedEarly || executed.some((item) => !item.ok));
  }
  try {
    const observation = await backend.observe({ mode: 'image', includeImage: true, ...(baseline ? { sinceFrameId: baseline.frameId } : {}) });
    return observationResult(observation, { status: 'ok', executed, executedCount: executed.length, stoppedEarly });
  } catch (error) {
    return guiError('GUI_CAPTURE_FAILED', `Actions ran but the final screen state could not be observed: ${messageOf(error)}`, { executed, executedCount: executed.length, stoppedEarly });
  }
}

/** Wrap an action list for structured logging without leaking text of sensitive actions. */
export function describeGuiAction(action: GuiAction): string {
  return action.type === 'type' || action.type === 'key' ? `${action.type}(...)` : action.type;
}
