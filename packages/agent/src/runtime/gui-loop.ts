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
 */
import { GUI_LIMITS, scanGuiSensitivity } from 'brc-shared';
import { AgentError } from './errors.js';
import { parseGuiActions } from './gui-action-parser.js';
import type { GuiAction } from './gui-actions.js';
import type { GuiBackend, GuiInterruptState, GuiObservation, GuiObservationMode, GuiProbeResult } from './gui-drivers/types.js';
import { checkPasswordFieldTyping } from './gui-drivers/password-guard.js';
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
  }
}

function isAbortLike(error: unknown): boolean {
  const e = error as { name?: string; code?: string } | null;
  return e?.name === 'AbortError' || e?.name === 'TimeoutError' || e?.code === 'ABORT_ERR' || e?.code === 'CANCELLED' || e?.code === 'GUI_EMERGENCY_STOP';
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
    return await Promise.race([planner.plan(input, { signal: controller.signal }), timeout, aborted]);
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
 */
export async function probeStaleState(backend: GuiBackend, observation: GuiObservation): Promise<StaleProbeResult> {
  if (typeof backend.probe !== 'function') return { stale: false, window: false };
  let probe: GuiProbeResult;
  try { probe = await backend.probe(); } catch { return { stale: false, window: false }; }
  if (observation.windowId && probe.windowId && probe.windowId !== observation.windowId) {
    return { stale: true, window: true, reason: `The active window changed before acting (observed ${observation.windowId}, current ${probe.windowId}).` };
  }
  if (probe.frameId && observation.frameId && probe.frameId !== observation.frameId) {
    return { stale: true, window: false, reason: `The screen frame changed before acting (observed ${observation.frameId}, current ${probe.frameId}).` };
  }
  if (probe.changed === true) {
    return { stale: true, window: false, reason: 'The desktop changed after the observation frame was captured.' };
  }
  return { stale: false, window: false };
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
  let lastObservation: GuiObservation | undefined;
  let lastFrameId: string | undefined;
  let executedActions = 0;
  const runTiming: GuiRunTiming = { actionsExecuted: 0, staleRetries: 0, streaming: streamingEnabled };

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
        let stepNote: string | undefined;
        let stepDone = false;
        let stepEscalated: { code: string; reason: string; executedBeforeRejection?: number } | undefined;
        let staleAgain = false;
        let pausedDuringStep = false;
        let pausedResumed = false;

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
            const stream = planner.planStream!(planInput, { signal: controller.signal, onTiming });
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
              if (event.type !== 'action') continue;
              const action = event.action;
              if (stepActions.length >= maxActionsPerStep) {
                stepEscalated = {
                  code: 'GUI_PLANNER_FAILED',
                  reason: `The GUI planner exceeded ${maxActionsPerStep} actions in step ${step}.`,
                  ...(stepExecuted ? { executedBeforeRejection: stepExecuted } : {}),
                };
                break;
              }

              // Stale-state probe before the first dispatch of the step.
              if (staleCheckPending) {
                staleCheckPending = false;
                let stale: StaleProbeResult = { stale: false, window: false };
                try { stale = await probeStaleState(backend, observation); } catch { /* probe failures never block */ }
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
                report = await runner.execute([action], { stopOnError: true });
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
          const plan = await planWithLimits(planner, planInput, Math.max(1, deadline - now()), options.signal);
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
                  report = await runner.execute(actions, { stopOnError: true });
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

        const stepEntry: GuiPlanHistoryEntry = {
          step,
          actions: stepActions,
          ok: false,
          screenHash: observation.screenHash,
          changed: observation.changed,
          ...(stepNote ? { note: stepNote.slice(0, 500) } : {}),
          ...(staleRetryUsed ? { staleRetry: true } : {}),
          timing: { ...stepTiming, actionsExecuted: stepExecuted },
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
