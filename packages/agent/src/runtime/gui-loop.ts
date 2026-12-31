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
import type { GuiBackend, GuiObservation, GuiObservationMode, GuiProbeResult } from './gui-drivers/types.js';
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

/** Race an async-iterator step against an AbortSignal so a non-cooperative stream cannot stall the loop. */
function raceAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason ?? new DOMException('Aborted.', 'AbortError'));
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => { reject(signal.reason ?? new DOMException('Aborted.', 'AbortError')); };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => { signal.removeEventListener('abort', onAbort); resolve(value); },
      (error) => { signal.removeEventListener('abort', onAbort); reject(error); },
    );
  });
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
  let lastObservation: GuiObservation | undefined;
  let lastFrameId: string | undefined;
  let executedActions = 0;
  const runTiming: GuiRunTiming = { actionsExecuted: 0, staleRetries: 0, streaming: streamingEnabled };

  const finish = (result: Omit<GuiRunResult, 'history' | 'observation' | 'executedActions' | 'timing'>): GuiRunResult => ({
    ...result, history, observation: lastObservation, executedActions, timing: runTiming,
  });

  const observeStep = async (step: number, when: string): Promise<GuiObservation | GuiRunResult> => {
    check();
    const observation = await runner.observe({ mode, includeImage: true, ...(lastFrameId ? { sinceFrameId: lastFrameId } : {}) });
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
              let next: IteratorResult<GuiPlannerStreamEvent>;
              try {
                next = await raceAbort(iterator.next(), controller.signal);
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
                  if ((error as { code?: string } | null)?.code === 'GUI_STALE_STATE') {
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

        // Merge this attempt's timing into the run-level breakdown.
        if (stepTiming.httpMs !== undefined && runTiming.httpMs === undefined) runTiming.httpMs = stepTiming.httpMs;
        if (stepTiming.ttftMs !== undefined && runTiming.ttftMs === undefined) runTiming.ttftMs = stepTiming.ttftMs;
        if (stepTiming.firstActionMs !== undefined && runTiming.firstActionMs === undefined) runTiming.firstActionMs = stepTiming.firstActionMs;
        if (stepTiming.streamTotalMs !== undefined) runTiming.streamTotalMs = (runTiming.streamTotalMs ?? 0) + stepTiming.streamTotalMs;
        if (stepTiming.tokenChunks !== undefined) runTiming.tokenChunks = (runTiming.tokenChunks ?? 0) + stepTiming.tokenChunks;
        if (stepTiming.fallbackNonStreaming) runTiming.fallbackNonStreaming = true;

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
