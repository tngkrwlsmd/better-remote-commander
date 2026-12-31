/**
 * Autonomous GUI run loop: observe -> planner (VLM or stub) -> execute -> repeat.
 *
 * This is the separate autonomous execution mode. Deterministic gui_act never enters here.
 * Every run is bounded by explicit maxSteps and timeoutMs limits (validated by the Relay and
 * the Agent), checks cancellation before each step/action, escalates on planner escalation,
 * repeat loops and rejected sensitive actions, and releases inputs on cancellation/errors.
 */
import { scanGuiSensitivity } from 'brc-shared';
import { AgentError } from './errors.js';
import { parseGuiActions } from './gui-action-parser.js';
import type { GuiAction } from './gui-actions.js';
import type { GuiBackend, GuiObservation, GuiObservationMode } from './gui-drivers/types.js';
import { checkPasswordFieldTyping } from './gui-drivers/password-guard.js';
import type { GuiPlanHistoryEntry, GuiPlanner } from './gui-planner.js';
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
  now?: () => number;
  signal?: AbortSignal;
  checkCancelled?: () => void;
}

export type GuiRunStatus = 'done' | 'escalated' | 'max_steps' | 'timeout' | 'cancelled' | 'interrupted' | 'error';

export interface GuiRunResult {
  status: GuiRunStatus;
  steps: number;
  reason?: string;
  escalationCode?: string;
  history: GuiPlanHistoryEntry[];
  observation?: GuiObservation;
  executedActions: number;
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
  input: Parameters<GuiPlanner['plan']>[0],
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

export async function runGuiLoop(options: GuiRunOptions): Promise<GuiRunResult> {
  const { backend, planner, goal, maxSteps, timeoutMs } = options;
  const now = options.now ?? Date.now;
  const deadline = now() + timeoutMs;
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

  const finish = (result: Omit<GuiRunResult, 'history' | 'observation' | 'executedActions'>): GuiRunResult => ({
    ...result, history, observation: lastObservation, executedActions,
  });

  try {
    for (let step = 1; step <= maxSteps; step++) {
      if (now() > deadline) return finish({ status: 'timeout', steps: step - 1, reason: `gui_run timed out after ${timeoutMs} ms before step ${step}.` });
      check();
      const observation = await runner.observe({ mode, includeImage: true, ...(lastFrameId ? { sinceFrameId: lastFrameId } : {}) });
      lastObservation = observation;
      lastFrameId = observation.frameId;
      if (now() > deadline) return finish({ status: 'timeout', steps: step, reason: `gui_run timed out after ${timeoutMs} ms while observing step ${step}.` });

      const plan = await planWithLimits(planner, { goal, step, maxSteps, observation, history }, deadline - now(), options.signal);
      if (now() > deadline) return finish({ status: 'timeout', steps: step, reason: `gui_run timed out after ${timeoutMs} ms while planning step ${step}.` });
      const plannedActions = Array.isArray(plan.actions) ? plan.actions : [];

      if (plan.escalate) {
        history.push({ step, actions: [], ok: false, screenHash: observation.screenHash, changed: observation.changed, note: plan.escalationReason ?? plan.note });
        return finish({ status: 'escalated', steps: step, escalationCode: 'GUI_PLANNER_ESCALATED', reason: plan.escalationReason ?? plan.note ?? 'The GUI planner escalated to the controlling AI.' });
      }
      if (plan.done && !plannedActions.length) {
        history.push({ step, actions: [], ok: true, screenHash: observation.screenHash, changed: observation.changed, note: plan.note });
        return finish({ status: 'done', steps: step, reason: plan.note });
      }
      if (!plannedActions.length) {
        history.push({ step, actions: [], ok: false, screenHash: observation.screenHash, changed: observation.changed, note: plan.note ?? 'The planner returned no actions.' });
        return finish({ status: 'escalated', steps: step, escalationCode: 'GUI_PLANNER_EMPTY', reason: 'The GUI planner returned no actions and did not mark the goal done.' });
      }

      const actions = parseGuiActions(plannedActions);
      if (!options.allowSensitive) {
        const finding = scanGuiSensitivity({ actions });
        if (finding.sensitive) {
          history.push({ step, actions: actions.map(summarizeGuiAction), ok: false, screenHash: observation.screenHash, changed: observation.changed, error: 'GUI_CONFIRMATION_REQUIRED' });
          return finish({ status: 'escalated', steps: step, escalationCode: 'GUI_CONFIRMATION_REQUIRED', reason: `The planner proposed a sensitive GUI action (${finding.reasons.join(', ')}) which the agent rejected; owner confirmation is required (guiControl.allowSensitive).` });
        }
      }
      // Focused password-field guard: block keystrokes while UIA reports a password field is focused.
      const passwordGuard = await checkPasswordFieldTyping(backend, actions, options.allowSensitive === true);
      if (passwordGuard.blocked) {
        history.push({ step, actions: actions.map(summarizeGuiAction), ok: false, screenHash: observation.screenHash, changed: observation.changed, error: 'GUI_CONFIRMATION_REQUIRED' });
        return finish({ status: 'escalated', steps: step, escalationCode: 'GUI_CONFIRMATION_REQUIRED', reason: passwordGuard.reason ?? 'A password field is focused; typing is blocked unless the owner allowed sensitive GUI actions.' });
      }

      const report = await runner.execute(actions, { stopOnError: true });
      executedActions += report.outcomes.length;
      const failedOutcome = report.outcomes.find((item) => !item.ok);
      const stepOk = !report.escalation && report.outcomes.length === actions.length && !failedOutcome;
      history.push({
        step, actions: actions.map(summarizeGuiAction), ok: stepOk, screenHash: observation.screenHash, changed: observation.changed,
        ...(plan.note ? { note: plan.note } : {}),
        ...(report.escalation ? { error: report.escalation.code } : failedOutcome ? { error: (failedOutcome.error ?? 'GUI_ACTION_FAILED').slice(0, 200) } : {}),
      });
      if (report.escalation) {
        return finish({ status: 'escalated', steps: step, escalationCode: report.escalation.code, reason: report.escalation.reason });
      }
      if (plan.done) return finish({ status: 'done', steps: step, reason: plan.note });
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
