/**
 * Pluggable GUI planner for autonomous gui_run.
 *
 * Deterministic gui_act never uses a planner or any model. gui_run requires one:
 *   - Default: StubGuiPlanner, which escalates with a clear configuration message (no network,
 *     no API key, no hardcoded endpoint).
 *   - Opt-in: OpenAiCompatibleGuiPlanner, enabled only when the owner sets
 *       BRC_GUI_PLANNER=openai-compatible
 *       BRC_GUI_VLM_BASE_URL=https://<host>/v1        (OpenAI-compatible base URL)
 *       BRC_GUI_VLM_MODEL=<model name>
 *       BRC_GUI_VLM_API_KEY=<secret>                  (never logged or returned)
 *     optional: BRC_GUI_VLM_TIMEOUT_MS (default 30000)
 * Other local/custom planners can call setGuiPlanner() from a plugin/host integration.
 */
import { AgentError } from './errors.js';
import type { GuiAction } from './gui-actions.js';
import type { GuiObservation } from './gui-drivers/types.js';

export interface GuiPlanHistoryEntry {
  step: number;
  actions: string[];
  ok: boolean;
  screenHash?: string;
  changed?: boolean;
  note?: string;
  error?: string;
}

export interface GuiPlannerInput {
  goal: string;
  /** 1-based step number of this planning round. */
  step: number;
  maxSteps: number;
  observation: GuiObservation;
  history: GuiPlanHistoryEntry[];
}

export interface GuiPlan {
  actions: Array<string | GuiAction>;
  done?: boolean;
  escalate?: boolean;
  note?: string;
  escalationReason?: string;
}

export interface GuiPlanner {
  readonly name: string;
  plan(input: GuiPlannerInput, options?: { signal?: AbortSignal }): Promise<GuiPlan>;
}

export const GUI_PLANNER_SYSTEM_PROMPT = [
  'You are the GUI planning component of a remote-control agent. You see one desktop screenshot',
  '(and screen metadata) at a time and must choose the next batch of actions toward the user goal.',
  'Reply with a single JSON object only, no prose:',
  '{"done": false, "escalate": false, "note": "short reason", "actions": ["C 120 240", "T \\"hello\\"", "K enter"]}',
  'Compact action syntax: C x y [left|right|middle] click, DC x y double click, RC/MC right/middle click,',
  'M x y move, D x1 y1 x2 y2 drag, S dy vertical scroll (or S up|down|left|right [amount]), SX dx horizontal scroll,',
  'T "text" type text, K ctrl+c key combination, W ms wait.',
  'Coordinates are pixels in the returned screenshot image space. Prefer UI-tree elements when provided.',
  'Set done=true when the goal is achieved. Set escalate=true when you need the user, are unsure, or the screen',
  'does not change after an action; do not repeat an identical action on an unchanged screen.',
  'Never type passwords or run destructive system commands unless the task explicitly requires an owner-approved action.',
].join(' ');

/** Extract the observation metadata without the base64 image bytes. */
export function plannerObservation(observation: GuiObservation): Record<string, unknown> {
  const { image, ...rest } = observation;
  return { ...rest, ...(image ? { image: { mimeType: image.mimeType, width: image.width, height: image.height } } : {}) };
}

export class StubGuiPlanner implements GuiPlanner {
  readonly name = 'stub';
  constructor(private readonly reason = 'No GUI planner/VLM is configured on this agent. Use gui_observe/gui_act directly, or set BRC_GUI_PLANNER=openai-compatible with BRC_GUI_VLM_BASE_URL, BRC_GUI_VLM_MODEL and BRC_GUI_VLM_API_KEY.') {}
  async plan(): Promise<GuiPlan> {
    return { actions: [], escalate: true, escalationReason: this.reason };
  }
}

export interface OpenAiPlannerConfig {
  baseUrl: string;
  model: string;
  apiKey: string;
  timeoutMs?: number;
  maxActionsPerStep?: number;
  fetchImpl?: typeof fetch;
}

function parsePlannerReply(content: string, maxActions: number): GuiPlan {
  const text = content.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(text);
  let candidate: string;
  if (fenced) candidate = fenced[1];
  else {
    const start = text.indexOf('{');
    const end = text.lastIndexOf('}');
    candidate = start >= 0 && end > start ? text.slice(start, end + 1) : '';
  }
  let parsed: unknown;
  try { parsed = candidate ? JSON.parse(candidate) : undefined; }
  catch { throw new AgentError('GUI_PLANNER_FAILED', 'The GUI planner returned output that was not valid JSON.'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AgentError('GUI_PLANNER_FAILED', 'The GUI planner reply must be a JSON object.');
  }
  const o = parsed as Record<string, unknown>;
  const actions: Array<string | GuiAction> = [];
  if (Array.isArray(o.actions)) {
    for (const item of o.actions.slice(0, maxActions)) {
      if (typeof item === 'string') actions.push(item);
      else if (item && typeof item === 'object' && !Array.isArray(item)) actions.push(item as GuiAction);
    }
  } else if (o.actions !== undefined) {
    throw new AgentError('GUI_PLANNER_FAILED', 'The GUI planner actions field must be an array.');
  }
  return {
    actions,
    done: o.done === true,
    escalate: o.escalate === true,
    note: typeof o.note === 'string' ? o.note.slice(0, 500) : undefined,
    escalationReason: typeof o.escalationReason === 'string' ? o.escalationReason.slice(0, 500)
      : typeof o.reason === 'string' ? o.reason.slice(0, 500) : undefined,
  };
}

/** Opt-in planner calling an OpenAI-compatible chat/completions endpoint with the screenshot. */
export class OpenAiCompatibleGuiPlanner implements GuiPlanner {
  readonly name = 'openai-compatible';
  private readonly timeoutMs: number;
  private readonly maxActionsPerStep: number;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly config: OpenAiPlannerConfig) {
    if (!config.baseUrl || !config.model || !config.apiKey) throw new Error('OpenAiCompatibleGuiPlanner needs baseUrl, model and apiKey.');
    this.timeoutMs = Math.max(1000, config.timeoutMs ?? 30_000);
    this.maxActionsPerStep = Math.max(1, Math.min(20, config.maxActionsPerStep ?? 10));
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  async plan(input: GuiPlannerInput, options: { signal?: AbortSignal } = {}): Promise<GuiPlan> {
    const payload = {
      goal: input.goal, step: input.step, maxSteps: input.maxSteps,
      observation: plannerObservation(input.observation),
      history: input.history.slice(-10),
    };
    const userContent: Array<Record<string, unknown>> = [{ type: 'text', text: JSON.stringify(payload) }];
    const image = input.observation.image;
    if (image?.data) userContent.push({ type: 'image_url', image_url: { url: `data:${image.mimeType};base64,${image.data}` } });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new DOMException('GUI planner request timed out.', 'TimeoutError')), this.timeoutMs);
    const onAbort = () => controller.abort(options.signal?.reason);
    options.signal?.addEventListener('abort', onAbort, { once: true });
    let response: Response;
    try {
      const url = this.config.baseUrl.replace(/\/+$/, '') + '/chat/completions';
      response = await this.fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${this.config.apiKey}` },
        body: JSON.stringify({
          model: this.config.model, temperature: 0,
          messages: [
            { role: 'system', content: GUI_PLANNER_SYSTEM_PROMPT },
            { role: 'user', content: userContent },
          ],
        }),
        signal: controller.signal,
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      if (options.signal?.aborted) throw error;
      throw new AgentError('GUI_PLANNER_FAILED', `The GUI planner request failed: ${reason.slice(0, 300)}`, true);
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onAbort);
    }
    if (!response.ok) throw new AgentError('GUI_PLANNER_FAILED', `The GUI planner endpoint returned HTTP ${response.status}.`, response.status >= 500 || response.status === 429);
    let body: { choices?: Array<{ message?: { content?: unknown } }> };
    try { body = await response.json() as typeof body; }
    catch { throw new AgentError('GUI_PLANNER_FAILED', 'The GUI planner endpoint returned an invalid JSON response.'); }
    const content = body?.choices?.[0]?.message?.content;
    if (typeof content !== 'string' || !content.trim()) throw new AgentError('GUI_PLANNER_FAILED', 'The GUI planner response contained no message content.');
    return parsePlannerReply(content, this.maxActionsPerStep);
  }
}

/** Build a planner from opt-in environment configuration. Default is the safe stub. */
export function createGuiPlannerFromEnv(env: NodeJS.ProcessEnv = process.env, fetchImpl?: typeof fetch): GuiPlanner {
  const kind = (env.BRC_GUI_PLANNER ?? '').trim().toLowerCase();
  if (!kind || kind === 'none' || kind === 'stub' || kind === 'off') return new StubGuiPlanner();
  if (kind === 'openai-compatible' || kind === 'openai' || kind === 'vlm') {
    const baseUrl = (env.BRC_GUI_VLM_BASE_URL ?? '').trim();
    const model = (env.BRC_GUI_VLM_MODEL ?? '').trim();
    const apiKey = (env.BRC_GUI_VLM_API_KEY ?? '').trim();
    const missing = [!baseUrl && 'BRC_GUI_VLM_BASE_URL', !model && 'BRC_GUI_VLM_MODEL', !apiKey && 'BRC_GUI_VLM_API_KEY'].filter(Boolean);
    if (missing.length) {
      return new StubGuiPlanner(`GUI planner is set to openai-compatible but missing ${missing.join(', ')}. Configure the VLM endpoint on the agent, or use gui_observe/gui_act directly.`);
    }
    const timeout = Number(env.BRC_GUI_VLM_TIMEOUT_MS);
    return new OpenAiCompatibleGuiPlanner({ baseUrl, model, apiKey, fetchImpl, ...(Number.isFinite(timeout) && timeout >= 1000 ? { timeoutMs: timeout } : {}) });
  }
  return new StubGuiPlanner(`Unknown GUI planner "${kind}"; the safe stub is used. Supported: openai-compatible.`);
}

let activePlanner: GuiPlanner | undefined;

/** The active planner for this agent process (override with setGuiPlanner). */
export function guiPlanner(env: NodeJS.ProcessEnv = process.env): GuiPlanner {
  if (!activePlanner) activePlanner = createGuiPlannerFromEnv(env);
  return activePlanner;
}

export function setGuiPlanner(planner: GuiPlanner | null): void {
  activePlanner = planner ?? undefined;
}
