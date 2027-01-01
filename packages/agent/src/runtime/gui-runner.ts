/**
 * GUI runner: frame hash/diff tracking, repeat-loop guardrail, cancellation cleanup and the
 * opt-in ROI / dirty-rect image deliveries around a GuiBackend driver.
 *
 * - Frame metadata (screenHash, frameId, screen bounds) is cached for recent frames so
 *   `sinceFrameId` can report `changed` and UI-tree element deltas.
 * - Repeat guardrail: when the same (screenHash, action) repeats more than repeatLimit times
 *   (default 3 executed times, the next identical attempt aborts) the loop stops and escalates.
 * - Cancellation and emergency stop: checkCancelled() runs before every action; any abort or
 *   error calls backend.releaseAllInputs() before propagating.
 */
import { createHash } from 'node:crypto';
import { GUI_LIMITS } from 'brc-shared';
import { checkCancelled as contextCheckCancelled } from '../context.js';
import { AgentError } from './errors.js';
import { guiActionKey, guiActionOutOfBounds, type GuiAction } from './gui-actions.js';
import { computeDirtyRects, cropRoiFrame, validateRoi } from './gui-drivers/gui-image.js';
import type {
  GuiActionOutcome, GuiBackend, GuiFrameDiff, GuiFrameImage, GuiObservation, GuiObserveRequest, GuiTreeNode,
} from './gui-drivers/types.js';

export interface GuiRunnerOptions {
  /** Number of executed repeats allowed before the next identical attempt is escalated. Default 3. */
  repeatLimit?: number;
  maxFrames?: number;
  maxImageFrames?: number;
  now?: () => number;
  checkCancelled?: () => void;
  /** Absolute epoch-ms deadline; actions after it are refused with GUI_TIMEOUT and inputs released. */
  deadline?: number;
}

export interface GuiEscalation {
  code: string;
  reason: string;
  message: string;
  screenHash?: string;
  actionIndex?: number;
  repeatCount?: number;
  actionKey?: string;
}

export interface GuiExecuteReport {
  outcomes: GuiActionOutcome[];
  stoppedEarly: boolean;
  escalation?: GuiEscalation;
}

interface FrameRecord {
  frameId: string;
  screenHash: string;
  windowId?: string;
  tree?: GuiTreeNode[];
  image?: GuiFrameImage;
}

export interface TreeDelta {
  added: GuiTreeNode[];
  removed: GuiTreeNode[];
  changed: GuiTreeNode[];
  omitted?: number;
}

function observationHash(obs: GuiObservation): string {
  const hash = createHash('sha256');
  if (obs.image?.data) hash.update(Buffer.from(obs.image.data, 'base64'));
  if (obs.tree) hash.update(JSON.stringify(obs.tree));
  if (obs.windowId) hash.update(String(obs.windowId));
  if (!obs.image?.data && !obs.tree) hash.update(JSON.stringify({ screen: obs.screen, windowId: obs.windowId, driver: obs.driver }));
  return hash.digest('hex');
}

function flattenTree(roots: GuiTreeNode[], cap = 500): Map<string, { key: string; node: GuiTreeNode; signature: string }> {
  const out = new Map<string, { key: string; node: GuiTreeNode; signature: string }>();
  const occurrences = new Map<string, number>();
  let visited = 0;
  const walk = (node: GuiTreeNode): void => {
    if (visited >= cap) return;
    visited++;
    const base = node.id ? `id:${node.id}` : `${node.role ?? ''}|${node.name ?? ''}|${node.x ?? ''},${node.y ?? ''}`;
    const count = occurrences.get(base) ?? 0;
    occurrences.set(base, count + 1);
    const key = count === 0 ? base : `${base}#${count}`;
    const { children: _children, ...bare } = node;
    out.set(key, {
      key, node: bare,
      signature: JSON.stringify([node.role, node.name, node.value, node.x, node.y, node.width, node.height, node.focused ?? false, node.enabled ?? true]),
    });
    for (const child of node.children ?? []) walk(child);
  };
  for (const root of roots) walk(root);
  return out;
}

/** Changed UI element deltas for UI-tree mode (added / removed / changed nodes, capped at 50 each). */
export function diffTree(previous: GuiTreeNode[], next: GuiTreeNode[]): TreeDelta {
  const before = flattenTree(previous);
  const after = flattenTree(next);
  const added: GuiTreeNode[] = [], removed: GuiTreeNode[] = [], changed: GuiTreeNode[] = [];
  let omitted = 0;
  const cap = 50;
  for (const [key, item] of after) if (!before.has(key)) { if (added.length < cap) added.push(item.node); else omitted++; }
  for (const [key, item] of before) if (!after.has(key)) { if (removed.length < cap) removed.push(item.node); else omitted++; }
  for (const [key, item] of before) {
    const other = after.get(key);
    if (other && other.signature !== item.signature) { if (changed.length < cap) changed.push(other.node); else omitted++; }
  }
  return { added, removed, changed, ...(omitted ? { omitted } : {}) };
}

const TREE_NAME_LIMIT = 120;
const TREE_VALUE_LIMIT = 80;
const TREE_MAX_DEPTH = 12;

/**
 * Bound an untrusted UI tree: node budget (maxElements), depth limit and truncated strings.
 * Applied before the tree enters the frame cache or a response, regardless of driver behavior.
 */
export function boundTree(roots: GuiTreeNode[], maxElements = 100): { tree: GuiTreeNode[]; truncated: boolean } {
  const budget = Math.max(1, Math.min(GUI_LIMITS.maxObservationElements, maxElements));
  const clip = (value: unknown, max: number): string | undefined => typeof value === 'string'
    ? (value.length > max ? value.slice(0, max) + '\u2026' : value) : undefined;
  const tree: GuiTreeNode[] = [];
  let count = 0;
  let truncated = false;
  const copyNode = (node: GuiTreeNode, depth: number): GuiTreeNode | undefined => {
    if (count >= budget || depth > TREE_MAX_DEPTH) { truncated = true; return undefined; }
    count++;
    const copy: GuiTreeNode = {};
    if (node.id !== undefined) copy.id = clip(node.id, 80);
    if (node.role !== undefined) copy.role = clip(node.role, 40);
    if (node.name !== undefined) copy.name = clip(node.name, TREE_NAME_LIMIT);
    if (node.value !== undefined) copy.value = clip(node.value, TREE_VALUE_LIMIT);
    if (Number.isFinite(node.x)) copy.x = node.x;
    if (Number.isFinite(node.y)) copy.y = node.y;
    if (Number.isFinite(node.width)) copy.width = node.width;
    if (Number.isFinite(node.height)) copy.height = node.height;
    if (node.focused !== undefined) copy.focused = !!node.focused;
    if (node.enabled !== undefined) copy.enabled = !!node.enabled;
    if (Array.isArray(node.children)) {
      const children: GuiTreeNode[] = [];
      for (const child of node.children) {
        const copied = child && typeof child === 'object' ? copyNode(child, depth + 1) : undefined;
        if (copied) children.push(copied);
        else { truncated = true; break; }
      }
      if (children.length) copy.children = children;
    }
    return copy;
  };
  for (const root of roots) {
    if (!root || typeof root !== 'object') { truncated = true; continue; }
    const copied = copyNode(root, 0);
    if (copied) tree.push(copied);
    else break;
  }
  return { tree, truncated };
}

export class GuiRunner {
  readonly backend: GuiBackend;
  private readonly repeatLimit: number;
  private readonly maxFrames: number;
  private readonly maxImageFrames: number;
  private readonly now: () => number;
  private readonly cancelCheck: () => void;
  private readonly deadline?: number;
  private readonly frames = new Map<string, FrameRecord>();
  private lastFrameId?: string;
  private lastScreenHash?: string;
  private lastScreen?: { width: number; height: number };
  private repeatKey?: string;
  private repeatCount = 0;
  private stopped = false;
  private stopReason?: string;

  constructor(backend: GuiBackend, options: GuiRunnerOptions = {}) {
    this.backend = backend;
    const limit = options.repeatLimit ?? GUI_LIMITS.defaultRepeatLimit;
    this.repeatLimit = Number.isInteger(limit) ? Math.max(1, Math.min(GUI_LIMITS.maxRepeatLimit, limit)) : GUI_LIMITS.defaultRepeatLimit;
    this.maxFrames = Math.max(2, options.maxFrames ?? 16);
    this.maxImageFrames = Math.max(1, options.maxImageFrames ?? 4);
    this.now = options.now ?? Date.now;
    this.cancelCheck = options.checkCancelled ?? contextCheckCancelled;
    this.deadline = options.deadline;
  }

  get currentFrameId(): string | undefined { return this.lastFrameId; }
  get screenHash(): string | undefined { return this.lastScreenHash; }
  get repeatState(): { key?: string; count: number } { return { key: this.repeatKey, count: this.repeatCount }; }
  get cachedFrameCount(): number { return this.frames.size; }
  get cachedImageCount(): number { return [...this.frames.values()].filter((frame) => frame.image).length; }
  /** Active window id recorded for a cached frame (for the window-only stale policy). */
  frameWindowId(frameId: string): string | undefined { return this.frames.get(frameId)?.windowId; }

  private checkAbort(): void {
    this.cancelCheck();
    if (this.stopped) throw new AgentError('GUI_EMERGENCY_STOP', this.stopReason ?? 'GUI emergency stop: inputs released and execution aborted.');
    if (this.deadline !== undefined && this.now() > this.deadline) {
      throw new AgentError('GUI_TIMEOUT', 'The GUI run deadline expired; the remaining actions were not executed.');
    }
  }

  /**
   * Emergency stop: release all held inputs and abort subsequent actions.
   * User input / cancellation always wins over the running action list.
   */
  async emergencyStop(reason = 'Emergency stop requested.'): Promise<void> {
    this.stopped = true;
    this.stopReason = reason;
    await this.releaseInputs();
  }

  clearEmergencyStop(): void {
    this.stopped = false;
    this.stopReason = undefined;
  }

  private async releaseInputs(): Promise<void> {
    try { await this.backend.releaseAllInputs(); } catch { /* best effort: never mask the original error */ }
  }

  private recordFrame(record: FrameRecord): void {
    this.frames.delete(record.frameId);
    this.frames.set(record.frameId, record);
    while (this.frames.size > this.maxFrames) {
      const oldest = this.frames.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.frames.delete(oldest);
    }
    const withImages = [...this.frames.values()].filter((frame) => frame.image);
    while (withImages.length > this.maxImageFrames) {
      const drop = withImages.shift();
      if (drop) drop.image = undefined;
    }
  }

  async observe(request: GuiObserveRequest = {}): Promise<GuiObservation> {
    this.checkAbort();
    const raw = await this.backend.observe(request);
    const observation: GuiObservation = { ...raw };
    if (!observation.screenHash) observation.screenHash = observationHash(observation);
    if (!observation.frameId) observation.frameId = 'f_' + observation.screenHash.slice(0, 16);
    if (observation.screen) this.lastScreen = { ...observation.screen };
    if (observation.tree) {
      const bounded = boundTree(observation.tree, request.maxElements ?? 100);
      observation.tree = bounded.tree;
      if (bounded.truncated) observation.treeTruncated = true;
    }

    // Bounded, secret-safe foreground UIA control summary: the planner gets the exact localized
    // control names on the first observation without trial-and-error VLM turns. Best effort — a
    // driver without uiaList (or a failing helper) simply omits it. Password fields are masked.
    if (request.includeUiaControls !== false && typeof this.backend.uiaList === 'function') {
      try {
        const list = await this.backend.uiaList({ ...(observation.windowId ? { windowId: observation.windowId } : {}) });
        if (list && list.windowMatched !== false && Array.isArray(list.controls)) {
          const controls = list.controls.slice(0, 64).map((control) => {
            const isPassword = control?.isPassword === true;
            const raw = typeof control?.name === 'string' ? control.name : '';
            const name = isPassword ? '[password]' : raw.replace(/\s+/g, ' ').trim().slice(0, 80);
            return { name, controlType: typeof control?.controlType === 'string' && control.controlType ? control.controlType.slice(0, 40) : 'unknown', isPassword };
          }).filter((control) => control.name.length > 0);
          observation.uiaControls = {
            controls,
            ...(list.windowId !== undefined ? { windowId: String(list.windowId) } : {}),
            ...(typeof list.windowTitle === 'string' ? { windowTitle: list.windowTitle } : {}),
            ...(typeof list.windowMatched === 'boolean' ? { windowMatched: list.windowMatched } : {}),
            ...(typeof list.total === 'number' ? { total: list.total } : {}),
            ...(typeof list.truncated === 'boolean' ? { truncated: list.truncated } : {}),
            ...(typeof list.scanMs === 'number' ? { scanMs: list.scanMs } : {}),
          };
        }
      } catch { /* the summary is an enhancement; observation still succeeds without it */ }
    }

    const delivery = request.imageDelivery ?? 'full';
    const currentImage: GuiFrameImage | undefined = observation.image ? { ...observation.image } : undefined;
    const explicitBaseline = request.sinceFrameId !== undefined;
    const base = explicitBaseline
      ? this.frames.get(request.sinceFrameId!)
      : (this.lastFrameId ? this.frames.get(this.lastFrameId) : undefined);
    const notes: string[] = [...(observation.notes ?? [])];
    if (explicitBaseline && !base) {
      notes.push(`sinceFrameId ${request.sinceFrameId} is not in the recent frame cache; returning the full frame as the new baseline.`);
    }

    let diff: GuiFrameDiff | undefined;
    if (base) {
      const changed = base.screenHash !== observation.screenHash;
      observation.changed = changed;
      observation.sinceFrameId = base.frameId;
      diff = { baseFrameId: base.frameId, changed };
      if (base.tree && observation.tree) diff.treeDelta = diffTree(base.tree, observation.tree);
    }

    if (delivery === 'roi') {
      if (!request.roi) throw new AgentError('INVALID_ARGUMENT', 'ROI delivery requires a region {x,y,width,height}.');
      const issue = validateRoi(request.roi, observation.screen ?? this.lastScreen);
      if (issue) throw new AgentError('GUI_OUT_OF_BOUNDS', issue);
      if (!currentImage) throw new AgentError('GUI_CAPTURE_FAILED', 'ROI delivery needs includeImage=true.');
      const crop = await cropRoiFrame({ data: currentImage.data, mimeType: currentImage.mimeType, width: currentImage.width, height: currentImage.height }, request.roi);
      if (!crop.data) {
        observation.image = undefined;
        observation.imageMeta = { width: currentImage.width, height: currentImage.height, omitted: crop.omitted ?? 'roi_unavailable', delivery: 'roi', region: request.roi };
        notes.push('The ROI crop could not be returned within the frame budget or bounds.');
      } else {
        observation.image = { data: crop.data, mimeType: crop.mimeType, width: crop.width, height: crop.height, encodedBytes: crop.encodedBytes };
        observation.imageMeta = { width: crop.width, height: crop.height, encodedBytes: crop.encodedBytes, mimeType: crop.mimeType, delivery: 'roi', region: request.roi };
        notes.push(`Image is a ${request.roi.width}x${request.roi.height} ROI crop at (${request.roi.x},${request.roi.y}) of the ${crop.fullWidth ?? currentImage.width ?? '?'}x${crop.fullHeight ?? currentImage.height ?? '?'} screen.`);
      }
    } else if (delivery === 'diff') {
      // Opt-in only (the handler enforces BRC_GUI_ALLOW_DIFF=1): full base frame + dirty rects.
      if (base?.image && currentImage) {
        const d = await computeDirtyRects({ data: base.image.data, mimeType: base.image.mimeType }, { data: currentImage.data, mimeType: currentImage.mimeType });
        diff = {
          ...(diff ?? { baseFrameId: base.frameId, changed: base.screenHash !== observation.screenHash }),
          dirtyRects: d.dirtyRects,
          ...(d.comparable ? { changedPixels: d.changedPixels } : {}),
          ...(d.note ? { note: d.note } : {}),
        };
        observation.image = { ...base.image };
        observation.imageMeta = { width: base.image.width, height: base.image.height, encodedBytes: base.image.encodedBytes, mimeType: base.image.mimeType, delivery: 'diff' };
        notes.push(`Diff delivery: image is the base frame ${base.frameId}; apply dirtyRects to obtain the current frame ${observation.frameId}.`);
      } else {
        if (currentImage) observation.imageMeta = { width: currentImage.width, height: currentImage.height, encodedBytes: currentImage.encodedBytes, mimeType: currentImage.mimeType, delivery: 'diff' };
        diff = { ...(diff ?? { baseFrameId: base?.frameId ?? '', changed: true }), note: base ? 'diff_base_image_unavailable' : 'diff_base_unavailable' };
        notes.push('Diff delivery needs a stored base frame image; returning the full current frame instead.');
      }
    }

    if (diff) observation.diff = diff;
    if (notes.length) observation.notes = notes;
    this.recordFrame({ frameId: observation.frameId, screenHash: observation.screenHash, windowId: observation.windowId, tree: observation.tree, image: currentImage });
    this.lastFrameId = observation.frameId;
    this.lastScreenHash = observation.screenHash;
    return observation;
  }

  private async waitCancellable(ms: number): Promise<void> {
    const end = this.now() + ms;
    for (;;) {
      this.checkAbort();
      const remaining = end - this.now();
      if (remaining <= 0) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(50, remaining)));
    }
    this.checkAbort();
  }

  /**
   * Execute actions sequentially with bounds validation, repeat-loop escalation and
   * cancellation cleanup. Throws on cancellation/emergency stop after releasing inputs.
   */
  async execute(actions: GuiAction[], options: { stopOnError?: boolean } = {}): Promise<GuiExecuteReport> {
    const stopOnError = options.stopOnError !== false;
    const outcomes: GuiActionOutcome[] = [];
    let stoppedEarly = false;
    try {
      for (let index = 0; index < actions.length; index++) {
        this.checkAbort();
        const action = actions[index];
        if (action.type === 'wait') {
          const started = this.now();
          await this.waitCancellable(action.ms);
          outcomes.push({ index, action, ok: true, ms: Math.max(0, this.now() - started) });
          continue;
        }
        if (this.lastScreen) {
          const outOfBounds = guiActionOutOfBounds(action, this.lastScreen);
          if (outOfBounds) {
            outcomes.push({ index, action, ok: false, ms: 0, error: `GUI_OUT_OF_BOUNDS: ${outOfBounds}` });
            if (stopOnError) { stoppedEarly = index < actions.length - 1; break; }
            continue;
          }
        }
        const key = `${this.lastScreenHash ?? 'no-frame'}|${guiActionKey(action)}`;
        if (key === this.repeatKey) this.repeatCount += 1;
        else { this.repeatKey = key; this.repeatCount = 1; }
        if (this.repeatCount > this.repeatLimit) {
          await this.releaseInputs();
          const escalation: GuiEscalation = {
            code: 'GUI_REPEAT_LOOP',
            reason: `The same action repeated ${this.repeatCount} times on the same screen (${this.lastScreenHash ?? 'unknown'}); the loop was stopped and escalated to the controlling AI.`,
            message: `GUI_REPEAT_LOOP: ${action.type} was attempted ${this.repeatCount} times with no screen change. Observe the screen again and choose a different approach, or ask the user.`,
            screenHash: this.lastScreenHash,
            actionIndex: index,
            repeatCount: this.repeatCount,
            actionKey: key,
          };
          return { outcomes, stoppedEarly: true, escalation };
        }
        const result = await this.backend.execute([action]);
        const outcome = result[0] ?? { index, action, ok: false, ms: 0, error: 'The driver returned no outcome.' };
        outcomes.push({ ...outcome, index });
        if (!outcome.ok && stopOnError) { stoppedEarly = index < actions.length - 1; break; }
      }
      return { outcomes, stoppedEarly };
    } catch (error) {
      await this.releaseInputs();
      throw error;
    }
  }
}

let activeRunner: GuiRunner | undefined;

/** The runner bound to the active driver (kept across calls so frame ids and repeat state persist). */
export function guiRunner(backend: GuiBackend): GuiRunner {
  if (!activeRunner || activeRunner.backend !== backend) activeRunner = new GuiRunner(backend);
  return activeRunner;
}

export function resetGuiRunner(): void {
  activeRunner = undefined;
}

export function activeGuiRunner(): GuiRunner | undefined {
  return activeRunner;
}
