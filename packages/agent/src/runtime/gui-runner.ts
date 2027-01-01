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
import { GUI_UIA_SUMMARY_MAX } from './gui-drivers/windows-native-driver.js';
import type {
  GuiActionOutcome, GuiBackend, GuiExecuteOptions, GuiFrameDiff, GuiFrameImage, GuiObservation, GuiObserveRequest, GuiTreeNode, GuiUiaControl,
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
        const list = await this.backend.uiaList({
          ...(observation.windowId ? { windowId: observation.windowId } : {}),
          includeBounds: true,
          maxControls: GUI_UIA_SUMMARY_MAX,
        });
        if (list && list.windowMatched !== false && Array.isArray(list.controls)) {
          const controls: GuiUiaControl[] = list.controls.slice(0, GUI_UIA_SUMMARY_MAX).map((control) => {
            const isPassword = control?.isPassword === true;
            const raw = typeof control?.name === 'string' ? control.name : '';
            const name = isPassword ? '[password]' : raw.replace(/\s+/g, ' ').trim().slice(0, 80);
            const entry: GuiUiaControl = {
              name,
              controlType: typeof control?.controlType === 'string' && control.controlType ? control.controlType.slice(0, 40) : 'unknown',
              isPassword,
            };
            const bounds = control?.bounds;
            if (bounds && Number.isFinite(bounds.x) && Number.isFinite(bounds.y) && Number.isFinite(bounds.width) && Number.isFinite(bounds.height)
              && bounds.width > 0 && bounds.height > 0) {
              entry.bounds = { x: Math.round(bounds.x), y: Math.round(bounds.y), width: Math.round(bounds.width), height: Math.round(bounds.height) };
            }
            return entry;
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

  /**
   * `click_control`: resolve a visible UIA control by name (exact-match-first ranking comes from
   * the native helper's uia_find) and click its center through the same input path as `click`.
   */
  private async resolveAndClickControl(
    action: Extract<GuiAction, { type: 'click_control' }>,
    index: number,
    backendOptions: GuiExecuteOptions,
    allowSensitive: boolean,
  ): Promise<GuiActionOutcome> {
    const started = this.now();
    const failed = (error: string, result?: Record<string, unknown>): GuiActionOutcome => ({
      index, action, ok: false, ms: Math.max(0, this.now() - started), error, ...(result ? { result } : {}),
    });
    if (typeof this.backend.uiaFind !== 'function') {
      return failed('GUI_UNSUPPORTED: this GUI driver does not provide UIA control search (click_control).');
    }
    // Scope the search to the explicitly pinned window or the last observed active window so a
    // control in a different window is never clicked.
    const scopeWindowId = action.windowId ?? (this.lastFrameId ? this.frames.get(this.lastFrameId)?.windowId : undefined);
    const found = await this.backend.uiaFind({
      name: action.name,
      exact: action.exact === true,
      ...(action.controlType ? { controlType: action.controlType } : {}),
      ...(scopeWindowId ? { windowId: scopeWindowId } : {}),
      maxResults: 1,
    });
    if (found.windowMatched === false) {
      return failed(`GUI_WINDOW_CHANGED: the active window changed before click_control "${action.name.slice(0, 60)}" (expected ${action.windowId ?? '?'}, current ${found.windowId ?? '?'}).`, {
        windowId: found.windowId ?? null, windowTitle: found.windowTitle ?? null,
      });
    }
    const match = found.matches?.[0];
    if (!match) {
      return failed(`GUI_UIA_NOT_FOUND: No visible enabled control matches "${action.name.slice(0, 80)}". Observe the screen for the actual control names and retry.`, {
        ...(found.windowId !== undefined ? { windowId: found.windowId } : {}),
        ...(found.windowTitle !== undefined ? { windowTitle: found.windowTitle } : {}),
        matches: [],
      });
    }
    if (match.isPassword && !allowSensitive) {
      return failed('GUI_CONFIRMATION_REQUIRED: The UIA control is a password field (UIA IsPassword); owner confirmation is required (guiControl.allowSensitive).', {
        name: match.name, controlType: match.controlType, isPassword: true,
      });
    }
    const cx = Math.round(Number.isFinite(match.centerX) ? match.centerX : match.x + match.width / 2);
    const cy = Math.round(Number.isFinite(match.centerY) ? match.centerY : match.y + match.height / 2);
    const width = this.lastScreen?.width; const height = this.lastScreen?.height;
    if (!Number.isFinite(cx) || !Number.isFinite(cy) || cx < 0 || cy < 0
      || (width !== undefined && cx >= width) || (height !== undefined && cy >= height)) {
      return failed('GUI_OUT_OF_BOUNDS: The UIA control center is outside the screen bounds.', {
        name: match.name, controlType: match.controlType, centerX: cx, centerY: cy,
      });
    }
    const clickAction: GuiAction = { type: 'click', x: cx, y: cy, button: action.button ?? 'left' };
    const clicked = await this.backend.execute([clickAction], backendOptions);
    const first = clicked[0] ?? { index: 0, action: clickAction, ok: false, ms: 0, error: 'The driver returned no outcome.' };
    return {
      index, action, ok: first.ok, ms: Math.max(0, this.now() - started),
      ...(first.ok ? {} : { error: first.error ?? 'GUI_ACTION_FAILED' }),
      result: {
        name: match.name, controlType: match.controlType,
        x: match.x, y: match.y, width: match.width, height: match.height, centerX: cx, centerY: cy,
        isPassword: match.isPassword,
        ...(found.windowId !== undefined ? { windowId: found.windowId } : {}),
        ...(found.windowTitle !== undefined ? { windowTitle: found.windowTitle } : {}),
      },
    };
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
  async execute(actions: GuiAction[], options: { stopOnError?: boolean; allowSensitive?: boolean; backendOptions?: GuiExecuteOptions } = {}): Promise<GuiExecuteReport> {
    const stopOnError = options.stopOnError !== false;
    const backendOptions = options.backendOptions ?? {};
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
        // Safe window/session primitives: no synthetic input, no repeat-loop penalty.
        if (action.type === 'disarm') {
          const started = this.now();
          let ok = true; let error: string | undefined;
          if (typeof this.backend.disarmInterrupt === 'function') {
            try { await this.backend.disarmInterrupt(); } catch (e) { ok = false; error = `GUI_DISARM_FAILED: ${e instanceof Error ? e.message : String(e)}`; }
          }
          outcomes.push({ index, action, ok, ms: Math.max(0, this.now() - started), ...(error ? { error } : {}), result: { disarmed: ok } });
          if (!ok && stopOnError) { stoppedEarly = index < actions.length - 1; break; }
          continue;
        }
        if (action.type === 'list_windows') {
          const started = this.now();
          if (typeof this.backend.listWindows !== 'function') {
            outcomes.push({ index, action, ok: false, ms: 0, error: 'GUI_UNSUPPORTED: this GUI driver does not provide list_windows.' });
            if (stopOnError) { stoppedEarly = index < actions.length - 1; break; }
            continue;
          }
          const windows = await this.backend.listWindows();
          const foreground = windows.find((w) => w.isForeground)?.windowId;
          outcomes.push({
            index, action, ok: true, ms: Math.max(0, this.now() - started),
            result: {
              windows: windows.slice(0, 64).map((w) => ({ windowId: w.windowId, title: w.title, rect: w.rect, isForeground: w.isForeground, ...(w.minimized ? { minimized: true } : {}) })),
              count: windows.length,
              ...(foreground ? { foregroundWindowId: foreground } : {}),
            },
          });
          continue;
        }
        if (action.type === 'focus_window') {
          const started = this.now();
          if (typeof this.backend.focusWindow !== 'function') {
            outcomes.push({ index, action, ok: false, ms: 0, error: 'GUI_UNSUPPORTED: this GUI driver does not provide focus_window.' });
            if (stopOnError) { stoppedEarly = index < actions.length - 1; break; }
            continue;
          }
          const res = await this.backend.focusWindow(action.windowId);
          const ok = res.focused === true;
          outcomes.push({
            index, action, ok, ms: Math.max(0, this.now() - started),
            ...(ok ? {} : { error: `GUI_WINDOW_FOCUS_FAILED: window ${action.windowId} was not brought to the foreground${res.reason ? ` (${res.reason})` : ''}.` }),
            result: { ...res },
          });
          if (!ok && stopOnError) { stoppedEarly = index < actions.length - 1; break; }
          continue;
        }
        if (action.type === 'close_window') {
          const started = this.now();
          if (typeof this.backend.closeWindow !== 'function') {
            outcomes.push({ index, action, ok: false, ms: 0, error: 'GUI_UNSUPPORTED: this GUI driver does not provide close_window.' });
            if (stopOnError) { stoppedEarly = index < actions.length - 1; break; }
            continue;
          }
          const res = await this.backend.closeWindow(action.windowId);
          const ok = res.posted === true;
          outcomes.push({
            index, action, ok, ms: Math.max(0, this.now() - started),
            ...(ok ? {} : { error: `GUI_WINDOW_CLOSE_FAILED: close request for window ${action.windowId} was not posted${res.reason ? ` (${res.reason})` : ''}.` }),
            result: { ...res },
          });
          if (!ok && stopOnError) { stoppedEarly = index < actions.length - 1; break; }
          continue;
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
        let outcome: GuiActionOutcome;
        if (action.type === 'click_control') {
          outcome = await this.resolveAndClickControl(action, index, backendOptions, options.allowSensitive === true);
        } else {
          const result = await this.backend.execute([action], backendOptions);
          outcome = result[0] ?? { index, action, ok: false, ms: 0, error: 'The driver returned no outcome.' };
        }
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
