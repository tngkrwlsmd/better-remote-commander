/**
 * Compatibility GUI driver: wraps the existing `computer-use-mcp` plugin (1.8.0, nut.js).
 *
 * Its single plugin tool `computer` exposes: key, type, mouse_move, left_click,
 * left_click_drag, right_click, middle_click, double_click, scroll, get_screenshot,
 * get_cursor_position. Screen capture returns `{type:'text', text:'{"image_width":W,"image_height":H}'}`
 * plus a PNG image block. There is no accessibility tree and no active-window id in 1.8.0,
 * so capabilities report `tree:false` and tree requests fall back to an image observation.
 */
import { createHash } from 'node:crypto';
import { hasDisplay } from '../../plugins/defaults.js';
import { callPluginTool } from '../../plugins/host.js';
import { getPlugin } from '../../plugins/store.js';
import type { PluginRecord } from '../../plugins/types.js';
import { AgentError } from '../errors.js';
import type { GuiAction } from '../gui-actions.js';
import { fitFrameToBudget, type FrameOutput } from './gui-image.js';
import type {
  GuiActionOutcome, GuiBackend, GuiCapabilities, GuiFrameImage, GuiObservation, GuiObservationMode, GuiObserveRequest,
} from './types.js';

export const COMPUTER_USE_PLUGIN_ID = 'computer-use';
export const COMPUTER_USE_TOOL = 'computer';
export const COMPUTER_USE_DRIVER_ID = 'computer-use-mcp';

export interface PluginCallResultLike {
  content: Array<Record<string, unknown>>;
  isError?: boolean;
}
export type PluginInvoker = (plugin: string, tool: string, args: Record<string, unknown>) => Promise<PluginCallResultLike>;

export interface ComputerUseDriverOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  getPluginRecord?: (id: string) => PluginRecord | undefined;
  invoke?: PluginInvoker;
  now?: () => number;
  fitFrame?: (input: { data: string; mimeType: string; width?: number; height?: number }) => Promise<FrameOutput>;
}

const defaultInvoke: PluginInvoker = (plugin, tool, args) => callPluginTool(plugin, tool, args);

const KEY_MAP: Record<string, string> = {
  ctrl: 'Control_L', control: 'Control_L', alt: 'Alt_L', option: 'Alt_L', shift: 'Shift_L',
  meta: 'Meta_L', win: 'Meta_L', cmd: 'Meta_L', super: 'Meta_L',
  enter: 'Return', return: 'Return', esc: 'Escape', escape: 'Escape', del: 'Delete', delete: 'Delete',
  tab: 'Tab', space: 'space', backspace: 'BackSpace', up: 'Up', down: 'Down', left: 'Left', right: 'Right',
  home: 'Home', end: 'End', pageup: 'Page_Up', pagedown: 'Page_Down', insert: 'Insert', ins: 'Insert', printscreen: 'Print',
};

/** Convert `ctrl+alt+delete` style combos to nut.js key names (`Control_L+Alt_L+Delete`). */
export function normalizeKeyCombo(keys: string): string {
  return keys.split('+').map((part) => part.trim()).filter(Boolean).map((part) => KEY_MAP[part.toLowerCase()] ?? part).join('+');
}

function textOf(res: PluginCallResultLike): string {
  return (res.content ?? [])
    .filter((block) => block?.type === 'text')
    .map((block) => String(block.text ?? ''))
    .join('\n').trim();
}

function failureFrom(message: string, detail: string): AgentError {
  return new AgentError(message, detail.slice(0, 600));
}

export class ComputerUseDriver implements GuiBackend {
  readonly id = COMPUTER_USE_DRIVER_ID;
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly getRecord: (id: string) => PluginRecord | undefined;
  private readonly invokePlugin: PluginInvoker;
  private readonly now: () => number;
  private readonly fitFrame: ComputerUseDriverOptions['fitFrame'];
  private lastScreen?: { width: number; height: number };

  constructor(options: ComputerUseDriverOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.getRecord = options.getPluginRecord ?? getPlugin;
    this.invokePlugin = options.invoke ?? defaultInvoke;
    this.now = options.now ?? Date.now;
    this.fitFrame = options.fitFrame;
  }

  async capabilities(): Promise<GuiCapabilities> {
    const platform = this.platform;
    const base = { driver: this.id, platform, display: true, tree: false, image: true, input: true, permissions: 'granted' as const };
    if (!hasDisplay(platform, this.env)) {
      return {
        ...base, display: false, image: false, input: false, permissions: 'unknown', status: 'unsupported',
        reason: 'No graphical display on this machine (DISPLAY / WAYLAND_DISPLAY is not set).',
        userAction: 'Run the agent inside a desktop session (or with an Xvfb / virtual display) to observe and control the screen.',
      };
    }
    const rec = this.getRecord(COMPUTER_USE_PLUGIN_ID);
    if (platform === 'darwin' && (!rec || !rec.enabled)) {
      return {
        ...base, status: 'needs-user', permissions: 'needed',
        reason: 'macOS needs Screen Recording and Accessibility permission before the computer-use plugin may capture or control the screen.',
        userAction: 'Grant Screen Recording and Accessibility to BRC (or the terminal running the agent) in System Settings > Privacy & Security, then enable the computer-use plugin in BRC Admin > Plugins.',
      };
    }
    if (!rec) {
      return {
        ...base, image: false, input: false, permissions: 'unknown', status: 'unsupported',
        reason: 'The computer-use plugin is not set up on this device.',
        userAction: 'Restart the agent so the default computer-use plugin is installed, or install it from BRC Admin > Plugins.',
      };
    }
    if (!rec.enabled) {
      return {
        ...base, status: 'needs-user', permissions: 'needed',
        reason: `The computer-use plugin is disabled (${rec.error ?? 'disabled in plugin settings'}).`,
        userAction: 'Enable the computer-use plugin in BRC Admin > Plugins.',
      };
    }
    if (rec.status === 'needs-user') {
      return {
        ...base, status: 'needs-user', permissions: 'needed',
        reason: rec.error ?? 'The computer-use plugin needs a user action before it can run.',
        userAction: rec.userAction ?? 'Complete the computer-use plugin setup in BRC Admin > Plugins.',
      };
    }
    if (rec.status !== 'installed') {
      return {
        ...base, image: false, input: false, permissions: 'unknown',
        status: rec.status === 'failed' ? 'unsupported' : 'needs-user',
        reason: rec.error ?? `The computer-use plugin is ${rec.status}.`,
        userAction: rec.userAction ?? 'Install or repair the computer-use plugin in BRC Admin > Plugins.',
      };
    }
    return {
      ...base, status: 'ready', permissions: platform === 'darwin' ? 'unknown' : 'granted',
      notes: ['Compatibility driver via computer-use-mcp 1.8.0: screen capture and input only (no accessibility tree, no active-window id).'],
    };
  }

  async observe(request: GuiObserveRequest = {}): Promise<GuiObservation> {
    const requestedMode: GuiObservationMode = request.mode ?? 'hybrid';
    const includeImage = request.includeImage !== false;
    const response = await this.call({ action: 'get_screenshot' });
    let data = '';
    let mimeType = 'image/png';
    let width: number | undefined;
    let height: number | undefined;
    for (const block of response.content ?? []) {
      if (block?.type === 'image' && typeof block.data === 'string') {
        data = block.data;
        if (typeof block.mimeType === 'string' && block.mimeType) mimeType = block.mimeType;
      } else if (block?.type === 'text' && typeof block.text === 'string') {
        try {
          const parsed = JSON.parse(block.text) as { image_width?: unknown; image_height?: unknown };
          if (Number.isInteger(parsed.image_width)) width = parsed.image_width as number;
          if (Number.isInteger(parsed.image_height)) height = parsed.image_height as number;
        } catch { /* ignore non-JSON text */ }
      }
    }
    if (!data) throw new AgentError('GUI_CAPTURE_FAILED', 'The computer-use plugin returned no screenshot image.');
    const bytes = Buffer.from(data, 'base64');
    const screenHash = createHash('sha256').update(bytes).digest('hex');
    const frameId = 'f_' + screenHash.slice(0, 16);
    const notes: string[] = [];
    const effectiveMode: GuiObservationMode = requestedMode === 'tree' ? 'image' : requestedMode;
    if (requestedMode === 'tree') notes.push('computer-use-mcp has no accessibility tree; tree mode fell back to an image observation.');
    const observation: GuiObservation = {
      frameId, screenHash, mode: effectiveMode, requestedMode, driver: this.id, platform: this.platform,
      capturedAt: this.now(),
      ...(width && height ? { screen: { width, height } } : {}),
    };
    if (includeImage) {
      const fitted = await this.fit(data, mimeType, width, height);
      if (fitted.data) {
        const image: GuiFrameImage = {
          data: fitted.data, mimeType: fitted.mimeType,
          width: fitted.width ?? width, height: fitted.height ?? height, encodedBytes: fitted.encodedBytes,
        };
        observation.image = image;
        observation.imageMeta = { width: image.width, height: image.height, encodedBytes: fitted.encodedBytes, mimeType: fitted.mimeType, delivery: 'full' };
        if (fitted.resized) notes.push('The frame was downscaled and re-encoded to stay under the 256 KiB image budget (512 KiB result frame limit).');
      } else {
        observation.imageMeta = { width, height, encodedBytes: fitted.encodedBytes, mimeType, omitted: fitted.omitted ?? 'frame_budget' };
        notes.push('The screenshot could not be brought under the frame budget and was omitted; only frame metadata is returned.');
      }
      // Screen bounds follow the returned (possibly resized) image so coordinates stay in the driver's image space.
      if (!width || !height) {
        if (observation.image?.width && observation.image?.height) observation.screen = { width: observation.image.width, height: observation.image.height };
      }
    }
    if (observation.screen) this.lastScreen = { ...observation.screen };
    if (notes.length) observation.notes = notes;
    return observation;
  }

  private async fit(data: string, mimeType: string, width?: number, height?: number): Promise<FrameOutput> {
    const input = { data, mimeType, width, height };
    if (this.fitFrame) return this.fitFrame(input);
    return fitFrameToBudget(input, { env: this.env });
  }

  async execute(actions: GuiAction[]): Promise<GuiActionOutcome[]> {
    const outcomes: GuiActionOutcome[] = [];
    for (let index = 0; index < actions.length; index++) {
      const action = actions[index];
      const started = this.now();
      try {
        await this.perform(action);
        outcomes.push({ index, action, ok: true, ms: Math.max(0, this.now() - started) });
      } catch (error) {
        outcomes.push({ index, action, ok: false, ms: Math.max(0, this.now() - started), error: error instanceof Error ? error.message.slice(0, 600) : String(error).slice(0, 600) });
      }
    }
    return outcomes;
  }

  private async perform(action: GuiAction): Promise<void> {
    switch (action.type) {
      case 'click': {
        const kind = action.button === 'right' ? 'right_click' : action.button === 'middle' ? 'middle_click' : 'left_click';
        await this.call({ action: kind, coordinate: [action.x, action.y] });
        return;
      }
      case 'double_click':
        await this.call({ action: 'double_click', coordinate: [action.x, action.y] });
        return;
      case 'move':
        await this.call({ action: 'mouse_move', coordinate: [action.x, action.y] });
        return;
      case 'drag': {
        await this.call({ action: 'mouse_move', coordinate: [action.fromX, action.fromY] });
        await this.call({ action: 'left_click_drag', coordinate: [action.toX, action.toY] });
        return;
      }
      case 'scroll': {
        const center = this.lastScreen ? [Math.floor(this.lastScreen.width / 2), Math.floor(this.lastScreen.height / 2)] : [0, 0];
        const coordinate = action.x !== undefined && action.y !== undefined ? [action.x, action.y] : center;
        await this.call({ action: 'scroll', coordinate, text: `${action.direction}:${action.amount}` });
        return;
      }
      case 'type':
        await this.call({ action: 'type', text: action.text });
        return;
      case 'key':
        await this.call({ action: 'key', text: normalizeKeyCombo(action.keys) });
        return;
      case 'wait':
        await new Promise<void>((resolve) => setTimeout(resolve, action.ms));
        return;
    }
  }

  private async call(args: Record<string, unknown>): Promise<PluginCallResultLike> {
    const response = await this.invokePlugin(COMPUTER_USE_PLUGIN_ID, COMPUTER_USE_TOOL, args);
    if (response.isError) throw failureFrom('GUI_ACTION_FAILED', textOf(response) || 'computer-use plugin reported an error.');
    return response;
  }

  /**
   * computer-use-mcp 1.8.0 presses and releases modifiers inside each `key` call and releases
   * the mouse button inside `left_click_drag`, so no input remains held after a call returns.
   * There is no plugin action to force-release keys, so this is an explicit no-op for the
   * compatibility driver; native drivers implement real key/button release here.
   */
  async releaseAllInputs(): Promise<void> {
    return;
  }
}
