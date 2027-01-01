/**
 * GUI driver contract: one interface over OS-specific screen capture and input injection.
 *
 * Drivers live under runtime/gui-drivers/ and are independent of plugins/defaults.ts (which
 * only defines installable MCP plugins). The current implementation is the compatibility
 * driver wrapping the computer-use-mcp plugin; native drivers (Windows UI Automation +
 * Desktop Duplication + SendInput, macOS AX + ScreenCaptureKit + CGEvent, Linux AT-SPI +
 * XDG RemoteDesktop Portal/EIS on Wayland) implement the same contract.
 */
import type { GuiAction } from '../gui-actions.js';

export type GuiDriverStatus = 'ready' | 'needs-user' | 'unsupported';
export type GuiPermissionState = 'granted' | 'needed' | 'unknown';
export type GuiObservationMode = 'tree' | 'image' | 'hybrid';
export type GuiImageDelivery = 'full' | 'roi' | 'diff';

export interface GuiCapabilities {
  /** Driver id, e.g. 'computer-use-mcp', 'windows-uia', 'macos-ax', 'linux-atspi'. */
  driver: string;
  platform: string;
  status: GuiDriverStatus;
  /** A graphical display is available (false on headless Linux without DISPLAY/WAYLAND_DISPLAY). */
  display: boolean;
  /** Accessibility/UI tree observation is supported by this driver. */
  tree: boolean;
  /** Screen capture is supported. */
  image: boolean;
  /** Mouse/keyboard input is supported. */
  input: boolean;
  permissions: GuiPermissionState;
  reason?: string;
  userAction?: string;
  /** True for a declared native OS driver contract that is not implemented in this build. */
  contractOnly?: boolean;
  notes?: string[];
}

export interface GuiRect { x: number; y: number; width: number; height: number }

export interface GuiTreeNode {
  id?: string;
  role?: string;
  name?: string;
  value?: string;
  x?: number; y?: number; width?: number; height?: number;
  focused?: boolean;
  enabled?: boolean;
  children?: GuiTreeNode[];
}

export interface GuiFrameImage {
  /** base64 encoded image bytes. */
  data: string;
  mimeType: string;
  width?: number;
  height?: number;
  encodedBytes?: number;
}

export interface GuiFrameDiff {
  baseFrameId: string;
  changed: boolean;
  dirtyRects?: GuiRect[];
  changedPixels?: number;
  treeDelta?: { added: GuiTreeNode[]; removed: GuiTreeNode[]; changed: GuiTreeNode[]; omitted?: number };
  note?: string;
}

export interface GuiObserveRequest {
  mode?: GuiObservationMode;
  sinceFrameId?: string;
  includeImage?: boolean;
  maxElements?: number;
  imageDelivery?: GuiImageDelivery;
  roi?: GuiRect;
  /** Attach the bounded foreground UIA control summary when the driver supports `uiaList` (default true). */
  includeUiaControls?: boolean;
}

/** Optional lightweight probe (no screenshot): active window, screen, cursor and focused-element state. */
export interface GuiProbeResult {
  frameId?: string;
  screenHash?: string;
  windowId?: string;
  windowTitle?: string;
  windowRect?: GuiRect;
  pid?: number;
  screen?: { width: number; height: number; scale?: number };
  cursor?: { x: number; y: number };
  /** True when UIA reports that the focused element is a password field (`UIA_IsPasswordPropertyId`). */
  isPassword: boolean;
  isPasswordKnown?: boolean;
  /** Desktop dirty metadata (DXGI) since the last capture; undefined when unknown. */
  changed?: boolean;
  ms?: number;
  capturedAt: number;
}

/** Overlay state exposed by the native helper (`overlay` in `status` / `interrupt_status`). */
export interface GuiOverlayState {
  /** Persistent AI cursor is currently shown. */
  cursorVisible: boolean;
  /** Top-center floating control bar is currently shown. */
  controlBarVisible: boolean;
  /** `active` (`AI 제어 중 · Esc×2  [일시정지] [중단]`), `paused` (`일시정지됨  [재개] [중단]`) or `hidden`. */
  barState: 'hidden' | 'active' | 'paused' | string;
  /** `WDA_EXCLUDEFROMCAPTURE` was applied to the overlay windows (best effort). */
  excludeFromCapture: boolean;
}

/**
 * Local user guard state reported by the helper (`interrupt_status`). The floating bar pauses
 * (`paused: true`, `[일시정지]`), resumes (`resumeSeq` increments, `[재개]`) or hard-stops
 * (`triggered: true`, reason `user_button` / `esc_double` / `mouse_move`).
 */
export interface GuiInterruptState {
  armed?: boolean;
  explicit?: boolean;
  triggered: boolean;
  paused: boolean;
  /** Monotonic counter incremented on every resume (`[재개]`). */
  resumeSeq: number;
  reason?: string;
  available?: boolean;
  overlay?: GuiOverlayState;
}

/** Per-stage millisecond timings surfaced in `_meta.guiTiming` and `observation.timing`. */
export interface GuiTiming {
  helperProbeMs?: number;
  helperCaptureMs?: number;
  helperEncodeMs?: number;
  helperTotalMs?: number;
  observeMs?: number;
  preCheckMs?: number;
  executeMs?: number;
  /** Streaming planner timing surfaced by gui_run (see GuiRunTiming). */
  httpMs?: number;
  ttftMs?: number;
  streamTotalMs?: number;
  firstActionMs?: number;
  actionsExecuted?: number;
  tokenChunks?: number;
  staleRetries?: number;
  /** Times the local user paused the run from the floating bar and resumed it. */
  pauses?: number;
  /** Planner (VLM) calls made (Phase 4 hybrid reflex telemetry). */
  vlmCalls?: number;
  reflexActions?: number;
  reflexHits?: number;
  reflexMisses?: number;
  reflexMedianMs?: number;
  reflexTotalMs?: number;
}

/** Local colour reflex request (`find_color`): RGB target plus optional scan bounds. */
export interface GuiColorQuery {
  rgb: [number, number, number];
  tolerance?: number;
  roi?: GuiRect;
  minPixels?: number;
  clusterRadius?: number;
  prefer?: 'largest' | 'nearest_center' | 'first';
  maxResults?: number;
}

export interface GuiColorMatch {
  x: number;
  y: number;
  pixels: number;
  bbox: GuiRect;
}

export interface GuiColorResult {
  found: boolean;
  matches: GuiColorMatch[];
  frameId?: string;
  screenHash?: string;
  scanMs?: number;
  source?: string;
  width?: number;
  height?: number;
  windowId?: string;
  windowTitle?: string;
  isPassword?: boolean;
  isPasswordKnown?: boolean;
}

/** Local UIA reflex request (`uia_find`): find a visible control in the active window. */
export interface GuiUiaQuery {
  name?: string;
  exact?: boolean;
  controlType?: string;
  windowId?: string;
  maxResults?: number;
}

export interface GuiUiaMatch {
  name: string;
  controlType: string;
  x: number;
  y: number;
  width: number;
  height: number;
  centerX: number;
  centerY: number;
  isPassword: boolean;
  enabled: boolean;
}

export interface GuiUiaResult {
  matches: GuiUiaMatch[];
  windowId?: string;
  windowTitle?: string;
  windowMatched?: boolean;
  scanMs?: number;
}

/** Compact foreground control summary request (`uia_list`): bounded interactive control names. */
export interface GuiUiaListQuery {
  windowId?: string;
  maxControls?: number;
  /** Include screen-pixel bounds per control (privacy redaction pass); default false. */
  includeBounds?: boolean;
}

/** One entry of the secret-safe control summary: control type + name only, never a value. */
export interface GuiUiaControl {
  name: string;
  controlType: string;
  isPassword: boolean;
  /** Screen-pixel bounds when the driver was asked for `includeBounds`. */
  bounds?: GuiRect;
}

export interface GuiUiaListResult {
  controls: GuiUiaControl[];
  windowId?: string;
  windowTitle?: string;
  windowMatched?: boolean;
  /** Distinct interactive controls seen before the count/byte caps. */
  total?: number;
  truncated?: boolean;
  scanMs?: number;
}

/** Visible top-level window reported by the `list_windows` primitive. */
export interface GuiWindowInfo {
  windowId: string;
  title: string;
  rect: GuiRect;
  isForeground: boolean;
  minimized?: boolean;
}

export interface GuiWindowFocusResult {
  windowId: string;
  title?: string;
  focused: boolean;
  foregroundWindowId?: string;
  minimized?: boolean;
  reason?: string;
}

export interface GuiWindowCloseResult {
  windowId: string;
  title?: string;
  posted: boolean;
  reason?: string;
}

/** Per-call execution options (session lease + sensitive allowance for resolved UIA clicks). */
export interface GuiExecuteOptions {
  /** Keep the local interrupt guard + visible overlay armed across calls (gui_act session lease). */
  keepArmed?: boolean;
  /** Idle lease duration in ms refreshed on every gui_act / gui_observe while armed. */
  leaseMs?: number;
  /** Allows clicking a password-flagged UIA control (owner allowed sensitive actions). */
  allowSensitive?: boolean;
}

/** Overlay + interrupt-guard state surfaced in gui_observe / gui_act results. */
export interface GuiOverlayInfo {
  armed: boolean;
  visible: boolean;
  controlBarVisible?: boolean;
  cursorVisible?: boolean;
  barState?: string;
  paused?: boolean;
}

export interface GuiObservation {
  frameId: string;
  screenHash: string;
  /** Mode actually used (a requested tree mode falls back to image when the driver has no tree). */
  mode: GuiObservationMode;
  requestedMode: GuiObservationMode;
  driver: string;
  platform: string;
  windowId?: string;
  windowTitle?: string;
  screen?: { width: number; height: number; scale?: number };
  cursor?: { x: number; y: number };
  tree?: GuiTreeNode[];
  treeTruncated?: boolean;
  /** Bounded, secret-safe foreground UIA control summary (control type + name; passwords masked). */
  uiaControls?: GuiUiaListResult;
  image?: GuiFrameImage;
  imageMeta?: { width?: number; height?: number; encodedBytes?: number; mimeType?: string; omitted?: string; delivery?: GuiImageDelivery; region?: GuiRect };
  changed?: boolean;
  sinceFrameId?: string;
  diff?: GuiFrameDiff;
  notes?: string[];
  timing?: GuiTiming;
  capturedAt: number;
}

export interface GuiActionOutcome {
  index: number;
  action: GuiAction;
  ok: boolean;
  ms: number;
  error?: string;
  /** Structured result of a primitive (list_windows windows, focus/close outcome, matched control). */
  result?: Record<string, unknown>;
}

export interface GuiBackend {
  readonly id: string;
  capabilities(): Promise<GuiCapabilities>;
  observe(request: GuiObserveRequest): Promise<GuiObservation>;
  execute(actions: GuiAction[], options?: GuiExecuteOptions): Promise<GuiActionOutcome[]>;
  /** Release every held key/mouse button. Called on cancel, error, timeout and emergency stop. */
  releaseAllInputs(): Promise<void>;
  /** Optional cheap probe (no screenshot) for stale-window checks and the focused password-field guard. */
  probe?(): Promise<GuiProbeResult>;
  /**
   * Optional local emergency interrupt guard (Esc×2 within 1s or physical mouse movement): armed for
   * a whole GUI control session when the driver supports it. Best effort — a driver may skip it.
   */
  armInterrupt?(leaseMs?: number): Promise<unknown>;
  /** Disarm the local emergency interrupt guard installed by armInterrupt(). */
  disarmInterrupt?(): Promise<void>;
  /**
   * Current local guard state: paused (`[일시정지]`), resume counter (`[재개]`) and hard stop
   * (`[중단]` / Esc×2 / physical mouse). Best effort — drivers without a guard omit it.
   */
  interruptStatus?(): Promise<GuiInterruptState>;
  /** Optional local colour reflex scan (`find_color`): RGB cluster matches on the fresh frame. */
  findColor?(request: GuiColorQuery): Promise<GuiColorResult>;
  /** Optional local UIA reflex search (`uia_find`): visible controls by name / control type. */
  uiaFind?(request: GuiUiaQuery): Promise<GuiUiaResult>;
  /** Optional bounded foreground control summary (`uia_list`) for observations and feedback. */
  uiaList?(request?: GuiUiaListQuery): Promise<GuiUiaListResult>;
  /** Optional visible top-level window listing (`list_windows`). */
  listWindows?(): Promise<GuiWindowInfo[]>;
  /** Optional foreground focus primitive (`focus_window`); resolves without blocked shortcuts. */
  focusWindow?(windowId: string): Promise<GuiWindowFocusResult>;
  /** Optional graceful close primitive (`close_window`, WM_CLOSE). */
  closeWindow?(windowId: string): Promise<GuiWindowCloseResult>;
}
