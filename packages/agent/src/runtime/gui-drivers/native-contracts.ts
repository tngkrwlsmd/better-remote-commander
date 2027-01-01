/**
 * Native OS driver contracts (Windows UIA, macOS AX, Linux AT-SPI).
 *
 * These are declared contracts, not implementations: selecting one without a registered native
 * implementation returns a backend whose capabilities report `unsupported` + `contractOnly`
 * and the planned implementation direction. This keeps headless Linux / CI builds free of
 * native dependencies while giving a single place for native drivers to be registered.
 *
 * These contracts deliberately live outside plugins/defaults.ts, which only defines
 * installable MCP plugins (including the computer-use-mcp compatibility fallback).
 */
import { AgentError } from '../errors.js';
import type { GuiAction } from '../gui-actions.js';
import type { GuiActionOutcome, GuiBackend, GuiCapabilities, GuiObservation, GuiObserveRequest } from './types.js';

export interface GuiNativeContract {
  id: string;
  title: string;
  platform: NodeJS.Platform;
  description: string;
  /** Planned implementation direction and known verification limits. */
  direction: string[];
}

export const NATIVE_GUI_CONTRACTS: readonly GuiNativeContract[] = [
  {
    id: 'windows-uia',
    title: 'Windows UI Automation driver',
    platform: 'win32',
    description: 'Native Windows driver: UI Automation tree first, screen capture and SendInput fallback.',
    direction: [
      'Tree: UI Automation (role, name, bounding rect, focused/enabled); active window id/title via GetForegroundWindow.',
      'Capture: Desktop Duplication API (DXGI) for the full frame; high-DPI and multi-monitor coordinates must be verified on a real Windows desktop (per-monitor DPI awareness V2).',
      'Input: SendInput with scan-code based keys, mouse buttons, drag and wheel; releaseAllInputs clears every held key/button.',
      'Privacy: mask password/secret fields and follow the existing BRC privacy redaction rules before returning frames or tree values.',
    ],
  },
  {
    id: 'macos-ax',
    title: 'macOS Accessibility driver',
    platform: 'darwin',
    description: 'Native macOS driver: Accessibility tree, ScreenCaptureKit capture and CGEvent input.',
    direction: [
      'Tree: Accessibility (AX) API; active window via AXFocusedApplication.',
      'Capture: ScreenCaptureKit; Input: CGEvent.',
      'Permissions: Screen Recording + Accessibility; missing permission reports needs-user (like PluginStatus needs-user).',
      'Privacy: mask secure text fields (AXSecureTextField) and follow BRC privacy redaction rules before returning frames or tree values.',
    ],
  },
  {
    id: 'linux-atspi',
    title: 'Linux AT-SPI driver (X11 / Wayland portal)',
    platform: 'linux',
    description: 'Native Linux driver: AT-SPI tree, X11 or Wayland portal capture and input.',
    direction: [
      'Tree: AT-SPI2 accessibility bus.',
      'X11: XDamage/XTest capture and input.',
      'Wayland (primary direction): XDG RemoteDesktop Portal session (Screencast + RemoteDesktop) with libei/EIS for input; ydotool/uinput is only an explicit fallback, never the default.',
      'Headless: optional Xvfb virtual display for CI/VM; otherwise report unsupported when neither DISPLAY nor WAYLAND_DISPLAY is set.',
      'Privacy: mask password fields and follow BRC privacy redaction rules before returning frames or tree values.',
    ],
  },
];

export function nativeGuiContract(id: string): GuiNativeContract | undefined {
  return NATIVE_GUI_CONTRACTS.find((contract) => contract.id === id);
}

/** A native implementation registers a provider; the factory uses it for its platform in auto mode. */
export interface GuiNativeBackendProvider {
  id: string;
  platform: NodeJS.Platform;
  /** When present, auto mode only selects this provider if it returns true (e.g. the helper binary exists). */
  isAvailable?(env: NodeJS.ProcessEnv): boolean;
  create(env: NodeJS.ProcessEnv): GuiBackend;
}

/** Declared-but-unimplemented native driver: reports capabilities and refuses all work. */
export class ContractOnlyGuiBackend implements GuiBackend {
  readonly id: string;
  constructor(readonly contract: GuiNativeContract) {
    this.id = contract.id;
  }

  async capabilities(): Promise<GuiCapabilities> {
    return {
      driver: this.contract.id,
      platform: this.contract.platform,
      status: 'unsupported',
      display: true,
      tree: true,
      image: true,
      input: true,
      permissions: 'unknown',
      contractOnly: true,
      reason: `The ${this.contract.title} is a declared contract only; this build does not include the native driver. Use the default computer-use-mcp compatibility driver or a build that registers the native driver.`,
      userAction: 'Install a build with the native driver or select the compatibility driver (BRC_GUI_BACKEND=computer-use-mcp).',
      notes: this.contract.direction,
    };
  }

  private unavailable(what: string): AgentError {
    return new AgentError('GUI_UNSUPPORTED', `${what}: the ${this.contract.title} is a contract only in this build.`);
  }

  async observe(_request?: GuiObserveRequest): Promise<GuiObservation> { throw this.unavailable('observe'); }

  async execute(_actions: GuiAction[]): Promise<GuiActionOutcome[]> { throw this.unavailable('execute'); }

  async releaseAllInputs(): Promise<void> { /* nothing is held by a contract-only backend */ }
}
