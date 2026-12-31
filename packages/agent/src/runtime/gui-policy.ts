/**
 * Agent-side GUI permission policy (the Agent's own boundary, independent of the Relay).
 *
 * Default is SAFE/DISABLED: nothing works until the owner enables GUI control on this device:
 *   agent config (config.json):  "guiEnabled": true
 *   optional: "guiControl": { "observe": true, "act": true, "run": false, "allowSensitive": false, "streaming": true, "coordSpace": "auto" }
 *   environment overrides: BRC_GUI_ENABLED=1, BRC_GUI_OBSERVE=0|1, BRC_GUI_ACT=0|1,
 *                          BRC_GUI_RUN=1, BRC_GUI_ALLOW_SENSITIVE=1, BRC_GUI_STREAMING=0|1,
 *                          BRC_GUI_VLM_COORD_SPACE=auto|pixel|normalized1000
 * Observe (read-only), input control, autonomous run, sensitive actions and streaming
 * line-protocol execution are separate switches. Streaming is on by default: each line is guarded
 * before dispatch and executed immediately; streaming=false buffers the whole plan atomically.
 * coordSpace tells the planner layer how to read VLM coordinates: 'auto' (default) treats Gemini
 * endpoints (generativelanguage.googleapis.com) as 0-1000 normalized and everything else as pixels.
 */
import type { ServerConfig } from '../core/config-manager.js';
import { configManager } from '../core/config-manager.js';
import { normalizeGuiCoordSpaceOption, type GuiCoordSpaceOption } from './gui-coords.js';

export interface GuiPolicy {
  enabled: boolean;
  observe: boolean;
  act: boolean;
  run: boolean;
  allowSensitive: boolean;
  streaming: boolean;
  coordSpace: GuiCoordSpaceOption;
}

function flag(value: unknown, envValue: string | undefined, fallback: boolean): boolean {
  if (envValue === '1') return true;
  if (envValue === '0') return false;
  if (typeof value === 'boolean') return value;
  return fallback;
}

export function resolveGuiPolicy(config: ServerConfig = {}, env: NodeJS.ProcessEnv = process.env): GuiPolicy {
  const enabled = config.guiEnabled === true || env.BRC_GUI_ENABLED === '1';
  const control = config.guiControl && typeof config.guiControl === 'object' && !Array.isArray(config.guiControl)
    ? config.guiControl as Record<string, unknown> : {};
  return {
    enabled,
    observe: enabled && flag(control.observe, env.BRC_GUI_OBSERVE, true),
    act: enabled && flag(control.act, env.BRC_GUI_ACT, true),
    run: enabled && flag(control.run, env.BRC_GUI_RUN, false),
    allowSensitive: enabled && flag(control.allowSensitive, env.BRC_GUI_ALLOW_SENSITIVE, false),
    streaming: enabled && flag(control.streaming, env.BRC_GUI_STREAMING, true),
    coordSpace: normalizeGuiCoordSpaceOption(env.BRC_GUI_VLM_COORD_SPACE ?? control.coordSpace),
  };
}

export async function loadGuiPolicy(): Promise<GuiPolicy> {
  let config: ServerConfig = {};
  try { config = await configManager.getConfig(); } catch { /* default safe policy */ }
  return resolveGuiPolicy(config, process.env);
}
