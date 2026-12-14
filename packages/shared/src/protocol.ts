/**
 * BRC agent <-> relay wire protocol (WebSocket, one JSON object per frame).
 * Agent connects outbound to `wss://<relay>/ws` with `Authorization: Bearer <device token>`.
 */
export const BRC_PROTOCOL_VERSION = 1;

import type { PluginAdminAction, PluginDefinition, PluginStatusSummary } from './plugins.js';

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: unknown;
  annotations?: Record<string, unknown>;
}

export interface PrivacyStatus {
  mode: 'normal' | 'locked' | 'maintenance';
  model: 'off' | 'large';
  state: 'disabled' | 'ready' | 'unavailable';
  canChange?: boolean;
}
export function sanitizePrivacyStatus(value: unknown): PrivacyStatus | undefined {
  if (!value || typeof value !== 'object') return;
  const v=value as Record<string,unknown>;
  if (v.mode!=='normal'&&v.mode!=='locked'&&v.mode!=='maintenance') return;
  if (v.model!=='off'&&v.model!=='large') return;
  if (v.model==='off' ? v.state!=='disabled' : v.mode==='normal'||(v.state!=='ready'&&v.state!=='unavailable')) return;
  return {mode:v.mode,model:v.model,state:v.state as PrivacyStatus['state'],...(v.canChange===true&&v.mode!=='normal'?{canChange:true}:{})};
}

export interface DeviceInfo {
  deviceId: string;
  name: string;
  platform: string;
  arch: string;
  hostname: string;
  agentVersion: string;
  coreVersion: string;
  privacy?: PrivacyStatus;
}

/** MCP-compatible tool result content block (subset we relay). */
export interface ContentBlock {
  type: 'text' | 'image' | 'resource';
  text?: string;
  data?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface ToolResult {
  content: ContentBlock[];
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

/* ---------- agent -> relay ---------- */
export interface HelloMessage {
  type: 'hello';
  protocol: number;
  device: DeviceInfo;
  tools: ToolDefinition[];
}

export interface ResultMessage {
  type: 'result';
  id: string;
  result?: ToolResult;
  error?: { code: string; message: string };
}

export interface PongMessage { type: 'pong'; ts: number }

/**
 * Plugin status report (agent -> relay). Sent after `welcome` and whenever plugin state changes
 * (debounced). Old agents never send it; the relay then treats the device as "no plugin support".
 */
export interface PluginsMessage { type: 'plugins'; plugins: PluginStatusSummary[] }

/** Outcome of one `plugin_admin` request (agent -> relay). */
export interface PluginAdminResultMessage {
  type: 'plugin_admin_result';
  id: string;
  ok: boolean;
  error?: string;
  plugin?: PluginStatusSummary;
}

export interface PrivacyResultMessage {
  type: 'privacy_result';
  id: string;
  outcome: 'applied' | 'denied' | 'failed';
  privacy: PrivacyStatus;
}
export type AgentMessage = HelloMessage | ResultMessage | PongMessage | PluginsMessage | PluginAdminResultMessage | PrivacyResultMessage;

/* ---------- relay -> agent ---------- */
export interface WelcomeMessage {
  type: 'welcome';
  protocol: number;
  relayVersion: string;
  serverTime: number;
}

export interface CallMessage {
  type: 'call';
  id: string;
  tool: string;
  args: Record<string, unknown>;
  client?: { name?: string; version?: string; model?: string };
  timeoutMs?: number;
}

export interface PingMessage { type: 'ping'; ts: number }

export interface ErrorMessage {
  type: 'error';
  code: string;
  message: string;
  fatal?: boolean;
}

/**
 * Owner-initiated plugin management (relay -> agent). Only sent from authenticated /admin actions
 * (never directly by an AI client). `id` is the request id echoed in `plugin_admin_result`.
 *   install  - define (or replace) `plugin` and install it; `env` = initial environment (secrets)
 *   enable / disable / remove - act on `pluginId`
 *   set_env  - merge `env` into the plugin's environment and drop `unsetEnv` keys
 *   refresh  - re-send the `plugins` report; with `pluginId`, also re-read that plugin's tool list
 */
export interface PluginAdminMessage {
  type: 'plugin_admin';
  id: string;
  action: PluginAdminAction;
  pluginId?: string;
  plugin?: PluginDefinition;
  env?: Record<string, string>;
  unsetEnv?: string[];
}

/** relay -> agent: stop work for call `id` (client cancelled or relay deadline). Older agents ignore it. */
export interface CancelMessage { type: 'cancel'; id: string; reason?: string }
export interface PrivacyRequestMessage {
  type: 'privacy_request';
  id: string;
  model: PrivacyStatus['model'];
}
export type RelayMessage = WelcomeMessage | CallMessage | PingMessage | ErrorMessage | CancelMessage | PluginAdminMessage | PrivacyRequestMessage;

export const DEFAULTS = {
  pingIntervalMs: 20_000,
  pongTimeoutMs: 45_000,
  callTimeoutMs: 120_000,
  reconnectMinMs: 1_000,
  reconnectMaxMs: 30_000,
} as const;

export function parseMessage<T>(raw: string | Buffer): T | null {
  try {
    const obj = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8'));
    return obj && typeof obj.type === 'string' ? (obj as T) : null;
  } catch {
    return null;
  }
}
