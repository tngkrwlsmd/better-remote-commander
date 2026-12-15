/**
 * BRC agent transport: outbound WebSocket to the relay with auth, hello, heartbeat,
 * exponential-backoff reconnect, unauthorized handling and call dispatch.
 */
import { reportedPlatform } from '../runtime/platform-capabilities.js';
import WebSocket from 'ws';
import os from 'node:os';
import {
  DEFAULTS, BRC_PROTOCOL_VERSION, parseMessage,
  type AgentMessage, type RelayMessage, type CallMessage, type DeviceInfo, type PrivacyStatus, type ToolDefinition, type ToolResult,
} from 'brc-shared';
import { withCallContext } from '../context.js';
import { AgentError, failure } from '../runtime/errors.js';
import { OperationScheduler, cancelOperation } from '../runtime/operations.js';
import { isMutatingTool, runExclusiveMutation } from '../runtime/mutations.js';

import { PluginAdmin } from './plugin-admin.js';
import { boundedAgentFrame } from './result-budget.js';
import type { PrivacyLock } from '../runtime/privacy-lock.js';
import type { ApprovedCommand } from '../runtime/approved-command.js';
import type { ProtectedMaintenance } from '../runtime/protected-maintenance.js';

export interface WsClientOptions {
  relayUrl: string;          // https://host or wss://host
  token: string;
  deviceId: string;
  name: string;
  agentVersion: string;
  coreVersion: string;
  tools: ToolDefinition[];
  callTool: (name: string, args: Record<string, unknown>) => Promise<unknown>;
  log?: (level: 'info' | 'warn' | 'error' | 'debug', msg: string) => void;
  /** Called when the relay rejects our token. Return true if the caller takes over (no further reconnects). */
  onUnauthorized?: (code:number) => Promise<boolean>;
  /** Called after each successful connect (hello sent). */
  onConnected?: () => void;
  /** Max tool calls executing at once (default 4, env BRC_MAX_CONCURRENCY, hard cap 16). */
  concurrency?: number;
  /** Max calls waiting for a slot before BUSY is returned (default 32). */
  queueLimit?: number;
  privacyLock?: PrivacyLock;
  privacyStatus?: PrivacyStatus;
  changePrivacyModel?: (model:PrivacyStatus["model"],signal:AbortSignal)=>Promise<"applied"|"denied"|"failed">;
  protectedMaintenance?: ProtectedMaintenance;
  approvedCommand?: ApprovedCommand;
}

export const MAX_CONCURRENCY_CAP = 16;
const DEADLINE_MARGIN_MS = 5_000;

export class WsClient {
  private ws: WebSocket | null = null;
  private stopped = false;
  private backoff: number = DEFAULTS.reconnectMinMs;
  private pongTimer: NodeJS.Timeout | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private welcomed = false;
  /** Abort controllers of calls in flight, so a relay 'cancel' can stop work that has not started or can honour the signal. */
  private readonly inflight = new Map<string, AbortController>();
  private settingsPaused = false;
  private privacyChange?:AbortController;
  private callsInFlight = 0;
  private lastUnauthorized = false;
  private unauthorizedCount = 0;
  /** Bounded admission: deadlines include queue time; Job cancellation bypasses admission. */
  private readonly scheduler: OperationScheduler;
  private readonly log: NonNullable<WsClientOptions['log']>;
  readonly wsUrl: string;
  /** Plugin status reports + relay-driven plugin administration (protocol additions, v1-compatible). */
  private readonly plugins: PluginAdmin;

  constructor(private readonly opts: WsClientOptions) {
    if ((opts.protectedMaintenance || opts.approvedCommand) && !opts.privacyLock) throw Error('Protected maintenance requires the privacy lock');
    this.log = opts.log ?? (() => {});
    const wanted = Math.floor(opts.concurrency ?? (Number(process.env.BRC_MAX_CONCURRENCY) || 4));
    this.scheduler = new OperationScheduler(Math.min(MAX_CONCURRENCY_CAP, Math.max(1, wanted)), Math.max(0, opts.queueLimit ?? 32));
    this.wsUrl = WsClient.toWsUrl(opts.relayUrl);
    this.plugins = new PluginAdmin((m) => this.send(m), this.log);
  }

  static toWsUrl(relayUrl: string): string {
    const u = new URL(relayUrl);
    u.protocol = u.protocol === 'https:' ? 'wss:' : u.protocol === 'http:' ? 'ws:' : u.protocol;
    if (!u.pathname.endsWith('/ws')) u.pathname = u.pathname.replace(/\/$/, '') + '/ws';
    return u.toString();
  }

  /** O(1) live status for the console; no network request. */
  status(): { online: boolean; connecting: boolean; inFlight: number } {
    return { online: this.welcomed && this.ws?.readyState === WebSocket.OPEN, connecting: !!this.ws && this.ws.readyState === WebSocket.CONNECTING, inFlight: this.callsInFlight };
  }

  /** Pause only when idle, so opening local settings never cancels an in-flight tool call. */
  pauseForSettings(): boolean { if (this.settingsPaused || this.callsInFlight > 0 || this.opts.approvedCommand?.hasActiveJobs()) return false; this.settingsPaused = true; return true; }
  resumeAfterSettings(): void { this.settingsPaused = false; }

  start(): void { this.stopped = false; if (!this.opts.privacyLock) this.plugins.start(); this.connect(); }

  stop(): void {
    this.stopped = true;
    this.welcomed = false;
    this.plugins.stop();
    this.opts.approvedCommand?.stopJobs();
    this.scheduler.cancelAll('Agent stopping.');
    this.privacyChange?.abort();
    this.clearPongTimer();
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    const ws = this.ws;
    this.ws = null;
    ws?.close(1000, 'agent stopped');
  }

  private connect(): void {
    if (this.stopped) return;
    this.log('info', `Connecting to ${this.wsUrl}`);
    const ws = new WebSocket(this.wsUrl, {
      headers: { Authorization: `Bearer ${this.opts.token}`, 'X-BRC-Protocol': String(BRC_PROTOCOL_VERSION) },
      handshakeTimeout: 15_000,
    });
    this.ws = ws;

    ws.on('open', () => {
      this.backoff = DEFAULTS.reconnectMinMs;
      this.unauthorizedCount = 0;
      this.send({ type: 'hello', protocol: BRC_PROTOCOL_VERSION, device: this.deviceInfo(), tools: this.opts.privacyLock ? this.opts.tools.filter(tool => tool.name === 'read_files' || ((this.opts.protectedMaintenance || this.opts.approvedCommand) && tool.name === 'run_command') || (!!this.opts.approvedCommand && tool.name === 'jobs')) : this.opts.tools });
      this.armPongTimer();
      this.log('info', 'Connected, hello sent');
      try { this.opts.onConnected?.(); } catch { /* listener errors must not break the socket */ }
    });

    ws.on('message', (data) => void this.onMessage(data as Buffer));

    ws.on('unexpected-response', (_req, res) => {
      if (res.statusCode === 401 || res.statusCode === 403 || res.statusCode === 410) this.lastUnauthorized = true;
      this.log('error', `Relay refused connection: HTTP ${res.statusCode}`);
      ws.terminate();
    });

    ws.on('close', (code, reason) => {
      if (this.ws !== ws) return; // stale socket (replaced or stopped)
      this.clearPongTimer();
      this.ws = null;
      this.welcomed = false;
      this.privacyChange?.abort();
      this.scheduler.cancelQueued('Relay disconnected before this call started.'); // results could not be delivered anyway
      if (this.stopped) return;
      if (code === 4401 || code === 4403 || code === 4410 || this.lastUnauthorized) {
        this.lastUnauthorized = false;
        void this.handleUnauthorized(code);
        return;
      }
      this.log('warn', `Disconnected (${code} ${reason?.toString() || ''}); retry in ${this.backoff} ms`);
      this.scheduleConnect(this.backoff);
      this.backoff = Math.min(this.backoff * 2, DEFAULTS.reconnectMaxMs);
    });

    ws.on('error', (err) => this.log('error', `Socket error: ${err.message}`));
  }

  private async handleUnauthorized(code: number): Promise<void> {
    this.unauthorizedCount++;
    if (this.opts.onUnauthorized) {
      this.stopped = true;
      const handled = await this.opts.onUnauthorized(code).catch((e) => { this.log('error', `registration check failed: ${e instanceof Error ? e.message : String(e)}`); return false; });
      if (handled) { this.plugins.stop(); return; }
      this.stopped = false;
    }
    const wait = Math.min(DEFAULTS.reconnectMaxMs, 10_000 * this.unauthorizedCount);
    this.log('error', `Device authorization rejected (code ${code}); approve pairing or revoke this agent; retry in ${wait} ms`);
    this.scheduleConnect(wait);
  }

  private scheduleConnect(delay: number): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => { this.reconnectTimer = null; this.connect(); }, delay);
  }

  private async onMessage(raw: Buffer): Promise<void> {
    const msg = parseMessage<RelayMessage>(raw);
    if (!msg) return this.log('warn', 'Dropped malformed frame');
    switch (msg.type) {
      case 'welcome':
        this.welcomed = true;
        this.log('info', `Ready: relay ${msg.relayVersion} (protocol ${msg.protocol}); ${this.opts.tools.length} tools`);
        if (!this.opts.privacyLock) this.plugins.sendStatus();
        return;
      case 'ping':
        this.armPongTimer();
        this.send({ type: 'pong', ts: msg.ts });
        return;
      case 'cancel':
        if (typeof msg.id === 'string' && !cancelOperation(msg.id)) this.inflight.get(msg.id)?.abort(new AgentError('CANCELLED', 'Cancelled by the relay.'));
        return;
      case 'call':
        return this.handleCall(msg);
      case 'privacy_request': {
        const status=this.opts.privacyStatus;
        if(!status||typeof msg.id!=='string'||msg.id.length>80)return;
        if(!this.opts.privacyLock||!this.opts.changePrivacyModel||!status.canChange||
            (msg.model!=='large'&&msg.model!=='off')||!this.pauseForSettings()){
          this.send({type:'privacy_result',id:msg.id,outcome:'denied',privacy:status});return;
        }
        const controller=new AbortController();
        this.privacyChange=controller;
        let outcome:'applied'|'denied'|'failed'='failed';
        try{outcome=await this.opts.changePrivacyModel(msg.model,controller.signal);}
        catch{/* fail closed in the local handler */}
        finally{this.privacyChange=undefined;this.resumeAfterSettings();}
        this.send({type:'privacy_result',id:msg.id,outcome,privacy:status});
        return;
      }
      case 'plugin_admin':
        if (this.opts.privacyLock) {
          this.send({ type: 'plugin_admin_result', id: msg.id, ok: false, error: 'PRIVACY_LOCKED' });
          return;
        }
        return this.plugins.handle(msg);
      case 'error':
        this.log('error', `Relay error ${msg.code}: ${msg.message}`);
        if (msg.fatal) this.stop();
        return;
    }
  }

  private async handleCall(msg: CallMessage): Promise<void> {
    const received = performance.now();
    let started: number | undefined;
    const relayTimeoutMs = Math.min(Number(msg.timeoutMs) > 0 ? Number(msg.timeoutMs) : DEFAULTS.callTimeoutMs, 600_000);
    const reply = (result: ToolResult) => {
      if (process.env.BRC_DEBUG === '1') {
        const detail = result.structuredContent;
        const durationMs = result._meta?.durationMs;
        const label = (value: unknown) => typeof value === 'string' && !/^(?:brc_(?:link|dev|ak)_|sk-)/i.test(value)
          ? value.replace(/[\x00-\x1f\x7f-\x9f]/g, ' ').slice(0, 72)
          : undefined;
        const argumentNames = Object.keys(msg.args ?? {}).filter(key => /^[a-z_][a-z0-9_]{0,39}$/i.test(key));
        this.log('debug', 'call_metadata ' + JSON.stringify({
          callId: label(msg.id),
          tool: label(msg.tool),
          device: { id: label(this.opts.deviceId), name: label(this.opts.name) },
          client: { identifier: label(msg.client?.name), version: label(msg.client?.version), modelHint: label(msg.client?.model) },
          argumentNames: argumentNames.sort().slice(0, 24),
          relayTimeoutMs,
          queueMs: started === undefined ? null : Math.max(0, Math.round(started - received)),
          durationMs: typeof durationMs === 'number' ? durationMs : (started === undefined ? null : Math.max(0, Math.round(performance.now() - started))),
          exitCode: typeof detail?.exitCode === 'number' ? detail.exitCode : undefined,
          toolError: result.isError === true,
          errorCode: label((detail?.error as { code?: unknown } | undefined)?.code),
        }));
      }
      this.send({ type: 'result', id: msg.id, result });
    };
    if (this.settingsPaused) {
      reply(failure(new AgentError('SETTINGS_OPEN', 'Local connection settings are open on the device; this call was not executed. Retry shortly.', true), msg.id));
      return;
    }
    if (this.inflight.has(msg.id)) { reply(failure(new AgentError('DUPLICATE_CALL', 'Duplicate call id; not executed again.'), msg.id)); return; }
    this.callsInFlight++;
    const controller = new AbortController();
    this.inflight.set(msg.id, controller);
    try {
      // The relay gives up at timeoutMs; answer slightly earlier with a structured TIMEOUT. Queue time counts.
      const timeout = Math.max(1_000, relayTimeoutMs - DEADLINE_MARGIN_MS);
      const deadline = Date.now() + timeout;
      const run = (signal: AbortSignal) => {
        started = performance.now();
        return withCallContext({ id: msg.id, client: msg.client ?? null, remote: true, signal, deadline }, async () => {
          const args = msg.args && typeof msg.args === 'object' && !Array.isArray(msg.args) ? msg.args : {};
          if (this.opts.privacyLock) {
            if (msg.tool === 'jobs' && this.opts.approvedCommand) return this.opts.approvedCommand.callJob(args,signal);
            if (msg.tool === 'run_command') {
              if (args.program === 'brc-maintenance' && this.opts.protectedMaintenance) return this.opts.protectedMaintenance.call(args, this.opts.callTool, msg.id, signal);
              if (this.opts.approvedCommand) return this.opts.approvedCommand.call(args, this.opts.callTool, signal);
            }
            return this.opts.privacyLock.call(msg.tool, args, msg.id);
          }
          return this.opts.callTool(msg.tool, msg.args ?? {});
        });
      };
      const execute = (signal: AbortSignal) => isMutatingTool(msg.tool, msg.args ?? {})
        ? runExclusiveMutation(() => run(signal), signal)
        : run(signal);
      let result = (msg.tool === 'jobs' && msg.args?.action === 'cancel')
        ? await run(controller.signal)
        : await this.scheduler.run(msg.id, msg.tool, timeout, execute);
      if (result && typeof result === 'object') result = { ...(result as object), _meta: { ...((result as { _meta?: object })._meta), agentQueueMs: Math.max(0, Math.round((started ?? received) - received)) } };
      reply(result as ToolResult);
    } catch (err) {
      reply(failure(err, msg.id));
    } finally { this.inflight.delete(msg.id); this.callsInFlight--; }
  }

  private send(msg: AgentMessage): void {
    const ws = this.ws;
    if (ws?.readyState !== WebSocket.OPEN) return;
    try {
      const frame = boundedAgentFrame(msg);
      if (frame.replaced) this.log('warn', 'Oversized/unencodable result replaced with a bounded error');
      ws.send(frame.encoded);
    } catch (e) {
      this.log('warn', `Could not send frame: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  private deviceInfo(): DeviceInfo {
    return {
      deviceId: this.opts.deviceId, name: this.opts.name, platform: reportedPlatform(), arch: process.arch,
      hostname: os.hostname(), agentVersion: this.opts.agentVersion, coreVersion: this.opts.coreVersion,
      privacy: this.opts.privacyStatus,
    };
  }

  private armPongTimer(): void {
    this.clearPongTimer();
    this.pongTimer = setTimeout(() => {
      this.log('warn', 'No ping from relay; forcing reconnect');
      this.ws?.terminate();
    }, DEFAULTS.pongTimeoutMs);
  }

  private clearPongTimer(): void {
    if (this.pongTimer) clearTimeout(this.pongTimer);
    this.pongTimer = null;
  }
}
