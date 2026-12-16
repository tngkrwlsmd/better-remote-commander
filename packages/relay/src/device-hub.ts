import { releasePending } from 'brc-shared/relay-transport';
/**
 * BRC relay device hub: holds live agent sockets, matches call/result by id,
 * runs heartbeat, and exposes the routing API used by MCP/REST layers.
 */
import type WebSocket from 'ws';
import { randomUUID } from 'node:crypto';
import {validFilePermissionRequest,parseFilePermissionReply,type FilePermissionRequest,type FilePermissionReply} from 'brc-shared';
import {
  DEFAULTS, BRC_PROTOCOL_VERSION, parseMessage, sanitizePluginSummary, parsePrivacyStatus, canPrivacyAction,
  type PrivacyStatus, type PrivacyAction,
  type AgentMessage, type RelayMessage, type CallMessage, type DeviceInfo, type ToolDefinition, type ToolResult,
  type PluginAdminMessage, type PluginStatusSummary,
} from 'brc-shared';

export interface ConnectedDevice {
  info: DeviceInfo;
  tools: ToolDefinition[];
  ownerId: string;
  connectedAt: number;
  lastSeen: number;
  socket: WebSocket;
  /** Latest `plugins` report; undefined = agent never reported (too old for plugin admin). */
  plugins?: PluginStatusSummary[];
  pluginsAt?: number;
  privacy?: PrivacyStatus;
  filePermissions?:boolean;
}

export interface PluginAdminOutcome { ok: boolean; error?: string; plugin?: PluginStatusSummary }
export type PluginAdminRequest = Omit<PluginAdminMessage, 'type' | 'id'>;

export interface DeviceSummary {
  deviceId: string;
  name: string;
  platform: string;
  hostname: string;
  agentVersion: string;
  online: boolean;
  lastSeen: number;
  toolCount: number;
}

interface Pending {
  socket: WebSocket;
  cleanup: () => void;
  resolve: (r: ToolResult) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
}

/** Largest tool-result frame the relay forwards to the MCP client. */
const RESULT_FORWARD_LIMIT = 512 * 1024;

export class DeviceHub {
  /** Non-secret id, new on each relay start. Helps spot load-balancer misrouting. */
  readonly instanceId = randomUUID().slice(0, 12);
  private devices = new Map<string, ConnectedDevice>();
  private pending = new Map<string, Pending>();
  private adminPending = new Map<string, { deviceId: string; resolve: (r: PluginAdminOutcome) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  private filePending=new Map<string,{socket:WebSocket;resolve:(r:FilePermissionReply)=>void;reject:(e:Error)=>void;timer:NodeJS.Timeout}>();
  private heartbeat: NodeJS.Timeout;
  private draining = false;
  private closed = false;

  beginDrain(): void { this.draining = true; }
  resume(): void { if (!this.closed) this.draining = false; }
  pendingCount(): number { return this.pending.size + this.adminPending.size + this.filePending.size + [...this.devices.values()].filter(d=>d.privacy?.busy).length; }

  /** Query only active-job counts from connected agents. Unknown is never treated as idle. */
  async deploymentCheck(): Promise<{ready:boolean; pending:number; activeJobs:number; unknownDevices:number}> {
    this.beginDrain();
    const pending = this.pendingCount();
    if (pending) return {ready:false,pending,activeJobs:0,unknownDevices:0};
    const devices = this.list();
    if (devices.length > 64) return {ready:false,pending:0,activeJobs:0,unknownDevices:devices.length};
    let activeJobs=0,unknownDevices=0;
    await Promise.all(devices.map(async device => {
      try {
        const r = await this.call(device.deviceId,'jobs',{action:'list',status:'active',limit:1},{timeoutMs:4000,maintenanceProbe:true});
        const output = r.content.filter(c=>c.type==='text').map(c=>c.text??'').join('\n').trim();
        if(r.isError) throw Error('job query failed');
        const count=r.structuredContent?.count;
        if(typeof count==='number'&&Number.isSafeInteger(count)&&count>=0){activeJobs+=count;return;}
        if(output==='No jobs.') return;
        const m = /^(\d+) job\(s\)(?:, showing \d+)?:/.exec(output);
        if(!m || !Number.isSafeInteger(Number(m[1]))) throw Error('unknown job response');
        activeJobs+=Number(m[1]);
      } catch { unknownDevices++; }
    }));
    const remaining=this.pendingCount();
    return {ready:!remaining&&!activeJobs&&!unknownDevices,pending:remaining,activeJobs,unknownDevices};
  }

  onPrivacy?: (deviceId: string, status: PrivacyStatus) => void;
  onHello?: (device: DeviceInfo, tools: ToolDefinition[]) => void;
  /** Called with every (sanitised) plugin report, e.g. to persist the last-known list. */
  onPlugins?: (deviceId: string, plugins: PluginStatusSummary[]) => void;
  /** Exact UTF-8 payload bytes of tool call/result frames per owner. Counts only, no content; observer errors are swallowed. */
  onWireTraffic?: (ownerId: string, direction: 'to-agent' | 'from-agent', bytes: number) => void;

  constructor(private readonly relayVersion: string, private readonly log: (l: string, m: string) => void) {
    this.heartbeat = setInterval(() => this.tick(), DEFAULTS.pingIntervalMs);
  }

  /** Attach an authenticated socket; the agent must send `hello` as its first frame. */
  attach(socket: WebSocket, ownerId: string, expectedDeviceId?: string, registrationValid?:()=>boolean): void {
    if (this.draining) { socket.close(1012, 'relay maintenance'); return; }
    let deviceId: string | null = null;

    socket.on('message', (raw) => {
      if(registrationValid&&!registrationValid()){socket.close(4410,'registration no longer valid');return;}
      const msg = parseMessage<AgentMessage>(raw as Buffer);
      if (!msg) return;

      if (msg.type === 'hello') {
        if(this.draining)return socket.close(1012,'relay maintenance');
        // Bound and validate the advertised catalog: a malformed or huge hello must not be stored or routed.
        if (!msg.device || typeof msg.device.deviceId !== 'string' || !Array.isArray(msg.tools) || msg.tools.length > 256
          || msg.tools.some((t) => !t || typeof t.name !== 'string' || !/^[a-zA-Z0-9_.:-]{1,128}$/.test(t.name)
            || (t.description !== undefined && (typeof t.description !== 'string' || t.description.length > 32_000))
            || !t.inputSchema || typeof t.inputSchema !== 'object')) {
          this.sendTo(socket, { type: 'error', code: 'INVALID_HELLO', message: 'Invalid or oversized device tool catalog', fatal: true });
          return socket.close(1008, 'invalid catalog');
        }
        if (msg.protocol !== BRC_PROTOCOL_VERSION) {
          this.sendTo(socket, { type: 'error', code: 'PROTOCOL_MISMATCH', message: `relay speaks v${BRC_PROTOCOL_VERSION}`, fatal: true });
          return socket.close(1002, 'protocol mismatch');
        }
        if (expectedDeviceId && msg.device.deviceId !== expectedDeviceId) {
          this.sendTo(socket, { type: 'error', code: 'DEVICE_ID_MISMATCH', message: 'hello.deviceId does not match the paired device token', fatal: true });
          return socket.close(4403, 'device id mismatch');
        }
        deviceId = msg.device.deviceId;
        const prev = this.devices.get(deviceId);
        if (prev && prev.ownerId !== ownerId) {
          this.sendTo(socket, { type: 'error', code: 'DEVICE_OWNER_MISMATCH', message: 'device ID is already connected under another owner', fatal: true });
          return socket.close(4403, 'device owner mismatch');
        }
        // Do not let a second process with the same device identity evict a live socket.
        // A genuinely stale socket is replaced only after its close/heartbeat timeout.
        if (prev && prev.socket !== socket && prev.socket.readyState === 1) {
          this.sendTo(socket, { type: 'error', code: 'DEVICE_ALREADY_CONNECTED', message: 'device already has an active connection', fatal: true });
          return socket.close(4409, 'device already connected');
        }
        if (prev && prev.socket !== socket) {
          this.log('info', `device ${deviceId} reconnected; closing stale socket`);
          prev.socket.terminate();
        }
        this.devices.set(deviceId, { info: {deviceId:msg.device.deviceId,name:msg.device.name,platform:msg.device.platform,arch:msg.device.arch,hostname:msg.device.hostname,agentVersion:msg.device.agentVersion,coreVersion:msg.device.coreVersion}, tools: msg.tools, ownerId, connectedAt: Date.now(), lastSeen: Date.now(), socket });
        this.sendTo(socket, { type: 'welcome', protocol: BRC_PROTOCOL_VERSION, relayVersion: this.relayVersion, serverTime: Date.now() });
        this.log('info', `device online: ${msg.device.name} [${deviceId}] ${msg.device.platform} tools=${msg.tools.length}`);
        try { this.onHello?.(msg.device, msg.tools); } catch (e) { this.log('warn', `onHello failed: ${e instanceof Error ? e.message : String(e)}`); }
        return;
      }

      if (!deviceId) return; // ignore anything before hello
      const dev = this.devices.get(deviceId);
      // Ignore late frames from a socket replaced by a newer connection: a stale pong/result
      // must not keep the replacement 'alive' or complete its calls.
      if (!dev || dev.socket !== socket) return;
      dev.lastSeen = Date.now();

      if (msg.type === 'pong') return;
      if (msg.type === 'result') {
        const p = this.pending.get(msg.id);
        if (!p || p.socket !== socket) return;
        this.pending.delete(msg.id);
        releasePending(p);
        const resultBytes = Buffer.isBuffer(raw) ? raw.length : Array.isArray(raw) ? raw.reduce((n, b) => n + b.length, 0) : (raw as ArrayBuffer).byteLength;
          try { this.onWireTraffic?.(dev.ownerId, 'from-agent', resultBytes); } catch { /* telemetry must not alter tool execution */ }
        if (msg.error) p.reject(new Error(`${msg.error.code}: ${msg.error.message}`));
        else if (resultBytes > RESULT_FORWARD_LIMIT) {
          // Protects the MCP stream even when the agent is old and has no result cap.
          // The operation may already have completed, so never invite a blind retry.
          const message = 'Tool response exceeded the relay 512 KiB forwarding budget. For reads request fewer lines/pages/images. For mutations inspect the current file or job state BEFORE retrying.';
          p.resolve({ isError: true, content: [{ type: 'text', text: 'RESULT_TOO_LARGE: ' + message }],
            structuredContent: { error: { code: 'RESULT_TOO_LARGE', message, retryable: false }, recovery: { automaticRetry: false }, truncated: true } });
        }
        else p.resolve(msg.result ?? { content: [] });
        return;
      }
      if(msg.type==='file_permission_status'){dev.filePermissions=msg.supported===true;return;}
      if(msg.type==='file_permission_result'){
        const p=this.filePending.get(msg.id);if(!p||p.socket!==socket)return;
        this.filePending.delete(msg.id);clearTimeout(p.timer);
        const reply=parseFilePermissionReply(msg.reply);
        if(reply)p.resolve(reply);else p.reject(new Error('INVALID_FILE_PERMISSION_REPLY'));
        return;
      }
      if (msg.type === 'privacy_status') {
        const status=parsePrivacyStatus(msg.status);
        if(status){dev.privacy=status;try{this.onPrivacy?.(deviceId,status);}catch{/* status persistence failure must not break the connection */}}
        return;
      }
      if (msg.type === 'plugins') {
        if (!dev || !Array.isArray(msg.plugins)) return;
        dev.plugins = msg.plugins.slice(0, 500).map(sanitizePluginSummary).filter((p): p is PluginStatusSummary => !!p);
        dev.pluginsAt = Date.now();
        try { this.onPlugins?.(deviceId, dev.plugins); } catch (e) { this.log('warn', `onPlugins failed: ${e instanceof Error ? e.message : String(e)}`); }
        return;
      }
      if (msg.type === 'plugin_admin_result') {
        const p = typeof msg.id === 'string' ? this.adminPending.get(msg.id) : undefined;
        if (!p || p.deviceId !== deviceId) return;
        this.adminPending.delete(msg.id);
        clearTimeout(p.timer);
        const plugin = msg.plugin ? sanitizePluginSummary(msg.plugin) ?? undefined : undefined;
        p.resolve({ ok: msg.ok === true, error: typeof msg.error === 'string' ? msg.error.slice(0, 2000) : undefined, plugin });
      }
    });

    socket.on('close', () => {
      for(const [id,p] of this.filePending)if(p.socket===socket){this.filePending.delete(id);clearTimeout(p.timer);p.reject(new Error('DEVICE_DISCONNECTED'));}
      // Calls in flight on this socket can never be answered: fail them now instead of waiting for the timeout.
      for (const [id, p] of this.pending) {
        if (p.socket !== socket) continue;
        releasePending(p); this.pending.delete(id);
        p.reject(new Error('DEVICE_DISCONNECTED: operation outcome may be unknown; do not blindly retry mutations'));
      }
      if (deviceId && this.devices.get(deviceId)?.socket === socket) {
        this.devices.delete(deviceId);
        this.log('info', `device offline: ${deviceId}`);
        for (const [id, p] of this.adminPending) {
          if (p.deviceId !== deviceId) continue;
          this.adminPending.delete(id);
          clearTimeout(p.timer);
          p.reject(new Error(`DEVICE_OFFLINE: ${deviceId} disconnected`));
        }
      }
    });
  }

  /** Route a tool call to a device. Throws if offline or timed out. */
  call(deviceId: string, tool: string, args: Record<string, unknown>, opts: { client?: CallMessage['client']; timeoutMs?: number; signal?: AbortSignal; maintenanceProbe?: boolean } = {}): Promise<ToolResult> {
    if (this.draining && !(opts.maintenanceProbe && tool==='jobs' && args.action==='list' && args.status==='active')) return Promise.reject(new Error('RELAY_DRAINING: request was not dispatched; retry after maintenance'));
    const dev = this.devices.get(deviceId);
    if (!dev) return Promise.reject(new Error(`DEVICE_OFFLINE: ${deviceId}`));
    if (!dev.tools.some((t) => t.name === tool)) return Promise.reject(new Error(`UNKNOWN_TOOL: ${tool}`));
    if (opts.signal?.aborted) return Promise.reject(new Error('CALL_CANCELLED'));
    // Bounded admission: global, per-device and outbound-buffer limits keep one client from exhausting the relay.
    if (this.pending.size >= 512) return Promise.reject(new Error('RELAY_BUSY'));
    let onDevice = 0;
    for (const p of this.pending.values()) if (p.socket === dev.socket) onDevice++;
    if (onDevice >= 64) return Promise.reject(new Error('DEVICE_BUSY: too many outstanding calls for this device'));
    if (dev.socket.readyState !== dev.socket.OPEN) return Promise.reject(new Error(`DEVICE_OFFLINE: ${deviceId}`));
    if (dev.socket.bufferedAmount > 8 * 1024 * 1024) return Promise.reject(new Error('RELAY_BACKPRESSURE: outbound device buffer is full; request was not dispatched'));
    if (Buffer.byteLength(JSON.stringify(args)) > 16 * 1024 * 1024) return Promise.reject(new Error('CALL_TOO_LARGE: split the operation into smaller bounded requests'));
    const id = randomUUID();
    const timeoutMs = opts.timeoutMs ?? DEFAULTS.callTimeoutMs;
    return new Promise<ToolResult>((resolve, reject) => {
      const abort = () => {
        const p = this.pending.get(id); if (!p) return;
        this.pending.delete(id); releasePending(p);
        this.sendTo(dev.socket, { type: 'cancel', id, reason: 'client cancelled' });
        reject(new Error('CALL_CANCELLED'));
      };
      const cleanup = () => opts.signal?.removeEventListener('abort', abort);
      const timer = setTimeout(() => {
        this.pending.delete(id);
        cleanup();
        this.sendTo(dev.socket, { type: 'cancel', id, reason: 'relay deadline' });
        reject(new Error(`CALL_TIMEOUT: ${tool} after ${timeoutMs} ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer, socket: dev.socket, cleanup });
      opts.signal?.addEventListener('abort', abort, { once: true });
      const sentBytes = this.sendTo(dev.socket, { type: 'call', id, tool, args, client: opts.client, timeoutMs });
      if (sentBytes) try { this.onWireTraffic?.(dev.ownerId, 'to-agent', sentBytes); } catch { /* observer failure must not interrupt execution */ }
    });
  }

  /**
   * Send an owner-approved plugin_admin request to a device and wait for its result.
   * Rejects with DEVICE_OFFLINE, PLUGINS_UNSUPPORTED (agent never sent `plugins`) or ADMIN_TIMEOUT.
   */
  pluginAdmin(deviceId: string, req: PluginAdminRequest, timeoutMs = 30_000): Promise<PluginAdminOutcome> {
    if (this.draining) return Promise.reject(new Error('RELAY_DRAINING: request was not dispatched; retry after maintenance'));
    const dev = this.devices.get(deviceId);
    if (!dev) return Promise.reject(new Error(`DEVICE_OFFLINE: ${deviceId}`));
    if (!dev.plugins) return Promise.reject(new Error('PLUGINS_UNSUPPORTED: this agent version does not support plugins; update brc-agent'));
    const id = randomUUID();
    return new Promise<PluginAdminOutcome>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.adminPending.delete(id);
        reject(new Error(`ADMIN_TIMEOUT: ${req.action} still running after ${timeoutMs} ms`));
      }, timeoutMs);
      this.adminPending.set(id, { deviceId, resolve, reject, timer });
      this.sendTo(dev.socket, { type: 'plugin_admin', id, ...req });
    });
  }

  filePermissionAdmin(deviceId:string,request:FilePermissionRequest):Promise<FilePermissionReply>{
    const dev=this.devices.get(deviceId);
    if(this.draining||!dev?.filePermissions||dev.socket.readyState!==1||!validFilePermissionRequest(request))return Promise.reject(new Error('FILE_PERMISSION_UNAVAILABLE'));
    if([...this.filePending.values()].filter(p=>p.socket===dev.socket).length>=4)return Promise.reject(new Error('FILE_PERMISSION_BUSY'));
    const id=randomUUID();
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{this.filePending.delete(id);reject(new Error('FILE_PERMISSION_TIMEOUT'));},15000);
      this.filePending.set(id,{socket:dev.socket,resolve,reject,timer});
      this.sendTo(dev.socket,{type:'file_permission_admin',id,request});
    });
  }
  privacyAction(deviceId:string,action:PrivacyAction):boolean {
    const dev=this.devices.get(deviceId);
    if(this.draining||!dev?.privacy||dev.socket.readyState!==1||!canPrivacyAction(dev.privacy,action))return false;
    try{dev.socket.send(JSON.stringify({type:'privacy_admin',action}));dev.privacy={...dev.privacy,busy:action,progress:0};return true;}catch{return false;}
  }

  /** Latest plugin report of an online device (undefined when offline or never reported). */
  plugins(deviceId: string): PluginStatusSummary[] | undefined {
    return this.devices.get(deviceId)?.plugins;
  }

  list(ownerId?: string): DeviceSummary[] {
    return [...this.devices.values()]
      .filter((d) => !ownerId || d.ownerId === ownerId)
      .map((d) => ({
        deviceId: d.info.deviceId, name: d.info.name, platform: d.info.platform, hostname: d.info.hostname,
        agentVersion: d.info.agentVersion, online: true, lastSeen: d.lastSeen, toolCount: d.tools.length,
      }));
  }

  get(deviceId: string): ConnectedDevice | undefined { return this.devices.get(deviceId); }

  /** Single online device for an owner, or null when 0 or >1 (caller must ask for deviceId). */
  resolveDefault(ownerId?: string): string | null {
    const list = this.list(ownerId);
    return list.length === 1 ? list[0].deviceId : null;
  }

  private tick(): void {
    const now = Date.now();
    for (const [id, dev] of this.devices) {
      if (now - dev.lastSeen > DEFAULTS.pongTimeoutMs) {
        this.log('warn', `device ${id} missed heartbeats; terminating`);
        dev.socket.terminate();
        this.devices.delete(id);
        continue;
      }
      this.sendTo(dev.socket, { type: 'ping', ts: now });
    }
  }

  private sendTo(socket: WebSocket, msg: RelayMessage): number {
    if (socket.readyState !== socket.OPEN) return 0;
    try { const frame = JSON.stringify(msg); socket.send(frame); return this.onWireTraffic ? Buffer.byteLength(frame) : 0; } catch { socket.terminate(); return 0; }
  }

  close(): void {
    if (this.closed) return;
    this.closed=true;
    this.beginDrain();
    clearInterval(this.heartbeat);
    for (const p of this.pending.values()) { releasePending(p); p.reject(new Error('RELAY_SHUTDOWN: operation outcome may be unknown; query job status before retrying')); }
    this.pending.clear();
    for (const p of this.adminPending.values()) { clearTimeout(p.timer); p.reject(new Error('RELAY_SHUTDOWN: operation outcome may be unknown')); }
    this.adminPending.clear();
    for(const p of this.filePending.values()){clearTimeout(p.timer);p.reject(new Error('RELAY_SHUTDOWN'));}this.filePending.clear();
    for (const d of this.devices.values()) d.socket.close(1001, 'relay shutdown');
  }
}
