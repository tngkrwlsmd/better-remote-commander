/**
 * BRC relay store on node:sqlite (Node >= 22.13, no native build).
 * Tables: users, oauth_clients, auth_codes, tokens, devices, device_codes, audit.
 */
import { DatabaseSync } from 'node:sqlite';
import { OperationObserver } from '../mcp/operation-risk.js';
import { createAccountLifecycleSchema,accountState } from '../features/account-lifecycle.js';
import { createUnregisterSchema,pendingRemoval } from '../features/device-unregister.js';
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import type { UsageRecord, UsageDay, McpEstimateDelta, McpEstimateExtra } from '../features/usage.js';
import type { SkillRow, SkillRequest } from '../features/skills.js';

export const AUDIT_LOG_RETENTION_DAYS = 7;
export const SECURITY_EVENT_RETENTION_DAYS = 14;
const DAY_MS = 86_400_000;

/** Allowed lifetimes (days) of a private connection link. Capped at 90: a URL is a bearer credential. */
export const CONNECTION_LINK_DAYS = [1, 7, 30, 90];
export interface ConnectionLinkRow { id: string; user_id: string; name: string; mode: 'read' | 'full'; key_hash: string; created_at: number; expires_at: number }
export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');
export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');

export function hashPassword(pw: string): string {
  const salt = randomBytes(16).toString('hex');
  return `${salt}:${scryptSync(pw, salt, 64).toString('hex')}`;
}
export function verifyPassword(pw: string, stored: string): boolean {
  const [salt, hash] = stored.split(':');
  if (!salt || !hash) return false;
  const a = Buffer.from(hash, 'hex'); const b = scryptSync(pw, salt, 64);
  return a.length === b.length && timingSafeEqual(a, b);
}

export interface UserRow { id: string; username: string; password_hash: string; created_at: number }
export interface ClientRow { client_id: string; client_secret: string | null; metadata: string; created_at: number }
export interface AuthCodeRow { code: string; client_id: string; user_id: string; code_challenge: string; redirect_uri: string; scopes: string; resource: string | null; expires_at: number }
export interface TokenRow { token_hash: string; kind: 'access' | 'refresh'; client_id: string; user_id: string; scopes: string; resource: string | null; expires_at: number | null; created_at: number; revoked: number; family_id: string | null; rotated_at: number | null }
export interface DeviceRow { device_id: string; user_id: string; name: string; token_hash: string; platform: string | null; created_at: number; last_seen: number | null; paused: number }

export class DeviceOwnershipError extends Error {
  constructor() { super('DEVICE_ALREADY_PAIRED'); this.name = 'DeviceOwnershipError'; }
}
export interface DeviceCodeRow { device_code: string; user_code: string; client_name: string; user_id: string | null; approved: number; denied: number; device_id: string | null; expires_at: number; created_at: number; replace_approved: number }
export interface AuditRow { id: number; ts: number; user_id: string | null; device_id: string | null; client: string | null; tool: string; args_hash: string | null; ok: number; ms: number | null; error: string | null }

export interface AuditFilter {
  service?:'brc'|'arc'; auth?:'oauth'|'apikey'|'link'|'admin'; ok?:0|1;
  since?:number; until?:number; query?:string; deviceIds?:string[];
}
export type ActivityKind = 'mcp_call' | 'security_event';
export type ActivityPayload =
  | { ts: number; device: string; tool: string; ok: boolean; ms: number | null }
  | { ts: number; event: string; ip: string; ok: boolean };
export interface ActivityEvent { id: number; user_id: string; kind: ActivityKind; ts: number; payload: ActivityPayload }

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_clients (client_id TEXT PRIMARY KEY, client_secret TEXT, metadata TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS security_client_access (client_id TEXT PRIMARY KEY REFERENCES oauth_clients(client_id) ON DELETE CASCADE, mode TEXT NOT NULL CHECK(mode IN ('read','full')), device_ids TEXT);
CREATE TABLE IF NOT EXISTS auth_codes (code TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL, code_challenge TEXT NOT NULL, redirect_uri TEXT NOT NULL, scopes TEXT NOT NULL, resource TEXT, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL, user_id TEXT NOT NULL, scopes TEXT NOT NULL, resource TEXT, expires_at INTEGER, created_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, platform TEXT, created_at INTEGER NOT NULL, last_seen INTEGER, paused INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS device_codes (device_code TEXT PRIMARY KEY, user_code TEXT UNIQUE NOT NULL, client_name TEXT NOT NULL, user_id TEXT, approved INTEGER NOT NULL DEFAULT 0, denied INTEGER NOT NULL DEFAULT 0, device_id TEXT, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id TEXT, device_id TEXT, client TEXT, tool TEXT NOT NULL, args_hash TEXT, ok INTEGER NOT NULL, ms INTEGER, error TEXT);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS activity_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('mcp_call','security_event')),
 ts INTEGER NOT NULL,
 payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_events_user_id ON activity_events(user_id,id);
CREATE TABLE IF NOT EXISTS activity_state (
 user_id TEXT PRIMARY KEY,
 pruned_through INTEGER NOT NULL DEFAULT 0
);
`;

/* Plugins: AI install requests awaiting owner approval, and last-known plugin lists per device.
   Neither table ever holds env values or header values (secrets go straight to the agent). */
const PLUGIN_SCHEMA = `
CREATE TABLE IF NOT EXISTS plugin_requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, device_id TEXT, client TEXT, registry_name TEXT, custom_type TEXT, custom_spec TEXT, plugin_id TEXT, reason TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL, decided_at INTEGER, result TEXT);
CREATE INDEX IF NOT EXISTS plugin_requests_user ON plugin_requests(user_id, status);
CREATE TABLE IF NOT EXISTS device_plugins (device_id TEXT PRIMARY KEY, plugins TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS device_privacy (device_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE, status TEXT NOT NULL);
`;

export type PluginRequestStatus = 'pending' | 'approved' | 'installed' | 'failed' | 'rejected';
export interface PluginRequestRow {
  id: string; user_id: string; device_id: string | null; client: string | null;
  registry_name: string | null; custom_type: string | null; custom_spec: string | null; plugin_id: string | null;
  reason: string; status: PluginRequestStatus; created_at: number; decided_at: number | null; result: string | null;
}
export const MAX_PENDING_PLUGIN_REQUESTS = 20;

export class SqliteStore {
  readonly db: DatabaseSync;
  readonly operationRisk: OperationObserver;
  private readonly activityListeners = new Set<(event: ActivityEvent) => void>();

  constructor(file: string) {
    if (file !== ':memory:') mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
    this.db.exec(SCHEMA);
    this.db.exec(PLUGIN_SCHEMA);
    createUnregisterSchema(this.db);
    createAccountLifecycleSchema(this.db);
    // Additive, backward-compatible migration for databases created before token rotation tracking.
    this.ensureColumn('tokens', 'family_id', 'TEXT');
    this.ensureColumn('tokens', 'rotated_at', 'INTEGER');
    this.db.exec('CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family_id)');
    // Pairing records pin the device id requested at /device/start and whether the user explicitly approved replacing it.
    this.ensureColumn('device_codes', 'replace_approved', 'INTEGER NOT NULL DEFAULT 0');
    this.db.exec("CREATE TABLE IF NOT EXISTS operator_disabled_devices(device_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE)");
    this.ensureApiKeys();
    this.ensureOAuthGrants();
    this.operationRisk = new OperationObserver(this.db);
  }

  /* ---------- users ---------- */
  getUserByName(username: string): UserRow | undefined {
    return this.db.prepare('SELECT * FROM users WHERE username = ?').get(username) as UserRow | undefined;
  }
  getUser(id: string): UserRow | undefined {
    if(accountState(this.db,id)!=='active')return undefined;
    return this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
  }
  upsertUser(username: string, password: string): UserRow {
    const existing = this.getUserByName(username);
    const hash = hashPassword(password);
    if (existing) {
      this.db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, existing.id);
      return { ...existing, password_hash: hash };
    }
    const row: UserRow = { id: randomToken(12), username, password_hash: hash, created_at: Date.now() };
    this.db.prepare('INSERT INTO users VALUES (?,?,?,?)').run(row.id, row.username, row.password_hash, row.created_at);
    return row;
  }

  /** Explicit creation only. Never overwrite an existing user's password. */
  createUser(username:string,password:string):UserRow {
    const row:UserRow={id:randomToken(12),username,password_hash:hashPassword(password),created_at:Date.now()};
    this.db.prepare('INSERT INTO users (id,username,password_hash,created_at) VALUES (?,?,?,?)').run(row.id,row.username,row.password_hash,row.created_at);
    return row;
  }

  /* ---------- oauth clients ---------- */
  getClient(clientId: string): ClientRow | undefined {
    return this.db.prepare('SELECT * FROM oauth_clients WHERE client_id = ?').get(clientId) as ClientRow | undefined;
  }
  insertClient(row: ClientRow, restricted = false): void {
    const insert = () => this.db.prepare('INSERT INTO oauth_clients VALUES (?,?,?,?)').run(row.client_id, row.client_secret, row.metadata, row.created_at);
    if (!restricted) { insert(); return; }
    // Admin-approved clients start on the read-only placeholder until the first token exchange fills in the user's devices.
    this.db.exec('BEGIN IMMEDIATE');
    try {
      insert();
      this.db.prepare('INSERT INTO security_client_access(client_id,mode,device_ids) VALUES(?,?,?)').run(row.client_id,'read','[]');
      this.db.exec('COMMIT');
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }
  /** Service a token resource belongs to; ARC tokens are issued for the /arc/mcp path. */
  private accessService(resource: string): 'brc' | 'arc' {
    try { return new URL(resource).pathname.replace(/\/+$/, '') === '/arc/mcp' ? 'arc' : 'brc'; } catch { return 'brc'; }
  }
  /** True while a client only carries the automatic read-only, no-device policy and no saved service policy exists. */
  private untouchedClientAccess(clientId: string, service: 'brc' | 'arc'): boolean {
    if (this.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_service_access'").get() && this.db.prepare('SELECT 1 FROM security_service_access WHERE client_id=? AND service=?').get(clientId, service)) return false;
    const row = this.db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(clientId) as { mode: string; device_ids: string | null } | undefined;
    return !row || (row.mode === 'read' && row.device_ids === '[]');
  }
  /** First-connection default: read-only, every device the connecting user owns (ARC ids keep their 'arc:' prefix). */
  private applyDefaultClientAccess(clientId: string, userId: string, resource: string): void {
    const service = this.accessService(resource);
    const owned = (this.db.prepare('SELECT device_id FROM devices WHERE user_id=? ORDER BY created_at').all(userId) as unknown as { device_id: string }[]).map((d) => d.device_id);
    if (this.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get())
      owned.push(...(this.db.prepare('SELECT device_id FROM arc_reverse_devices WHERE user_id=? ORDER BY name,device_id').all(userId) as unknown as { device_id: string }[]).map((d) => 'arc:' + d.device_id));
    this.db.prepare('INSERT INTO security_client_access(client_id,mode,device_ids) VALUES(?,?,?) ON CONFLICT(client_id) DO UPDATE SET mode=excluded.mode,device_ids=excluded.device_ids').run(clientId, 'read', JSON.stringify(owned));
    if (this.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_service_access'").get())
      this.db.prepare('INSERT INTO security_service_access(client_id,service,mode,device_ids) VALUES(?,?,?,?) ON CONFLICT(client_id,service) DO UPDATE SET mode=excluded.mode,device_ids=excluded.device_ids').run(clientId, service, 'read', JSON.stringify(owned.filter((id) => id.startsWith('arc:') === (service === 'arc'))));
  }
  /**
   * Promote a pending DCR client (when given) and persist its first tokens and grant in one transaction.
   * A first connection starts read-only on every device the connecting user owns for that service; omitting
   * that policy would silently fall back to full access on every device.
   */
  finalizeClientAuthorization(client: ClientRow | null, accessToken: TokenRow, refreshToken: TokenRow, userId: string, clientId: string, resource: string): void {
    const connectedAt = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const known = this.getClient(clientId);
      if (client && !known) {
        this.db.prepare('INSERT INTO oauth_clients VALUES (?,?,?,?)').run(client.client_id, client.client_secret, client.metadata, client.created_at);
        this.applyDefaultClientAccess(client.client_id, userId, resource);
      } else if (known && !this.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(userId, clientId, resource) && this.untouchedClientAccess(clientId, this.accessService(resource))) {
        this.applyDefaultClientAccess(clientId, userId, resource);
      }
      this.insertToken(accessToken);
      this.insertToken(refreshToken);
      this.db.prepare('INSERT INTO oauth_grants(user_id,client_id,resource,first_connected,last_authenticated) VALUES(?,?,?,?,?) ON CONFLICT(user_id,client_id,resource) DO UPDATE SET last_authenticated=excluded.last_authenticated,revoked=0').run(userId,clientId,resource,connectedAt,connectedAt);
      this.db.exec('COMMIT');
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }

  /* ---------- auth codes ---------- */
  insertAuthCode(row: AuthCodeRow): void {
    this.db.prepare('INSERT INTO auth_codes VALUES (?,?,?,?,?,?,?,?)')
      .run(row.code, row.client_id, row.user_id, row.code_challenge, row.redirect_uri, row.scopes, row.resource, row.expires_at);
  }
  takeAuthCode(code: string): AuthCodeRow | undefined {
    const row = this.db.prepare('SELECT * FROM auth_codes WHERE code = ?').get(code) as AuthCodeRow | undefined;
    if (row) this.db.prepare('DELETE FROM auth_codes WHERE code = ?').run(code);
    return row && row.expires_at > Date.now() ? row : undefined;
  }
  peekAuthCode(code: string): AuthCodeRow | undefined {
    const row = this.db.prepare('SELECT * FROM auth_codes WHERE code = ?').get(code) as AuthCodeRow | undefined;
    return row && row.expires_at > Date.now() ? row : undefined;
  }

  /* ---------- tokens ---------- */
  private ensureColumn(table: string, column: string, definition: string): void {
    const columns = this.db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
    if (!columns.some((c) => c.name === column)) this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
  insertToken(row: TokenRow): void {
    this.db.prepare('INSERT INTO tokens (token_hash,kind,client_id,user_id,scopes,resource,expires_at,created_at,revoked,family_id,rotated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .run(row.token_hash, row.kind, row.client_id, row.user_id, row.scopes, row.resource, row.expires_at, row.created_at, row.revoked, row.family_id ?? null, row.rotated_at ?? null);
  }
  getToken(raw: string, kind: 'access' | 'refresh'): TokenRow | undefined {
    const row = this.db.prepare('SELECT * FROM tokens WHERE token_hash = ? AND kind = ? AND revoked = 0').get(sha256(raw), kind) as TokenRow | undefined;
    if (!row || !this.getUser(row.user_id)) return undefined;
    if (row.expires_at !== null && row.expires_at <= Date.now()) return undefined;
    return row;
  }
  /** Look up a token regardless of revocation/expiry (needed to spot reuse of an already-rotated refresh token). */
  findToken(raw: string, kind: 'access' | 'refresh'): TokenRow | undefined {
    return this.db.prepare('SELECT * FROM tokens WHERE token_hash = ? AND kind = ?').get(sha256(raw), kind) as TokenRow | undefined;
  }
  /**
   * Atomically mark an active refresh token as rotated (revoked) and attach it to a token family.
   * Returns false when the token was already revoked/rotated, so a concurrent replay cannot mint twice.
   */
  rotateRefreshToken(raw: string, familyId: string, rotatedAt: number): boolean {
    return Number(this.db.prepare('UPDATE tokens SET revoked = 1, rotated_at = ?, family_id = ? WHERE token_hash = ? AND kind = \'refresh\' AND revoked = 0 AND rotated_at IS NULL')
      .run(rotatedAt, familyId, sha256(raw)).changes) === 1;
  }
  /** Revoke every access and refresh token descended from one authorization (reuse detection). */
  revokeTokenFamily(familyId: string): void {
    this.db.prepare('UPDATE tokens SET revoked = 1 WHERE family_id = ?').run(familyId);
  }
  revokeToken(raw: string): void {
    this.db.prepare('UPDATE tokens SET revoked = 1 WHERE token_hash = ?').run(sha256(raw));
  }
  revokeTokensForClient(clientId: string, userId?: string): void {
    if (userId) this.db.prepare('UPDATE tokens SET revoked = 1 WHERE client_id = ? AND user_id = ?').run(clientId, userId);
    else this.db.prepare('UPDATE tokens SET revoked = 1 WHERE client_id = ?').run(clientId);
  }

  /* ---------- devices ---------- */
  getDeviceByToken(raw: string): DeviceRow | undefined {
    return this.db.prepare('SELECT * FROM devices WHERE token_hash = ?').get(sha256(raw)) as DeviceRow | undefined;
  }
  getDevice(deviceId: string): DeviceRow | undefined {
    return this.db.prepare('SELECT * FROM devices WHERE device_id = ?').get(deviceId) as DeviceRow | undefined;
  }
  listDevices(userId: string): DeviceRow[] {
    return this.db.prepare('SELECT * FROM devices WHERE user_id = ? ORDER BY created_at').all(userId) as unknown as DeviceRow[];
  }
  /** Creates (or re-keys) a device and returns the raw token once. */
  issueDeviceToken(deviceId: string, userId: string, name: string, platform: string | null): string {
    if(pendingRemoval(this.db,'brc',deviceId))throw new DeviceOwnershipError();
    const raw = `brc_dev_${randomToken(32)}`;
    const existing = this.getDevice(deviceId);
    if (existing) {
      if (existing.user_id !== userId) throw new DeviceOwnershipError();
      this.db.prepare('UPDATE devices SET token_hash = ?, name = ?, platform = ? WHERE device_id = ? AND user_id = ?').run(sha256(raw), name, platform, deviceId, userId);
    } else {
      this.db.prepare('INSERT INTO devices (device_id, user_id, name, token_hash, platform, created_at) VALUES (?,?,?,?,?,?)')
        .run(deviceId, userId, name, sha256(raw), platform, Date.now());
    }
    return raw;
  }
  touchDevice(deviceId: string): void {
    this.db.prepare('UPDATE devices SET last_seen = ? WHERE device_id = ?').run(Date.now(), deviceId);
  }
  operatorDisabled(deviceId:string):boolean{return !!this.db.prepare('SELECT 1 FROM operator_disabled_devices WHERE device_id=?').get(deviceId);}
  setOperatorDeviceDisabled(deviceId:string,disabled:boolean):void{
    this.db.exec('BEGIN IMMEDIATE');
    try{
      if(disabled)this.db.prepare('INSERT OR IGNORE INTO operator_disabled_devices VALUES(?)').run(deviceId);
      else this.db.prepare('DELETE FROM operator_disabled_devices WHERE device_id=?').run(deviceId);
      this.setDevicePaused(deviceId,disabled);
      this.db.exec('COMMIT');
    }catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  setDevicePaused(deviceId: string, paused: boolean): void {
    if(!paused&&(pendingRemoval(this.db,'brc',deviceId)||this.operatorDisabled(deviceId)))return;
    this.db.prepare('UPDATE devices SET paused = ? WHERE device_id = ?').run(paused ? 1 : 0, deviceId);
  }
  deleteDevice(deviceId: string): void {
    this.db.prepare('DELETE FROM devices WHERE device_id = ?').run(deviceId);
    this.db.prepare('DELETE FROM device_plugins WHERE device_id = ?').run(deviceId);
  }

  /* ---------- device pairing codes ---------- */
  createDeviceCode(clientName: string, ttlMs: number, deviceId: string | null = null): DeviceCodeRow {
    const row: DeviceCodeRow = {
      device_code: randomToken(32), user_code: SqliteStore.userCode(), client_name: clientName,
      user_id: null, approved: 0, denied: 0, device_id: deviceId, expires_at: Date.now() + ttlMs, created_at: Date.now(), replace_approved: 0,
    };
    this.db.prepare('INSERT INTO device_codes (device_code,user_code,client_name,user_id,approved,denied,device_id,expires_at,created_at,replace_approved) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .run(row.device_code, row.user_code, row.client_name, row.user_id, row.approved, row.denied, row.device_id, row.expires_at, row.created_at, row.replace_approved);
    return row;
  }
  getDeviceCode(deviceCode: string): DeviceCodeRow | undefined {
    return this.db.prepare('SELECT * FROM device_codes WHERE device_code = ?').get(deviceCode) as DeviceCodeRow | undefined;
  }
  getDeviceCodeByUserCode(userCode: string): DeviceCodeRow | undefined {
    return this.db.prepare('SELECT * FROM device_codes WHERE user_code = ?').get(userCode.toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/^(.{4})(.{4})$/, '$1-$2')) as DeviceCodeRow | undefined;
  }
  /**
   * Approve a pairing code for `userId`. The device id pinned on the pairing record (if any) is authoritative:
   * a mismatching id, a device owned by another account, or replacing an existing same-account device without
   * explicit replacement approval is rejected.
   */
  approveDeviceCode(deviceCode: string, userId: string, deviceId: string, replaceApproved = false): boolean {
    const row = this.getDeviceCode(deviceCode);
    if (!row || row.approved || row.denied || row.expires_at <= Date.now()) return false;
    const pinned = row.device_id ?? '';
    if (pinned && deviceId && deviceId !== pinned) return false;
    const target = pinned || deviceId;
    if (target) {
      const existing = this.getDevice(target);
      if (existing) {
        if (existing.user_id !== userId) return false;
        if (!replaceApproved) return false;
      }
    }
    return Number(this.db.prepare('UPDATE device_codes SET approved=1,user_id=?,device_id=?,replace_approved=? WHERE device_code=? AND approved=0 AND denied=0 AND expires_at>?')
      .run(userId, pinned, replaceApproved ? 1 : 0, deviceCode, Date.now()).changes) === 1;
  }
  denyDeviceCode(deviceCode: string): void {
    this.db.prepare('UPDATE device_codes SET denied = 1 WHERE device_code = ?').run(deviceCode);
  }
  deleteDeviceCode(deviceCode: string): void {
    this.db.prepare('DELETE FROM device_codes WHERE device_code = ?').run(deviceCode);
  }
  private static userCode(): string {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const b = randomBytes(8);
    const s = [...b].map((x) => alphabet[x % alphabet.length]).join('');
    return `${s.slice(0, 4)}-${s.slice(4)}`;
  }

  /* ---------- audit + sanitized live activity ---------- */
  audit(row: Omit<AuditRow, 'id'>): void {
    this.db.prepare('INSERT INTO audit (ts,user_id,device_id,client,tool,args_hash,ok,ms,error) VALUES (?,?,?,?,?,?,?,?,?)')
      .run(row.ts, row.user_id, row.device_id, row.client, row.tool, row.args_hash, row.ok, row.ms, row.error);
    if(row.user_id && row.client) this.db.prepare("UPDATE oauth_grants SET last_used=MAX(COALESCE(last_used,0),?) WHERE user_id=? AND client_id=? AND resource LIKE '%/mcp' AND resource NOT LIKE '%/arc/mcp'").run(row.ts,row.user_id,row.client);
    if (row.user_id) {
      const device = row.device_id
        ? (this.db.prepare('SELECT name FROM devices WHERE device_id=? AND user_id=?').get(row.device_id, row.user_id) as {name:string}|undefined)?.name
        : '관리자';
      try {
        this.recordActivity(row.user_id, 'mcp_call', {
          ts: row.ts, device: device ?? '등록 기기', tool: row.tool, ok: row.ok === 1, ms: row.ms,
        });
      } catch { /* live activity is secondary; preserve the primary audit write */ }
    }
  }
  private readArcAudit<T>(fn:(db:DatabaseSync)=>T):T|undefined {
    const path=process.env.BRC_ARC_AUDIT_DB;
    if(!path)return;
    try{const db=new DatabaseSync(path,{readOnly:true,timeout:100});try{return fn(db);}finally{db.close();}}
    catch{return;}
  }
  arcAuditStamp(userId:string):string {
    const row=this.readArcAudit(db=>db.prepare("SELECT COUNT(*) n,COALESCE(MAX(id),0) last,SUM(CASE WHEN error='execution_pending_or_unknown' THEN 1 ELSE 0 END) pending,SUM(ok) ok,SUM(CASE WHEN ts>? THEN 1 ELSE 0 END) recent FROM audit WHERE user_id=? AND ts>=?").get(Date.now()-DAY_MS,userId,Date.now()-7*DAY_MS));
    return row?JSON.stringify(row):'unavailable';
  }
  recentAudit(userId: string|null, limit = 100, filter:AuditFilter={}): AuditRow[] {
    const where=['ts>=?'],params:(string|number)[]=[Math.max(Date.now()-7*DAY_MS,filter.since??0)];
    if(userId!==null){where.push('user_id=?');params.push(userId);}
    if(filter.until!==undefined){where.push('ts<=?');params.push(filter.until);}
    if(filter.ok!==undefined){where.push('ok=?');params.push(filter.ok);}
    if(filter.auth==='apikey')where.push("client LIKE 'apikey:%'");
    if(filter.auth==='link')where.push("client LIKE 'link:%'");
    if(filter.auth==='admin')where.push("client='admin'");
    if(filter.auth==='oauth')where.push("client IS NOT NULL AND client NOT LIKE 'apikey:%' AND client NOT LIKE 'link:%' AND client<>'admin'");
    if(filter.query){
      const ids=filter.deviceIds??[];
      where.push("(instr(lower(tool),lower(?))>0 OR instr(lower(COALESCE(device_id,'')),lower(?))>0"+(ids.length?' OR device_id IN ('+ids.map(()=>'?').join(',')+')':'')+')');
      params.push(filter.query,filter.query,...ids);
    }
    const suffix=' WHERE '+where.join(' AND ')+' ORDER BY ts DESC,id DESC LIMIT ?';
    const rows=filter.service==='arc'?[]:this.db.prepare('SELECT * FROM audit'+suffix).all(...params,limit) as unknown as AuditRow[];
    const arc=filter.service==='brc'?[]:(this.readArcAudit(db=>db.prepare('SELECT -id AS id,ts,user_id,device_id,client,tool,NULL AS args_hash,ok,ms,error FROM audit'+suffix).all(...params,limit) as unknown as AuditRow[])??[]);
    return [...rows,...arc].sort((a,b)=>b.ts-a.ts||Math.abs(b.id)-Math.abs(a.id)).slice(0,limit);
  }
  onActivity(listener: (event: ActivityEvent) => void): () => void {
    this.activityListeners.add(listener);
    return () => this.activityListeners.delete(listener);
  }
  recordActivity(userId: string, kind: ActivityKind, input: Record<string, unknown>): ActivityEvent {
    if (!userId || userId.length > 128) throw new Error('Invalid activity owner');
    const ts = Number.isSafeInteger(input.ts) && Number(input.ts) >= 0 ? Number(input.ts) : Date.now();
    const text = (v: unknown, max: number, fallback = '') => typeof v === 'string' ? v.replace(/[\r\n\0]/g, ' ').slice(0,max) : fallback;
    const payload: ActivityPayload = kind === 'mcp_call'
      ? { ts, device: text(input.device,80,'등록 기기'), tool: text(input.tool,120,'unknown'), ok: input.ok === true || input.ok === 1, ms: Number.isSafeInteger(input.ms) && Number(input.ms) >= 0 ? Math.min(Number(input.ms),3_600_000) : null }
      : { ts, event: text(input.event,80,'unknown'), ip: text(input.ip,64,'unknown'), ok: input.ok === true || input.ok === 1 };
    const inserted = this.db.prepare('INSERT INTO activity_events(user_id,kind,ts,payload) VALUES(?,?,?,?)')
      .run(userId,kind,ts,JSON.stringify(payload));
    const id = Number(inserted.lastInsertRowid);
    this.db.prepare('INSERT INTO activity_state(user_id,pruned_through) VALUES(?,0) ON CONFLICT(user_id) DO NOTHING').run(userId);
    const cutoff = this.db.prepare('SELECT id FROM activity_events WHERE user_id=? ORDER BY id DESC LIMIT 1 OFFSET 500').get(userId) as {id:number}|undefined;
    if (cutoff) {
      this.db.prepare('DELETE FROM activity_events WHERE user_id=? AND id<=?').run(userId,cutoff.id);
      this.db.prepare('UPDATE activity_state SET pruned_through=MAX(pruned_through,?) WHERE user_id=?').run(cutoff.id,userId);
    }
    const event: ActivityEvent = { id, user_id:userId, kind, ts, payload };
    for (const listener of this.activityListeners) { try { listener(event); } catch { /* a disconnected browser must not affect audit writes */ } }
    return event;
  }
  activityState(userId: string): { prunedThrough: number; latestId: number } {
    const state = this.db.prepare('SELECT pruned_through FROM activity_state WHERE user_id=?').get(userId) as {pruned_through:number}|undefined;
    const latest = this.db.prepare('SELECT COALESCE(MAX(id),0) AS id FROM activity_events WHERE user_id=?').get(userId) as {id:number};
    return { prunedThrough:state?.pruned_through ?? 0, latestId:Number(latest.id) };
  }
  activityAfter(userId: string, afterId: number, limit = 101): ActivityEvent[] {
    const rows = this.db.prepare('SELECT id,user_id,kind,ts,payload FROM activity_events WHERE user_id=? AND id>? ORDER BY id ASC LIMIT ?')
      .all(userId,afterId,limit) as unknown as {id:number;user_id:string;kind:ActivityKind;ts:number;payload:string}[];
    return rows.map(row => ({id:row.id,user_id:row.user_id,kind:row.kind,ts:row.ts,payload:JSON.parse(row.payload) as ActivityPayload}));
  }

  /** Housekeeping: drop expired codes/tokens/links. */
  vacuumExpired(): void {
    const now = Date.now();
    this.ensureConnectionLinks();
    this.db.prepare('DELETE FROM connection_links WHERE expires_at <= ?').run(now);
    this.db.prepare('DELETE FROM auth_codes WHERE expires_at < ?').run(now);
    this.db.prepare('DELETE FROM device_codes WHERE expires_at < ?').run(now);
    this.db.prepare('DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at < ?').run(now - 7 * DAY_MS);

    // Operational audit records: 7 days. The ts column stores Unix milliseconds.
    this.db.prepare('DELETE FROM audit WHERE ts < ?').run(now - AUDIT_LOG_RETENTION_DAYS * DAY_MS);
    this.operationRisk.prune(now);

    // Some existing deployments also have a security_events table. It is optional
    // in the core schema, so only prune it when the expected timestamp column exists.
    const hasSecurityEvents = this.db.prepare(
      "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'security_events'"
    ).get();
    if (hasSecurityEvents) {
      const columns = this.db.prepare('PRAGMA table_info(security_events)').all() as { name: string }[];
      if (columns.some((column) => column.name === 'ts')) {
        this.db.exec('CREATE INDEX IF NOT EXISTS idx_security_events_ts_retention ON security_events(ts)');
        this.db.prepare('DELETE FROM security_events WHERE ts < ?').run(now - SECURITY_EVENT_RETENTION_DAYS * DAY_MS);
      }
    }
  }

  /* ---------- OAuth clients (management) ---------- */
  listClients(): ClientRow[] {
    return this.db.prepare('SELECT * FROM oauth_clients ORDER BY created_at DESC').all() as unknown as ClientRow[];
  }
  updateClientMetadata(clientId: string, metadata: string): void {
    this.db.prepare('UPDATE oauth_clients SET metadata = ? WHERE client_id = ?').run(metadata, clientId);
  }
  deleteClient(clientId: string): void {
    this.setOAuthClientDisabled(clientId,true);
    this.db.prepare('DELETE FROM oauth_clients WHERE client_id = ?').run(clientId);
  }

  renameDevice(deviceId: string, name: string): void {
    this.db.prepare('UPDATE devices SET name = ? WHERE device_id = ?').run(name, deviceId);
  }
  auditStats(userId: string): { total: number; failed: number; last24h: number; arcAvailable?:boolean } {
    const row = this.db.prepare('SELECT COUNT(*) AS total, SUM(CASE WHEN ok = 0 THEN 1 ELSE 0 END) AS failed, SUM(CASE WHEN ts > ? THEN 1 ELSE 0 END) AS last24h FROM audit WHERE user_id = ?').get(Date.now() - 86_400_000, userId) as { total: number; failed: number | null; last24h: number | null };
    const arc=this.readArcAudit(db=>db.prepare('SELECT COUNT(*) AS total,SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END) AS failed,SUM(CASE WHEN ts>? THEN 1 ELSE 0 END) AS last24h FROM audit WHERE user_id=? AND ts>=?').get(Date.now()-DAY_MS,userId,Date.now()-7*DAY_MS) as {total:number;failed:number|null;last24h:number|null});
    return { total: row.total+(arc?.total??0), failed: (row.failed??0)+(arc?.failed??0), last24h: (row.last24h??0)+(arc?.last24h??0), ...(process.env.BRC_ARC_AUDIT_DB?{arcAvailable:!!arc}:{}) };
  }

  /* ---------- API keys (static bearer tokens) ---------- */
  private ensureApiKeys(): void {
    this.db.exec("CREATE TABLE IF NOT EXISTS api_keys (key_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, prefix TEXT NOT NULL, created_at INTEGER NOT NULL, last_used INTEGER, revoked INTEGER NOT NULL DEFAULT 0, service TEXT NOT NULL DEFAULT 'brc', expires_at INTEGER)");
    const cols = new Set(this.db.prepare('PRAGMA table_info(api_keys)').all().map(c=>c.name));
    if (!cols.has('service')) this.db.exec("ALTER TABLE api_keys ADD COLUMN service TEXT NOT NULL DEFAULT 'brc'");
    if (!cols.has('expires_at')) this.db.exec('ALTER TABLE api_keys ADD COLUMN expires_at INTEGER');
  }
  createApiKey(userId: string, name: string, service: 'brc'|'arc' = 'brc', expiresAt: number|null = null): { raw: string; prefix: string } {
    if (!this.getUser(userId) || !['brc','arc'].includes(service) || (expiresAt!==null&&(!Number.isSafeInteger(expiresAt)||expiresAt<=Date.now()))) throw Error('invalid API key parameters');
    const raw = service + '_ak_' + randomToken(32);
    const prefix = raw.slice(0,18);
    this.db.prepare('INSERT INTO api_keys (key_hash,user_id,name,prefix,created_at,service,expires_at) VALUES (?,?,?,?,?,?,?)').run(sha256(raw),userId,name,prefix,Date.now(),service,expiresAt);
    return { raw,prefix };
  }
  getApiKey(raw: string): {user_id:string;name:string;prefix:string}|undefined {
    const now=Date.now(),hash=sha256(raw);
    const row=this.db.prepare("SELECT k.user_id,k.name,k.prefix FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=? AND k.service='brc' AND k.revoked=0 AND (k.expires_at IS NULL OR k.expires_at>?)").get(hash,now) as {user_id:string;name:string;prefix:string}|undefined;
    if(row&&!this.getUser(row.user_id))return undefined;
    if(row)this.db.prepare('UPDATE api_keys SET last_used=? WHERE key_hash=?').run(now,hash);
    return row;
  }
  listApiKeys(userId: string, service:'brc'|'arc'='brc') {
    return this.db.prepare('SELECT prefix,name,created_at,last_used FROM api_keys WHERE user_id=? AND service=? AND revoked=0 ORDER BY created_at DESC').all(userId,service) as unknown as {prefix:string;name:string;created_at:number;last_used:number|null}[];
  }
  managedApiKeys(userId?:string) {
    const sql='SELECT k.prefix,k.name,k.created_at,k.last_used,k.expires_at,k.revoked,k.service,k.user_id,u.username FROM api_keys k JOIN users u ON u.id=k.user_id';
    return (userId?this.db.prepare(sql+' WHERE k.user_id=? ORDER BY k.created_at DESC').all(userId):this.db.prepare(sql+' ORDER BY k.created_at DESC').all()) as unknown as {prefix:string;name:string;created_at:number;last_used:number|null;expires_at:number|null;revoked:number;service:string;user_id:string;username:string}[];
  }
  revokeApiKey(userId:string,prefix:string,service:'brc'|'arc'='brc'):void {
    this.db.prepare('UPDATE api_keys SET revoked=1 WHERE user_id=? AND prefix=? AND service=?').run(userId,prefix,service);
  }

  private ensureOAuthGrants():void {
    this.db.exec("CREATE TABLE IF NOT EXISTS oauth_grants (user_id TEXT NOT NULL,client_id TEXT NOT NULL,resource TEXT NOT NULL,first_connected INTEGER,last_authenticated INTEGER,last_used INTEGER,revoked INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,client_id,resource)); CREATE TABLE IF NOT EXISTS oauth_disabled_clients(client_id TEXT PRIMARY KEY); CREATE INDEX IF NOT EXISTS tokens_grant ON tokens(user_id,client_id,resource,revoked)");
    // Historical issuance/refresh rows do not establish the original consent date.
    this.db.exec("INSERT OR IGNORE INTO oauth_grants(user_id,client_id,resource,last_authenticated) SELECT t.user_id,t.client_id,t.resource,MAX(t.created_at) FROM tokens t JOIN users u ON u.id=t.user_id JOIN oauth_clients c ON c.client_id=t.client_id WHERE t.resource IS NOT NULL GROUP BY t.user_id,t.client_id,t.resource");
    for(const g of this.db.prepare('SELECT user_id,client_id,resource FROM oauth_grants WHERE last_used IS NULL').all()){
      const resource=String(g.resource),user=String(g.user_id),client=String(g.client_id);
      const recent=(resource.endsWith('/arc/mcp')?this.readArcAudit(db=>db.prepare('SELECT MAX(ts) AS ts FROM audit WHERE user_id=? AND client=?').get(user,client)):this.db.prepare('SELECT MAX(ts) AS ts FROM audit WHERE user_id=? AND client=?').get(user,client))?.ts;
      if(typeof recent==='number')this.db.prepare('UPDATE oauth_grants SET last_used=? WHERE user_id=? AND client_id=? AND resource=?').run(recent,user,client,resource);
    }
  }
  recordOAuthConnection(userId:string,clientId:string,resource:string):void {
    const now=Date.now();
    this.db.prepare('INSERT INTO oauth_grants(user_id,client_id,resource,first_connected,last_authenticated) VALUES(?,?,?,?,?) ON CONFLICT(user_id,client_id,resource) DO UPDATE SET last_authenticated=excluded.last_authenticated,revoked=0').run(userId,clientId,resource,now,now);
  }
  recordOAuthRefresh(userId:string,clientId:string,resource:string):void {
    this.db.prepare('UPDATE oauth_grants SET last_authenticated=? WHERE user_id=? AND client_id=? AND resource=? AND revoked=0').run(Date.now(),userId,clientId,resource);
  }
  oauthClientDisabled(clientId:string):boolean {
    return !!this.db.prepare('SELECT 1 FROM oauth_disabled_clients WHERE client_id=?').get(clientId);
  }
  setOAuthClientDisabled(clientId:string,disabled:boolean):void {
    if(!this.getClient(clientId))return;
    this.db.exec('BEGIN IMMEDIATE');
    try {if(disabled){
      this.db.prepare('INSERT OR IGNORE INTO oauth_disabled_clients VALUES(?)').run(clientId);
      this.db.prepare('UPDATE tokens SET revoked=1 WHERE client_id=?').run(clientId);
      this.db.prepare('DELETE FROM auth_codes WHERE client_id=?').run(clientId);
      this.db.prepare('UPDATE oauth_grants SET revoked=1 WHERE client_id=?').run(clientId);
    }else this.db.prepare('DELETE FROM oauth_disabled_clients WHERE client_id=?').run(clientId);
    this.db.exec('COMMIT');}catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  revokeOAuthGrant(userId:string,clientId:string,resource:string):void {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('UPDATE oauth_grants SET revoked=1 WHERE user_id=? AND client_id=? AND resource=?').run(userId,clientId,resource);
      this.db.prepare('UPDATE tokens SET revoked=1 WHERE user_id=? AND client_id=? AND resource=?').run(userId,clientId,resource);
      this.db.prepare('DELETE FROM auth_codes WHERE user_id=? AND client_id=? AND resource=?').run(userId,clientId,resource);
      this.db.exec('COMMIT');
    } catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  /** Histories of 연결 해제 grants may be cleared; active grants and grants of disabled clients are never touched. */
  deleteRevokedOAuthGrant(userId:string,clientId:string,resource:string):number {
    const r=this.db.prepare('DELETE FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=? AND revoked=1 AND NOT EXISTS(SELECT 1 FROM oauth_disabled_clients d WHERE d.client_id=oauth_grants.client_id)').run(userId,clientId,resource);
    return Number(r.changes);
  }
  deleteRevokedOAuthGrants(userId?:string,resource?:string):number {
    const where=['revoked=1','NOT EXISTS(SELECT 1 FROM oauth_disabled_clients d WHERE d.client_id=oauth_grants.client_id)'];
    const args:string[]=[];
    if(userId!==undefined){where.push('user_id=?');args.push(userId);}
    if(resource!==undefined){where.push('resource=?');args.push(resource);}
    const r=this.db.prepare('DELETE FROM oauth_grants WHERE '+where.join(' AND ')).run(...args);
    return Number(r.changes);
  }
  oauthGrants(userId?:string){
    const sql="SELECT g.*,u.username,c.metadata,EXISTS(SELECT 1 FROM oauth_disabled_clients d WHERE d.client_id=g.client_id) AS disabled,EXISTS(SELECT 1 FROM tokens t WHERE t.user_id=g.user_id AND t.client_id=g.client_id AND t.resource=g.resource AND t.revoked=0 AND t.kind IN ('access','refresh') AND (' '||t.scopes||' ') LIKE '% mcp:tools %' AND t.expires_at>?) AS active,EXISTS(SELECT 1 FROM tokens t WHERE t.user_id=g.user_id AND t.client_id=g.client_id AND t.resource=g.resource AND t.revoked=0 AND t.expires_at<=?) AS expired,(SELECT MAX(t.expires_at) FROM tokens t WHERE t.user_id=g.user_id AND t.client_id=g.client_id AND t.resource=g.resource AND t.revoked=0 AND t.kind='access') AS access_expires,(SELECT GROUP_CONCAT(DISTINCT t.scopes) FROM tokens t WHERE t.user_id=g.user_id AND t.client_id=g.client_id AND t.resource=g.resource AND t.revoked=0 AND t.expires_at>?) AS scopes FROM oauth_grants g JOIN users u ON u.id=g.user_id JOIN oauth_clients c ON c.client_id=g.client_id";
    const now=Date.now();
    return (userId?this.db.prepare(sql+' WHERE g.user_id=? ORDER BY g.last_authenticated DESC').all(now,now,now,userId):this.db.prepare(sql+' ORDER BY u.username,g.last_authenticated DESC').all(now,now,now)) as unknown as {user_id:string;client_id:string;resource:string;username:string;metadata:string;first_connected:number|null;last_authenticated:number|null;last_used:number|null;revoked:number;disabled:number;active:number;expired:number;access_expires:number|null;scopes:string|null}[];
  }

  /* ---------- private MCP connection links (capability URLs, hashed at rest) ---------- */
  private ensureConnectionLinks(): void {
    this.db.exec("CREATE TABLE IF NOT EXISTS connection_links (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, mode TEXT NOT NULL CHECK (mode IN ('read','full')), key_hash TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)");
    this.db.exec('CREATE INDEX IF NOT EXISTS connection_links_owner_expiry ON connection_links(user_id, expires_at)');
  }
  createConnectionLink(userId: string, rawName: string, mode: 'read' | 'full', days = 7): { id: string; key: string; expiresAt: number } {
    this.ensureConnectionLinks();
    if (!['read', 'full'].includes(mode)) throw new Error('Invalid connection access mode');
    if (!CONNECTION_LINK_DAYS.includes(days)) throw new Error('Invalid connection lifetime');
    const name = rawName.trim().slice(0, 80);
    if (!name) throw new Error('Connection name is required');
    const active = this.db.prepare('SELECT COUNT(*) AS n FROM connection_links WHERE user_id = ? AND expires_at > ?').get(userId, Date.now()) as { n: number };
    if (active.n >= 20) throw new Error('Maximum 20 active connection URLs. Revoke an unused URL first.');
    const id = randomToken(12);
    const key = 'brc_link_' + randomToken(32);
    const expiresAt = Date.now() + days * 86_400_000;
    this.db.prepare('INSERT INTO connection_links (id, user_id, name, mode, key_hash, created_at, expires_at) VALUES (?,?,?,?,?,?,?)').run(id, userId, name, mode, sha256(key), Date.now(), expiresAt);
    return { id, key, expiresAt };
  }
  listConnectionLinks(userId: string): ConnectionLinkRow[] {
    this.ensureConnectionLinks();
    return this.db.prepare('SELECT * FROM connection_links WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC').all(userId, Date.now()) as unknown as ConnectionLinkRow[];
  }
  /** Fresh lookup on every request so revocation and expiry apply to the very next call. */
  getConnectionLink(key: string): ConnectionLinkRow | undefined {
    if (!/^brc_link_[A-Za-z0-9_-]{43}$/.test(key)) return undefined;
    this.ensureConnectionLinks();
    const row=this.db.prepare('SELECT * FROM connection_links WHERE key_hash = ? AND expires_at > ?').get(sha256(key), Date.now()) as ConnectionLinkRow | undefined;
    return row&&this.getUser(row.user_id)?row:undefined;
  }
  revokeConnectionLink(userId: string, id: string): boolean {
    this.ensureConnectionLinks();
    return Number(this.db.prepare('DELETE FROM connection_links WHERE id = ? AND user_id = ?').run(id, userId).changes) > 0;
  }

  /* ---------- plugin install requests (AI -> owner approval) ---------- */
  createPluginRequest(row: Pick<PluginRequestRow, 'user_id' | 'device_id' | 'client' | 'registry_name' | 'custom_type' | 'custom_spec' | 'plugin_id' | 'reason'>): PluginRequestRow {
    const pending = this.db.prepare("SELECT COUNT(*) AS n FROM plugin_requests WHERE user_id = ? AND status = 'pending'").get(row.user_id) as { n: number };
    if (pending.n >= MAX_PENDING_PLUGIN_REQUESTS) throw new Error(`too many pending plugin requests (${pending.n}); ask the owner to review /brc`);
    const full: PluginRequestRow = { ...row, id: `pr_${randomToken(9)}`, status: 'pending', created_at: Date.now(), decided_at: null, result: null };
    this.db.prepare('INSERT INTO plugin_requests (id,user_id,device_id,client,registry_name,custom_type,custom_spec,plugin_id,reason,status,created_at,decided_at,result) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(full.id, full.user_id, full.device_id, full.client, full.registry_name, full.custom_type, full.custom_spec, full.plugin_id, full.reason, full.status, full.created_at, full.decided_at, full.result);
    return full;
  }
  /** Same request still pending (dedupe repeated AI calls). */
  findPendingPluginRequest(userId: string, deviceId: string | null, registryName: string | null, customType: string | null, customSpec: string | null): PluginRequestRow | undefined {
    return this.db.prepare("SELECT * FROM plugin_requests WHERE user_id = ? AND status = 'pending' AND device_id IS ? AND registry_name IS ? AND custom_type IS ? AND custom_spec IS ?")
      .get(userId, deviceId, registryName, customType, customSpec) as PluginRequestRow | undefined;
  }
  getPluginRequest(id: string): PluginRequestRow | undefined {
    return this.db.prepare('SELECT * FROM plugin_requests WHERE id = ?').get(id) as PluginRequestRow | undefined;
  }
  listPluginRequests(userId: string, opts: { status?: PluginRequestStatus; limit?: number } = {}): PluginRequestRow[] {
    const limit = opts.limit ?? 50;
    return (opts.status
      ? this.db.prepare('SELECT * FROM plugin_requests WHERE user_id = ? AND status = ? ORDER BY created_at DESC LIMIT ?').all(userId, opts.status, limit)
      : this.db.prepare('SELECT * FROM plugin_requests WHERE user_id = ? ORDER BY created_at DESC LIMIT ?').all(userId, limit)) as unknown as PluginRequestRow[];
  }
  /** Move a request to a new status. `from` guards against double decisions. Returns false if not in `from`. */
  setPluginRequestStatus(id: string, status: PluginRequestStatus, result: string | null = null, from: PluginRequestStatus[] = ['pending', 'approved']): boolean {
    const placeholders = from.map(() => '?').join(',');
    const r = this.db.prepare(`UPDATE plugin_requests SET status = ?, result = ?, decided_at = ? WHERE id = ? AND status IN (${placeholders})`)
      .run(status, result ? result.slice(0, 2000) : null, Date.now(), id, ...from);
    return Number(r.changes) > 0;
  }

  /* ---------- last-known plugin lists ---------- */
  saveDevicePlugins(deviceId: string, plugins: unknown[]): void {
    if(!this.getDevice(deviceId)||pendingRemoval(this.db,'brc',deviceId))return;
    this.db.prepare('INSERT INTO device_plugins (device_id, plugins, updated_at) VALUES (?,?,?) ON CONFLICT(device_id) DO UPDATE SET plugins = excluded.plugins, updated_at = excluded.updated_at')
      .run(deviceId, JSON.stringify(plugins), Date.now());
  }
  getDevicePlugins(deviceId: string): { plugins: unknown[]; updated_at: number } | undefined {
    const row = this.db.prepare('SELECT plugins, updated_at FROM device_plugins WHERE device_id = ?').get(deviceId) as { plugins: string; updated_at: number } | undefined;
    if (!row) return undefined;
    try { return { plugins: JSON.parse(row.plugins) as unknown[], updated_at: row.updated_at }; } catch { return undefined; }
  }

  /* ---------- opt-in skills library (owner-approved SKILL.md text) and usage aggregates ---------- */
  private extrasReady = false;
  private ensureExtras(): void {
    if (this.extrasReady) return;
    this.db.exec(`CREATE TABLE IF NOT EXISTS skills (user_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL, source TEXT NOT NULL, files_json TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_id, id));
CREATE TABLE IF NOT EXISTS skill_requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, skill_id TEXT NOT NULL, client TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS skill_requests_user ON skill_requests(user_id, created_at);
CREATE TABLE IF NOT EXISTS model_usage (id TEXT NOT NULL, user_id TEXT NOT NULL, day TEXT NOT NULL, ts INTEGER NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, PRIMARY KEY (user_id, id));
CREATE INDEX IF NOT EXISTS model_usage_user_day ON model_usage(user_id, day);
CREATE TABLE IF NOT EXISTS mcp_estimate_daily (user_id TEXT NOT NULL, day TEXT NOT NULL, input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0, calls INTEGER NOT NULL DEFAULT 0, partial_calls INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, day));`);
    // Additive migration: exact wire bytes + tokenizer-match counters (aggregates only).
    const have = new Set((this.db.prepare('PRAGMA table_info(mcp_estimate_daily)').all() as { name: string }[]).map((c) => c.name));
    for (const c of ['to_agent_bytes', 'from_agent_bytes', 'matched_calls', 'universal_calls']) if (!have.has(c)) this.db.exec('ALTER TABLE mcp_estimate_daily ADD COLUMN ' + c + ' INTEGER NOT NULL DEFAULT 0');
    this.extrasReady = true;
  }
  saveSkill(r: SkillRow): void {
    this.ensureExtras();
    this.db.prepare('INSERT INTO skills (user_id,id,name,description,source,files_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(user_id,id) DO UPDATE SET name=excluded.name,description=excluded.description,source=excluded.source,files_json=excluded.files_json,updated_at=excluded.updated_at')
      .run(r.user_id, r.id, r.name, r.description, r.source, r.files_json, r.created_at, r.updated_at);
    this.db.prepare('DELETE FROM skill_requests WHERE user_id = ? AND skill_id = ?').run(r.user_id, r.id);
  }
  listSkills(userId: string): SkillRow[] {
    this.ensureExtras();
    return this.db.prepare('SELECT * FROM skills WHERE user_id = ? ORDER BY name COLLATE NOCASE').all(userId) as unknown as SkillRow[];
  }
  getSkill(userId: string, id: string): SkillRow | undefined {
    this.ensureExtras();
    return this.db.prepare('SELECT * FROM skills WHERE user_id = ? AND id = ?').get(userId, id) as SkillRow | undefined;
  }
  deleteSkill(userId: string, id: string): boolean {
    this.ensureExtras();
    return Number(this.db.prepare('DELETE FROM skills WHERE user_id = ? AND id = ?').run(userId, id).changes) > 0;
  }
  createSkillRequest(userId: string, skillId: string, client: string, reason: string): SkillRequest {
    this.ensureExtras();
    const prior = this.db.prepare('SELECT * FROM skill_requests WHERE user_id = ? AND skill_id = ?').get(userId, skillId) as SkillRequest | undefined;
    if (prior) return prior;
    const n = (this.db.prepare('SELECT COUNT(*) AS n FROM skill_requests WHERE user_id = ?').get(userId) as { n: number }).n;
    if (n >= 20) throw new Error('Maximum 20 pending skill requests; ask the owner to review /brc/skills');
    const r: SkillRequest = { id: 'sr_' + randomToken(9), user_id: userId, skill_id: skillId, client: client.slice(0, 120), reason: reason.slice(0, 500), created_at: Date.now() };
    this.db.prepare('INSERT INTO skill_requests (id,user_id,skill_id,client,reason,created_at) VALUES (?,?,?,?,?,?)').run(r.id, r.user_id, r.skill_id, r.client, r.reason, r.created_at);
    return r;
  }
  listSkillRequests(userId: string): SkillRequest[] {
    this.ensureExtras();
    return this.db.prepare('SELECT * FROM skill_requests WHERE user_id = ? ORDER BY created_at DESC LIMIT 50').all(userId) as unknown as SkillRequest[];
  }
  deleteSkillRequest(userId: string, id: string): boolean {
    this.ensureExtras();
    return Number(this.db.prepare('DELETE FROM skill_requests WHERE user_id = ? AND id = ?').run(userId, id).changes) > 0;
  }
  /** Idempotent on (user, event id): returns false for a duplicate report. */
  recordTokenUsage(r: UsageRecord): boolean {
    this.ensureExtras();
    return Number(this.db.prepare('INSERT OR IGNORE INTO model_usage (id,user_id,day,ts,provider,model,input_tokens,output_tokens) VALUES (?,?,?,?,?,?,?,?)')
      .run(r.id, r.user_id, r.day, r.ts, r.provider, r.model, r.input_tokens, r.output_tokens).changes) > 0;
  }
  usageDays(userId: string, sinceDay: string): UsageDay[] {
    this.ensureExtras();
    return this.db.prepare('SELECT day, SUM(input_tokens) AS input_tokens, SUM(output_tokens) AS output_tokens, COUNT(*) AS reports FROM model_usage WHERE user_id = ? AND day >= ? GROUP BY day ORDER BY day').all(userId, sinceDay) as unknown as UsageDay[];
  }
  recordMcpEstimates(rows: McpEstimateDelta[]): void {
    this.ensureExtras();
    const st = this.db.prepare('INSERT INTO mcp_estimate_daily (user_id,day,input_tokens,output_tokens,calls,partial_calls,to_agent_bytes,from_agent_bytes,matched_calls,universal_calls) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id,day) DO UPDATE SET input_tokens=input_tokens+excluded.input_tokens, output_tokens=output_tokens+excluded.output_tokens, calls=calls+excluded.calls, partial_calls=partial_calls+excluded.partial_calls, to_agent_bytes=to_agent_bytes+excluded.to_agent_bytes, from_agent_bytes=from_agent_bytes+excluded.from_agent_bytes, matched_calls=matched_calls+excluded.matched_calls, universal_calls=universal_calls+excluded.universal_calls');
    this.db.exec('BEGIN');
    try { for (const r of rows) st.run(r.user_id, r.day, r.input_tokens, r.output_tokens, r.calls, r.partial_calls, r.to_agent_bytes ?? 0, r.from_agent_bytes ?? 0, r.matched_calls ?? 0, r.universal_calls ?? 0); this.db.exec('COMMIT'); }
    catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  mcpEstimateDays(userId: string, sinceDay: string): (UsageDay & McpEstimateExtra)[] {
    this.ensureExtras();
    return this.db.prepare('SELECT day, input_tokens, output_tokens, calls AS reports, partial_calls, to_agent_bytes, from_agent_bytes, matched_calls, universal_calls FROM mcp_estimate_daily WHERE user_id = ? AND day >= ? ORDER BY day').all(userId, sinceDay) as unknown as (UsageDay & McpEstimateExtra)[];
  }
  /** Retention: drop usage aggregates older than 400 days. */
  pruneUsage(now = Date.now()): void {
    this.ensureExtras();
    const cutoff = new Date(now - 400 * 86_400_000).toISOString().slice(0, 10);
    this.db.prepare('DELETE FROM model_usage WHERE day < ?').run(cutoff);
    this.db.prepare('DELETE FROM mcp_estimate_daily WHERE day < ?').run(cutoff);
  }

  close(): void { this.db.close(); }
}