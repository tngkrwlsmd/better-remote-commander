// Unit tests for relay internals. Run after build: node --test packages/relay/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { SqliteStore, verifyPassword, hashPassword, DeviceOwnershipError, AUDIT_LOG_RETENTION_DAYS, SECURITY_EVENT_RETENTION_DAYS } from '../dist/store/sqlite.js';
import { LoginLimiter } from '../dist/auth/rate-limit.js';
import { DeviceHub } from '../dist/device-hub.js';
import { RelayOAuthProvider } from '../dist/auth/provider.js';
import { buildRelay } from '../dist/app.js';
import WebSocket from 'ws';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('password hashing round-trips and rejects wrong password', () => {
  const h = hashPassword('s3cret');
  assert.ok(verifyPassword('s3cret', h));
  assert.ok(!verifyPassword('S3cret', h));
  assert.ok(!verifyPassword('s3cret', 'garbage'));
});

test('store: device token issue / lookup / revoke, pairing codes, audit', () => {
  const s = new SqliteStore(':memory:');
  const u = s.upsertUser('admin', 'pw');
  const raw = s.issueDeviceToken('dev1', u.id, 'PC', 'win32');
  assert.equal(s.getDeviceByToken(raw)?.device_id, 'dev1');
  assert.equal(s.getDeviceByToken(raw + 'x'), undefined);
  const raw2 = s.issueDeviceToken('dev1', u.id, 'PC', 'win32');
  assert.equal(s.getDeviceByToken(raw), undefined, 're-issue invalidates old token');
  assert.equal(s.getDeviceByToken(raw2)?.device_id, 'dev1');
  const other = s.upsertUser('other', 'pw');
  assert.throws(() => s.issueDeviceToken('dev1', other.id, 'Impostor', 'win32'), DeviceOwnershipError);
  assert.equal(s.getDeviceByToken(raw2)?.user_id, u.id, 'cross-account re-pair cannot replace the owner token');
  s.deleteDevice('dev1');
  assert.equal(s.getDeviceByToken(raw2), undefined);

  const dc = s.createDeviceCode('agent', 60_000);
  assert.match(dc.user_code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  assert.equal(s.getDeviceCodeByUserCode(dc.user_code.toLowerCase().replace('-', ''))?.device_code, dc.device_code, 'user code lookup is lenient');
  s.approveDeviceCode(dc.device_code, u.id, '');
  assert.equal(s.getDeviceCode(dc.device_code)?.approved, 1);

  s.audit({ ts: Date.now(), user_id: u.id, device_id: 'dev1', client: 'c', tool: 'read_file', args_hash: 'ab', ok: 1, ms: 5, error: null });
  s.audit({ ts: Date.now(), user_id: u.id, device_id: 'dev1', client: 'c', tool: 'read_file', args_hash: 'ab', ok: 0, ms: 5, error: 'x' });
  assert.deepEqual(s.auditStats(u.id), { total: 2, failed: 1, last24h: 2 });
  s.close();
});

test('store: audit and security event retention windows are enforced', () => {
  const s = new SqliteStore(':memory:');
  const now = Date.now();
  const day = 86_400_000;

  // The optional security table may not exist on every installation.
  assert.doesNotThrow(() => s.vacuumExpired());

  s.audit({ ts: now - (AUDIT_LOG_RETENTION_DAYS + 1) * day, user_id: 'u', device_id: null, client: null, tool: 'old_audit', args_hash: null, ok: 1, ms: 1, error: null });
  s.audit({ ts: now - (AUDIT_LOG_RETENTION_DAYS - 1) * day, user_id: 'u', device_id: null, client: null, tool: 'recent_audit', args_hash: null, ok: 1, ms: 1, error: null });

  s.db.exec("CREATE TABLE security_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, event TEXT NOT NULL, ip TEXT NOT NULL, ok INTEGER NOT NULL, review TEXT NOT NULL DEFAULT 'unreviewed')");
  const addSecurityEvent = s.db.prepare('INSERT INTO security_events (ts,event,ip,ok) VALUES (?,?,?,?)');
  addSecurityEvent.run(now - (SECURITY_EVENT_RETENTION_DAYS + 1) * day, 'old_event', '127.0.0.1', 0);
  addSecurityEvent.run(now - (SECURITY_EVENT_RETENTION_DAYS - 1) * day, 'recent_event', '127.0.0.1', 1);

  s.vacuumExpired();

  assert.deepEqual(s.db.prepare('SELECT tool FROM audit ORDER BY tool').all().map((row) => row.tool), ['recent_audit']);
  assert.deepEqual(s.db.prepare('SELECT event FROM security_events ORDER BY event').all().map((row) => row.event), ['recent_event']);
  assert.ok(s.db.prepare("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_security_events_ts_retention'").get());
  s.close();
});

test('store: per-user device, audit and API-key reads stay isolated', () => {
  const s = new SqliteStore(':memory:');
  const a = s.upsertUser('owner-a', 'pw');
  const b = s.upsertUser('owner-b', 'pw');

  s.issueDeviceToken('device-a', a.id, 'A', 'win32');
  s.issueDeviceToken('device-b', b.id, 'B', 'linux');
  assert.deepEqual(s.listDevices(a.id).map((row) => row.device_id), ['device-a']);
  assert.deepEqual(s.listDevices(b.id).map((row) => row.device_id), ['device-b']);

  const now = Date.now();
  s.audit({ ts: now, user_id: a.id, device_id: 'device-a', client: 'a', tool: 'read_file', args_hash: null, ok: 1, ms: 1, error: null });
  s.audit({ ts: now, user_id: b.id, device_id: 'device-b', client: 'b', tool: 'read_file', args_hash: null, ok: 1, ms: 1, error: null });
  assert.equal(s.recentAudit(a.id).length, 1);
  assert.equal(s.recentAudit(a.id)[0].user_id, a.id);
  assert.equal(s.auditStats(a.id).total, 1);

  const keyA = s.createApiKey(a.id, 'A key');
  s.createApiKey(b.id, 'B key');
  assert.deepEqual(s.listApiKeys(a.id).map((row) => row.prefix), [keyA.prefix]);
  s.close();
});

test('store: tokens expire and revoke', () => {
  const s = new SqliteStore(':memory:');
  const user=s.createUser('token-owner','fixture-password');
  const now = Date.now();
  const h = (t) => createHash('sha256').update(t).digest('hex');
  s.insertToken({ token_hash: h('t1'), kind: 'access', client_id: 'c', user_id: user.id, scopes: 'mcp:tools', resource: null, expires_at: now + 1000, created_at: now, revoked: 0 });
  s.insertToken({ token_hash: h('t2'), kind: 'access', client_id: 'c', user_id: user.id, scopes: 'mcp:tools', resource: null, expires_at: now - 1, created_at: now, revoked: 0 });
  assert.ok(s.getToken('t1', 'access'));
  assert.equal(s.getToken('t2', 'access'), undefined, 'expired');
  assert.equal(s.getToken('t1', 'refresh'), undefined, 'kind mismatch');
  s.revokeToken('t1');
  assert.equal(s.getToken('t1', 'access'), undefined, 'revoked');
  s.close();
});

test('login limiter locks after N failures and clears on success', () => {
  const l = new LoginLimiter(3, 60_000);
  assert.equal(l.locked('k'), 0);
  l.fail('k'); l.fail('k');
  assert.equal(l.locked('k'), 0);
  l.fail('k');
  assert.ok(l.locked('k') > 0);
  assert.equal(l.locked('other'), 0);
  l.ok('k');
  assert.equal(l.locked('k'), 0);
});

// Fake ws socket: EventEmitter with send/close/terminate and OPEN state
import { EventEmitter } from 'node:events';
class FakeSocket extends EventEmitter {
  constructor() { super(); this.OPEN = 1; this.readyState = 1; this.sent = []; this.closed = null; }
  send(s) { this.sent.push(JSON.parse(s)); }
  close(code, reason) { this.closed = { code, reason }; this.readyState = 3; this.emit('close', code, reason); }
  terminate() { this.close(1006, ''); }
  recv(obj) { this.emit('message', Buffer.from(JSON.stringify(obj))); }
}
const hello = (id, tools = [{ name: 'echo', description: 'x', inputSchema: {} }]) => ({ type: 'hello', protocol: 1, device: { deviceId: id, name: id, platform: 'linux', arch: 'x64', hostname: 'h', agentVersion: '1', coreVersion: '1' }, tools });

test('device hub: hello/welcome, call/result matching, protocol + id checks, default resolution', async () => {
  const hub = new DeviceHub('t', () => {});
  const a = new FakeSocket();
  hub.attach(a, 'u1', 'devA');
  a.recv({ ...hello('wrong-id') });
  assert.equal(a.closed?.code, 4403, 'hello deviceId must match paired token');

  const b = new FakeSocket();
  hub.attach(b, 'u1', 'devA');
  b.recv(hello('devA'));
  assert.equal(b.sent[0]?.type, 'welcome');
  assert.equal(hub.resolveDefault('u1'), 'devA');
  assert.equal(hub.resolveDefault('u2'), null, 'other user sees nothing');
  const impostor = new FakeSocket();
  hub.attach(impostor, 'u2', 'devA');
  impostor.recv(hello('devA'));
  assert.equal(impostor.closed?.code, 4403, 'a different owner cannot replace an active device socket');
  assert.equal(hub.get('devA')?.ownerId, 'u1');
  const duplicate = new FakeSocket();
  hub.attach(duplicate, 'u1', 'devA');
  duplicate.recv(hello('devA'));
  assert.equal(duplicate.closed?.code, 4409, 'a second process cannot evict the first live socket for the same device');

  const p = hub.call('devA', 'echo', { x: 1 }, { timeoutMs: 2000 });
  const callMsg = b.sent.find((m) => m.type === 'call');
  assert.equal(callMsg.tool, 'echo');
  b.recv({ type: 'result', id: callMsg.id, result: { content: [{ type: 'text', text: 'ok' }] } });
  assert.equal((await p).content[0].text, 'ok');

  await assert.rejects(hub.call('devA', 'nope', {}), /UNKNOWN_TOOL/);
  await assert.rejects(hub.call('devB', 'echo', {}), /DEVICE_OFFLINE/);
  const t = hub.call('devA', 'echo', {}, { timeoutMs: 50 });
  await assert.rejects(t, /CALL_TIMEOUT/);

  const c = new FakeSocket();
  hub.attach(c, 'u1', 'devB');
  c.recv(hello('devB'));
  assert.equal(hub.resolveDefault('u1'), null, 'two devices -> ambiguous');

  const old = new FakeSocket();
  hub.attach(old, 'u1', 'devA');
  old.recv({ ...hello('devA'), protocol: 99 });
  assert.equal(old.closed?.code, 1002, 'protocol mismatch rejected');
  hub.close();
});

test('OAuth audience is required, allowlisted at issuance, and exact at BRC verification', async () => {
  const store = new SqliteStore(':memory:');
  const user = store.upsertUser('audience-owner', 'pw');
  const issuer = 'https://relay.example';
  const brc = issuer + '/mcp';
  const phone = issuer + '/arc/mcp';
  const emulator = issuer + '/arc-emulator/mcp';
  const provider = new RelayOAuthProvider({
    store, issuer, resource: brc, allowedResources: [brc, phone],
    currentUserId: () => user.id, renderLogin: () => {}, renderConsent: () => {},
  });
  const mintForTest = (resource, id) => {
    const raw = 'brc_at_test_' + id;
    store.insertToken({ token_hash: createHash('sha256').update(raw).digest('hex'), kind: 'access', client_id: 'test-client', user_id: user.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 60_000, created_at: Date.now(), revoked: 0 });
    return raw;
  };
  const valid = mintForTest(brc, 'brc');
  assert.equal((await provider.verifyAccessToken(valid)).resource.href, brc);
  for (const [resource, id] of [[phone, 'phone'], [emulator, 'emulator'], [issuer + '/other', 'other'], [null, 'missing']]) {
    await assert.rejects(provider.verifyAccessToken(mintForTest(resource, id)), /invalid resource audience/);
  }
  const client = { client_id: 'arc-client', redirect_uris: ['https://client.example/callback'] };
  store.insertClient({client_id:client.client_id,client_secret:null,metadata:JSON.stringify(client),created_at:Date.now()});
  const params = { resource: new URL(phone), redirectUri: 'https://client.example/callback', codeChallenge: 'pkce-challenge', scopes: ['mcp:tools'], state: 's' };
  await provider.authorize(client, params, {});
  const pendingId = [...provider.pending.keys()][0];
  const redirect = provider.issueCode(pendingId, user.id);
  const code = new URL(redirect).searchParams.get('code');
  const tokens = await provider.exchangeAuthorizationCode(client, code, 'verifier', params.redirectUri, new URL(phone));
  assert.equal(store.getToken(tokens.access_token, 'access')?.resource, phone);
  await assert.rejects(provider.verifyAccessToken(tokens.access_token), /invalid resource audience/);
  await assert.rejects(provider.authorize(client, { ...params, resource: new URL(issuer + '/unknown') }, {}), /resource audience/);
  await assert.rejects(provider.authorize(client, { ...params, resource: new URL(emulator) }, {}), /resource audience/);
  store.close();
});

test('WebSocket requires Authorization header; query-string tokens are rejected; public health is minimal', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'brc-security-hardening-'));
  const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: 'http://127.0.0.1:3299', trustProxy: false, dbFile: join(dir, 'relay.sqlite'), sessionSecret: 'test-session', adminUser: 'admin', adminPassword: 'pw', relayVersion: 'test' }, () => {});
  let agent;
  try {
    await new Promise(resolve => relay.http.listen(0, '127.0.0.1', resolve));
    const address = relay.http.address();
    const base = `http://127.0.0.1:${address.port}`;
    const user = relay.store.getUserByName('admin');
    const token = relay.store.issueDeviceToken('ws-test', user.id, 'WS test', 'win32');
    const queryStatus = await new Promise(resolve => {
      const socket = new WebSocket(base.replace('http', 'ws') + '/ws?token=' + encodeURIComponent(token));
      socket.on('unexpected-response', (_request, response) => { resolve(response.statusCode); socket.terminate(); });
      socket.on('error', () => {});
    });
    assert.equal(queryStatus, 400);
    agent = new WebSocket(base.replace('http', 'ws') + '/ws', { headers: { Authorization: 'Bearer ' + token } });
    await new Promise((resolve, reject) => { agent.once('open', resolve); agent.once('error', reject); });
    const welcome = new Promise((resolve, reject) => {
      agent.once('message', data => resolve(JSON.parse(data.toString())));
      agent.once('error', reject);
    });
    agent.send(JSON.stringify(hello('ws-test')));
    assert.equal((await welcome).type, 'welcome');
    const health = await (await fetch(base + '/health')).json();
    assert.deepEqual(health, { ok: true });
  } finally {
    if (agent) { const closed = new Promise(resolve => agent.once('close', resolve)); agent.close(); await closed; }
    relay.http.closeAllConnections();
    await relay.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
