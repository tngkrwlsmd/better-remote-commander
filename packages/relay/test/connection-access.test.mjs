import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { buildRelay } from '../dist/app.js';

const csrfOf = (html) => html.match(/name="csrf" value="([^"]+)"/)?.[1];
const cookieOf = (response) => (response.headers.get('set-cookie') ?? '').split(';')[0];
const rowFor = (html, clientId) => html.split('<tr>').find((row) => row.includes(clientId));

test('BRC user connection access management enforces ownership, origin/CSRF, own devices and MCP policy', async () => {
  const password = randomBytes(24).toString('hex');
  const secondPassword = randomBytes(24).toString('hex');
  const origin = 'http://127.0.0.1:3297';
  const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: origin, trustProxy: false, dbFile: ':memory:', sessionSecret: randomBytes(32).toString('hex'), adminUser: 'owner', adminPassword: password, relayVersion: 'test' }, () => {});
  await new Promise((resolve) => relay.http.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + relay.http.address().port;
  const login = async (username, pw) => {
    const r = await fetch(base + '/auth/login', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ username, password: pw, returnTo: '/brc' }) });
    assert.equal(r.status, 302);
    return cookieOf(r);
  };
  try {
    const owner = relay.store.getUserByName('owner');
    const second = relay.store.createUser('second', secondPassword);
    const ownerCookie = await login('owner', password);
    const secondCookie = await login('second', secondPassword);
    const ownerCsrf = (await (await fetch(base + '/api/session/status', { headers: { cookie: ownerCookie } })).json()).csrf;
    // Only the owner's devices are available for selection; the second user owns a separate device.
    relay.store.issueDeviceToken('owner-phone', owner.id, 'Owner Phone', 'android');
    relay.store.issueDeviceToken('owner-pc', owner.id, 'Owner PC', 'win32');
    relay.store.issueDeviceToken('second-phone', second.id, 'Second Phone', 'android');
    const resource = origin + '/mcp';
    const addClient = (id, name, restricted = true) => relay.store.insertClient({ client_id: id, client_secret: null, metadata: JSON.stringify({ client_name: name, redirect_uris: ['https://client.example/cb'] }), created_at: Date.now() }, restricted);
    addClient('own-client', 'Own Client');
    relay.store.recordOAuthConnection(owner.id, 'own-client', resource);
    addClient('other-client', 'Other Client');
    relay.store.recordOAuthConnection(second.id, 'other-client', resource);
    addClient('shared-client', 'Shared Client');
    relay.store.recordOAuthConnection(owner.id, 'shared-client', resource);
    relay.store.recordOAuthConnection(second.id, 'shared-client', resource);
    addClient('shared-by-token', 'Shared By Token');
    relay.store.recordOAuthConnection(owner.id, 'shared-by-token', resource);
    const secondToken = 'second_at_' + 's'.repeat(43);
    relay.store.insertToken({ token_hash: createHash('sha256').update(secondToken).digest('hex'), kind: 'access', client_id: 'shared-by-token', user_id: second.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 60000, created_at: Date.now(), revoked: 0 });
    addClient('legacy-client', 'Legacy Client', false);
    relay.store.recordOAuthConnection(owner.id, 'legacy-client', resource);
    const ownToken = 'brc_at_' + randomBytes(32).toString('base64url');
    relay.store.insertToken({ token_hash: createHash('sha256').update(ownToken).digest('hex'), kind: 'access', client_id: 'own-client', user_id: owner.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 3600_000, created_at: Date.now(), revoked: 0 });

    const page = await fetch(base + '/auth/connections', { headers: { cookie: ownerCookie } });
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /접근 권한/);
    assert.match(html, /action="\/auth\/connections\/access"/);
    assert.match(html, /name="mode" aria-label="접근 수준"/);
    assert.match(html, /data-device-selection="all"[^>]*>전체 선택/);
    assert.match(html, /data-device-selection="none"[^>]*>전체 해제/);
    assert.match(html, /value="owner-phone"/);
    assert.match(html, /value="owner-pc"/);
    assert.doesNotMatch(html, /value="second-phone"/);
    const ownRow = rowFor(html, 'own-client');
    assert.match(ownRow, /action="\/auth\/connections\/access"/);
    assert.match(ownRow, /value="read" selected/);
    assert.match(ownRow, /value="owner-phone">/);
    assert.doesNotMatch(ownRow, /value="owner-phone" checked/);
    assert.doesNotMatch(ownRow, /기존 설정이 없는 클라이언트입니다/);
    const legacyRow = rowFor(html, 'legacy-client');
    assert.match(legacyRow, /action="\/auth\/connections\/access"/);
    assert.match(legacyRow, /value="owner-phone" checked/);
    assert.match(legacyRow, /value="owner-pc" checked/);
    assert.match(legacyRow, /기존 설정이 없는 클라이언트입니다/);
    const sharedRow = rowFor(html, 'shared-client');
    assert.match(sharedRow, /다른 사용자와 공유된 클라이언트는 관리자만 변경 가능합니다\./);
    assert.doesNotMatch(sharedRow, /action="\/auth\/connections\/access"/);
    const sharedTokenRow = rowFor(html, 'shared-by-token');
    assert.match(sharedTokenRow, /다른 사용자와 공유된 클라이언트는 관리자만 변경 가능합니다\./);
    assert.doesNotMatch(sharedTokenRow, /action="\/auth\/connections\/access"/);
    assert.equal(rowFor(html, 'other-client'), undefined);

    const postAccess = (fields, cookie = ownerCookie, headers = {}) => fetch(base + '/auth/connections/access', { method: 'POST', redirect: 'manual', headers: { cookie, 'content-type': 'application/x-www-form-urlencoded', ...headers }, body: new URLSearchParams(fields) });
    const policyRow = (id) => relay.store.db.prepare("SELECT mode,device_ids FROM security_service_access WHERE client_id=? AND service='brc'").get(id);
    // CSRF, origin and login boundaries.
    assert.equal((await postAccess({ client_id: 'own-client', mode: 'read', device_ids: 'owner-phone' })).status, 403);
    assert.equal((await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', device_ids: 'owner-phone' }, ownerCookie, { origin: 'https://evil.invalid' })).status, 403);
    assert.equal((await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', device_ids: 'owner-phone' }, ownerCookie, { origin: origin, 'sec-fetch-site': 'cross-site' })).status, 403);
    const anon = await fetch(base + '/auth/connections/access', { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read' }) });
    assert.equal(anon.status, 302);
    assert.match(anon.headers.get('location') ?? '', /^\/auth\/login\?returnTo=/);
    // Another user's client, shared clients, foreign devices and invalid parameters are rejected.
    let r = await postAccess({ csrf: ownerCsrf, client_id: 'other-client', mode: 'read', device_ids: 'owner-phone' });
    assert.equal(r.status, 403);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'shared-client', mode: 'read', device_ids: 'owner-phone' });
    assert.equal(r.status, 403);
    assert.match(await r.text(), /다른 사용자와 공유된 클라이언트는 관리자만 변경 가능합니다\./);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'shared-by-token', mode: 'read', device_ids: 'owner-phone' });
    assert.equal(r.status, 403);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', device_ids: 'second-phone' });
    assert.equal(r.status, 400);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', device_ids: 'arc:owner-phone' });
    assert.equal(r.status, 400);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'admin', device_ids: 'owner-phone' });
    assert.equal(r.status, 400);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', service: 'arc', device_ids: 'owner-phone' });
    assert.equal(r.status, 400);
    assert.equal(policyRow('own-client'), undefined);
    assert.equal(policyRow('other-client'), undefined);
    assert.equal(policyRow('shared-client'), undefined);

    // Saving read-only with one owned device records the explicit policy and an audit event.
    r = await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', device_ids: 'owner-phone' });
    assert.equal(r.status, 303);
    assert.equal(r.headers.get('location'), '/auth/connections?saved=1');
    assert.deepEqual({ ...policyRow('own-client') }, { mode: 'read', device_ids: JSON.stringify(['owner-phone']) });
    assert.ok(Number(relay.store.db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE event='oauth_access_policy_changed' AND ok=1").get().n) >= 1);
    assert.match(await (await fetch(base + '/auth/connections?saved=1', { headers: { cookie: ownerCookie } })).text(), /접근 권한을 저장했습니다\./);

    const rpc = async (name, args = {}) => {
      const response = await fetch(base + '/mcp', { method: 'POST', headers: { authorization: 'Bearer ' + ownToken, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) });
      assert.equal(response.status, 200);
      const text = await response.text();
      const line = text.split('\n').find((value) => value.startsWith('data: '));
      return JSON.parse(line ? line.slice(6) : text).result;
    };
    const deviceIds = async () => JSON.parse((await rpc('list_devices')).content[0].text).devices.map((d) => d.deviceId).sort();
    assert.deepEqual(await deviceIds(), ['owner-phone']);
    assert.match((await rpc('run_command', { deviceId: 'owner-phone', command: 'echo fixture' })).content[0].text, /READ_ONLY_CONNECTION/);

    // Saving full access with two owned devices widens only that explicit scope; later devices stay excluded.
    const fullForm = new URLSearchParams({ csrf: ownerCsrf, client_id: 'own-client', mode: 'full' });
    fullForm.append('device_ids', 'owner-phone');
    fullForm.append('device_ids', 'owner-pc');
    const widened = await fetch(base + '/auth/connections/access', { method: 'POST', redirect: 'manual', headers: { cookie: ownerCookie, 'content-type': 'application/x-www-form-urlencoded' }, body: fullForm });
    assert.equal(widened.status, 303);
    assert.deepEqual({ ...policyRow('own-client') }, { mode: 'full', device_ids: JSON.stringify(['owner-phone', 'owner-pc']) });
    assert.deepEqual(await deviceIds(), ['owner-pc', 'owner-phone']);
    relay.store.issueDeviceToken('owner-new', owner.id, 'Owner New', 'linux');
    assert.deepEqual(await deviceIds(), ['owner-pc', 'owner-phone']);
    assert.doesNotMatch((await rpc('run_command', { deviceId: 'owner-phone', command: 'echo fixture' })).content[0].text, /READ_ONLY_CONNECTION/);

    // Legacy clients default to full access on all devices and record an explicit device list once saved.
    r = await postAccess({ csrf: ownerCsrf, client_id: 'legacy-client', mode: 'full', device_ids: 'owner-phone' });
    assert.equal(r.status, 303);
    assert.deepEqual({ ...policyRow('legacy-client') }, { mode: 'full', device_ids: JSON.stringify(['owner-phone']) });

    // Revoked connections show a status instead of the form and cannot be modified.
    relay.store.revokeOAuthGrant(owner.id, 'own-client', resource);
    const revokedHtml = await (await fetch(base + '/auth/connections', { headers: { cookie: ownerCookie } })).text();
    const revokedRow = rowFor(revokedHtml, 'own-client');
    assert.match(revokedRow, /연결 해제/);
    assert.doesNotMatch(revokedRow, /action="\/auth\/connections\/access"/);
    r = await postAccess({ csrf: ownerCsrf, client_id: 'own-client', mode: 'read', device_ids: 'owner-phone' });
    assert.equal(r.status, 400);

    // Per-IP rate limit applies to the access route.
    let limited = 0;
    for (let i = 0; i < 12 && !limited; i++) {
      const response = await postAccess({ csrf: ownerCsrf, client_id: 'legacy-client', mode: 'full', device_ids: 'owner-phone' });
      if (response.status === 429) limited = 1;
    }
    assert.equal(limited, 1);
  } finally { relay.http.closeAllConnections(); await relay.close(); }
});
