import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { SqliteStore } from '../dist/store/sqlite.js';
import { RelayClientsStore, PENDING_CLIENT_TTL_MS, MAX_PENDING_CLIENTS } from '../dist/auth/provider.js';
import { buildRelay } from '../dist/app.js';

test('DCR keeps clients in memory with TTL and bounded capacity without touching the database', () => {
  const store = new SqliteStore(':memory:');
  let now = 1_700_000_000_000;
  const clients = new RelayClientsStore(store, { ttlMs: 60_000, max: 2, now: () => now });
  const count = (table) => store.db.prepare('SELECT COUNT(*) AS n FROM ' + table).get().n;
  try {
    const a = clients.registerClient({ client_name: 'Pending A', redirect_uris: ['https://a.example/cb'], token_endpoint_auth_method: 'none' });
    assert.ok(a.client_id.startsWith('cl_'));
    assert.equal(clients.getClient(a.client_id)?.client_name, 'Pending A');
    const secretClient = clients.registerClient({ client_name: 'Pending Secret', redirect_uris: ['https://s.example/cb'], token_endpoint_auth_method: 'client_secret_post' });
    assert.ok(secretClient.client_secret);
    assert.equal(clients.pendingClient(secretClient.client_id)?.client_secret, secretClient.client_secret);
    // Capacity: the oldest pending registration is evicted; the database is never written.
    const c = clients.registerClient({ client_name: 'Pending C', redirect_uris: ['https://c.example/cb'], token_endpoint_auth_method: 'none' });
    assert.equal(clients.getClient(a.client_id), undefined);
    assert.equal(clients.getClient(secretClient.client_id)?.client_name, 'Pending Secret');
    assert.equal(clients.pendingCount(), 2);
    for (const table of ['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants']) assert.equal(count(table), 0, table);
    // TTL expiry leaves no database rows and lazily drops the pending entry.
    now += 60_001;
    assert.equal(clients.getClient(c.client_id), undefined);
    assert.equal(clients.pendingCount(), 0);
    for (const table of ['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants']) assert.equal(count(table), 0, table);
    assert.equal(PENDING_CLIENT_TTL_MS, 30 * 60_000);
    assert.ok(MAX_PENDING_CLIENTS >= 300 && MAX_PENDING_CLIENTS <= 500);
  } finally { store.close(); }
});

test('finalizeClientAuthorization promotes client, restrictive policy, tokens and grant atomically', () => {
  const store = new SqliteStore(':memory:');
  const user = store.createUser('owner', 'fixture-password');
  store.issueDeviceToken('owner-pc', user.id, 'Owner PC', 'win32');
  store.issueDeviceToken('owner-phone', user.id, 'Owner Phone', 'android');
  try {
    const clients = new RelayClientsStore(store, { ttlMs: 60_000 });
    const full = clients.registerClient({ client_name: 'Atomic Pending', redirect_uris: ['https://a.example/cb'], token_endpoint_auth_method: 'none' });
    const pending = clients.pendingClient(full.client_id);
    const clientRow = { client_id: pending.client_id, client_secret: pending.client_secret, metadata: pending.metadata, created_at: pending.created_at };
    const now = Date.now();
    const resource = 'https://atomic.example/mcp';
    const access = { token_hash: 'atomic-access-hash', kind: 'access', client_id: full.client_id, user_id: user.id, scopes: 'mcp:tools', resource, expires_at: now + 60_000, created_at: now, revoked: 0 };
    const refresh = { token_hash: 'atomic-refresh-hash', kind: 'refresh', client_id: full.client_id, user_id: user.id, scopes: 'mcp:tools', resource, expires_at: now + 600_000, created_at: now, revoked: 0 };
    const totals = () => Object.fromEntries(['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants'].map((t) => [t, store.db.prepare('SELECT COUNT(*) AS n FROM ' + t).get().n]));
    // A failure inside the transaction rolls back the client and policy rows too.
    assert.throws(() => store.finalizeClientAuthorization(clientRow, { ...access, token_hash: 'same-hash' }, { ...refresh, token_hash: 'same-hash' }, user.id, full.client_id, resource));
    assert.deepEqual(totals(), { oauth_clients: 0, security_client_access: 0, tokens: 0, oauth_grants: 0 });
    store.finalizeClientAuthorization(clientRow, access, refresh, user.id, full.client_id, resource);
    assert.ok(store.getClient(full.client_id));
    // First connection defaults to read-only with every device the connecting user owns checked.
    const granted = store.db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(full.client_id);
    assert.equal(granted.mode, 'read');
    assert.deepEqual(JSON.parse(granted.device_ids).sort(), ['owner-pc', 'owner-phone']);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS n FROM tokens WHERE client_id=?').get(full.client_id).n, 2);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS n FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(user.id, full.client_id, resource).n, 1);
  } finally { store.close(); }
});

const csrfOf = (html) => html.match(/name="csrf" value="([^"]+)"/)?.[1];
const cookieOf = (response) => (response.headers.get('set-cookie') ?? '').split(';')[0];

test('BRC pending registrations stay out of admin views, pass the standard /authorize flow, and commit only on token exchange', async () => {
  const password = randomBytes(24).toString('hex');
  const origin = 'http://127.0.0.1:3299';
  const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: origin, trustProxy: false, dbFile: ':memory:', sessionSecret: randomBytes(32).toString('hex'), adminUser: 'fixture', adminPassword: password, relayVersion: 'test' }, () => {});
  await new Promise((resolve) => relay.http.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + relay.http.address().port;
  const get = (path, cookie) => fetch(base + path, { redirect: 'manual', headers: cookie ? { cookie } : {} });
  const post = (path, data, cookie, headers = {}) => fetch(base + path, { method: 'POST', redirect: 'manual', headers: { ...(cookie ? { cookie } : {}), ...headers }, body: new URLSearchParams(data) });
  const register = (name, redirect) => fetch(base + '/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: name, redirect_uris: [redirect], token_endpoint_auth_method: 'none' }) }).then((r) => r.json());
  try {
    const login = await post('/auth/login', { username: 'fixture', password, returnTo: '/brc' });
    assert.equal(login.status, 302);
    const adminCookie = cookieOf(login);
    const userId = relay.store.getUserByName('fixture').id;
    relay.store.issueDeviceToken('flow-pc', userId, 'Flow PC', 'win32');
    relay.store.issueDeviceToken('flow-phone', userId, 'Flow Phone', 'android');
    const redirect = 'https://client.example.test/cb';
    const count = (table, clientId) => relay.store.db.prepare('SELECT COUNT(*) AS n FROM ' + table + ' WHERE client_id=?').get(clientId).n;
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authorizeQuery = (clientId, redirectUri = redirect) => new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: 'S256', scope: 'mcp:tools', resource: origin + '/mcp' });

    const reg = await register('Pending Flow', redirect);
    assert.ok(reg.client_id);
    for (const table of ['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants']) assert.equal(count(table, reg.client_id), 0, table);
    // Pending clients are never listed for the administrator or in the dashboard count.
    const clientsHtml = await (await get('/auth/clients', adminCookie)).text();
    assert.doesNotMatch(clientsHtml, /Pending Flow/);
    assert.ok(!clientsHtml.includes(reg.client_id));
    const dashboard = await (await get('/admin', adminCookie)).text();
    assert.match(dashboard, /<span class="muted">OAuth 클라이언트<\/span><strong>0<\/strong>/);
    // Pending clients pass the standard SDK /authorize checks; unknown clients and wrong callbacks get plain OAuth errors.
    const anon = await get('/authorize?' + authorizeQuery(reg.client_id));
    assert.equal(anon.status, 302);
    assert.match(anon.headers.get('location') ?? '', /^\/auth\/login\?returnTo=/);
    const wrongCallback = await get('/authorize?' + authorizeQuery(reg.client_id, 'https://evil.example/cb'));
    assert.equal(wrongCallback.status, 400);
    assert.deepEqual(await wrongCallback.json(), { error: 'invalid_request', error_description: 'Unregistered redirect_uri' });
    const unknown = await get('/authorize?' + authorizeQuery('unknown-pending-client'));
    assert.equal(unknown.status, 400);
    assert.deepEqual(await unknown.json(), { error: 'invalid_client', error_description: 'Invalid client_id' });

    // Denying (or abandoning) leaves no client registration rows.
    const consentPage = async (clientId) => {
      const page = await get('/authorize?' + authorizeQuery(clientId), adminCookie);
      assert.equal(page.status, 200);
      const html = await page.text();
      return { html, pending: html.match(/name="pending" value="([^"]+)"/)[1], csrf: csrfOf(html) };
    };
    const deniedForm = await consentPage(reg.client_id);
    const denied = await post('/auth/consent', { pending: deniedForm.pending, decision: 'deny', csrf: deniedForm.csrf }, adminCookie);
    assert.equal(denied.status, 302);
    assert.equal(new URL(denied.headers.get('location')).searchParams.get('error'), 'access_denied');
    for (const table of ['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants']) assert.equal(count(table, reg.client_id), 0, table);

    // Approving only writes auth_codes; the client row is still pending until the token exchange.
    const allowedForm = await consentPage(reg.client_id);
    const consent = await post('/auth/consent', { pending: allowedForm.pending, decision: 'allow', csrf: allowedForm.csrf }, adminCookie);
    assert.equal(consent.status, 302);
    const authCode = new URL(consent.headers.get('location')).searchParams.get('code');
    assert.ok(authCode);
    for (const table of ['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants']) assert.equal(count(table, reg.client_id), 0, table);
    assert.equal(count('auth_codes', reg.client_id), 1);

    const tokenResponse = await post('/token', { grant_type: 'authorization_code', client_id: reg.client_id, code: authCode, redirect_uri: redirect, code_verifier: verifier, resource: origin + '/mcp' });
    assert.equal(tokenResponse.status, 200);
    const tokens = await tokenResponse.json();
    assert.match(tokens.access_token, /^brc_at_/);
    assert.ok(relay.store.getClient(reg.client_id));
    // First connection: read-only with all of the connecting user's devices checked (client-wide and brc service rows).
    for (const [sql, args] of [
      ['SELECT mode,device_ids FROM security_client_access WHERE client_id=?', [reg.client_id]],
      ["SELECT mode,device_ids FROM security_service_access WHERE client_id=? AND service='brc'", [reg.client_id]],
    ]) {
      const policy = relay.store.db.prepare(sql).get(...args);
      assert.equal(policy.mode, 'read');
      assert.deepEqual(JSON.parse(policy.device_ids).sort(), ['flow-pc', 'flow-phone']);
    }
    const connectionsHtml = await (await get('/auth/connections', adminCookie)).text();
    const connectionRow = connectionsHtml.split('<tr>').find((row) => row.includes(reg.client_id));
    assert.match(connectionRow, /value="read" selected/);
    assert.match(connectionRow, /value="flow-pc" checked/);
    assert.match(connectionRow, /value="flow-phone" checked/);
    assert.doesNotMatch(connectionRow, /기존 설정이 없는 클라이언트입니다/);
    assert.equal(relay.store.db.prepare('SELECT COUNT(*) AS n FROM tokens WHERE client_id=?').get(reg.client_id).n, 2);
    assert.equal(relay.store.db.prepare('SELECT COUNT(*) AS n FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(userId, reg.client_id, origin + '/mcp').n, 1);
    assert.equal(count('auth_codes', reg.client_id), 0);
    assert.match(await (await get('/auth/clients', adminCookie)).text(), /Pending Flow/);
    // The authorization code is single-use.
    const reuse = await post('/token', { grant_type: 'authorization_code', client_id: reg.client_id, code: authCode, redirect_uri: redirect, code_verifier: verifier, resource: origin + '/mcp' });
    assert.equal(reuse.status, 400);
    assert.equal(relay.store.db.prepare('SELECT COUNT(*) AS n FROM tokens WHERE client_id=?').get(reg.client_id).n, 2);

    // An abandoned authorization (code issued but never exchanged) leaves no registration rows.
    const reg2 = await register('Abandoned Flow', redirect);
    const abandonedForm = await consentPage(reg2.client_id);
    const abandoned = await post('/auth/consent', { pending: abandonedForm.pending, decision: 'allow', csrf: abandonedForm.csrf }, adminCookie);
    assert.equal(abandoned.status, 302);
    assert.ok(new URL(abandoned.headers.get('location')).searchParams.get('code'));
    for (const table of ['oauth_clients', 'security_client_access', 'tokens', 'oauth_grants']) assert.equal(count(table, reg2.client_id), 0, table);
  } finally { relay.http.closeAllConnections(); await relay.close(); }
});
