import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { SqliteStore } from '../dist/store/sqlite.js';
import { grantSection } from '../dist/pages/credentials.js';
import { setClientServiceAccess, createClientServiceAccessSchema } from '../dist/auth/client-service-access.js';
import { buildRelay } from '../dist/app.js';

const csrfOf = (html) => html.match(/name="csrf" value="([^"]+)"/)?.[1];
const cookieOf = (response) => (response.headers.get('set-cookie') ?? '').split(';')[0];
const rowFor = (html, clientId) => html.split('<tr>').find((row) => row.startsWith('<td') && row.includes('>'+clientId+'<'));
const grant = (over) => ({
  client_id: 'cl_fixture', resource: 'https://relay.example.test/mcp', username: 'owner', user_id: 'u1',
  metadata: JSON.stringify({ client_name: 'Example' }), first_connected: 1, last_authenticated: 1, last_used: null,
  access_expires: null, scopes: 'mcp:tools', active: 0, expired: 0, revoked: 0, disabled: 0, ...over,
});

test('OAuth grant history delete controls render only for revoked, non-disabled connections', () => {
  const active = grant({ client_id: 'cl_active' });
  const revoked = grant({ client_id: 'cl_revoked', revoked: 1 });
  const disabled = grant({ client_id: 'cl_disabled', revoked: 1, disabled: 1 });
  const none = grantSection([active], false, 'https://relay.example.test');
  assert.doesNotMatch(none, /해제 기록 전체 삭제/);
  assert.doesNotMatch(none, /기록 삭제/);
  assert.match(rowFor(none, 'cl_active'), /action="\/auth\/connections\/disconnect"/);

  const user = grantSection([active, revoked, disabled], false, 'https://relay.example.test');
  assert.match(user, /action="\/auth\/connections\/delete"[^>]*>|<form method="post" data-confirm="해제된 OAuth 연결 기록을 모두 삭제하시겠습니까\?" action="\/auth\/connections\/delete">/);
  assert.match(user, /해제 기록 전체 삭제/);
  assert.match(user, /data-confirm="해제된 OAuth 연결 기록을 모두 삭제하시겠습니까\?"/);
  const userRevoked = rowFor(user, 'cl_revoked');
  assert.match(userRevoked, /action="\/auth\/connections\/delete"/);
  assert.match(userRevoked, /data-confirm="해제된 OAuth 연결 기록을 삭제하시겠습니까\?"/);
  assert.match(userRevoked, /<button class="secondary danger" type="submit">기록 삭제<\/button>/);
  assert.doesNotMatch(userRevoked, /\/auth\/connections\/disconnect/);
  const userActive = rowFor(user, 'cl_active');
  assert.match(userActive, /action="\/auth\/connections\/disconnect"/);
  assert.match(userActive, />연결 해제<\/button>/);
  assert.doesNotMatch(userActive, /기록 삭제/);
  const userDisabled = rowFor(user, 'cl_disabled');
  assert.match(userDisabled, /<td>—<\/td><\/tr>/);
  assert.doesNotMatch(userDisabled, /기록 삭제|연결 해제/);
  assert.doesNotMatch(user, /href="[^"]*(?:\/delete|\?all=yes)/);

  const admin = grantSection([active, revoked, disabled], true, 'https://relay.example.test');
  assert.match(admin, /action="\/auth\/clients\/grants\/delete"/);
  assert.match(admin, /해제 기록 전체 삭제/);
  const adminRevoked = rowFor(admin, 'cl_revoked');
  assert.match(adminRevoked, /action="\/auth\/clients\/grants\/delete"/);
  assert.match(adminRevoked, /name="user_id" value="u1"/);
  assert.match(adminRevoked, /name="client_id" value="cl_revoked"/);
  assert.match(adminRevoked, /name="resource" value="https:\/\/relay\.example\.test\/mcp"/);
  assert.match(rowFor(admin, 'cl_active'), /action="\/auth\/clients\/disconnect"/);
  assert.match(rowFor(admin, 'cl_disabled'), /<td>—<\/td><\/tr>/);
});

test('SqliteStore deletes only revoked, non-disabled OAuth grants and keeps policy, clients and tokens', () => {
  const store = new SqliteStore(':memory:');
  try {
    createClientServiceAccessSchema(store.db);
    const a = store.createUser('owner', 'owner-password');
    const b = store.createUser('second', 'second-password');
    const resource = 'https://relay.example.test/mcp';
    const arcResource = 'https://relay.example.test/arc/mcp';
    const addClient = (id) => store.insertClient({ client_id: id, client_secret: null, metadata: JSON.stringify({ client_name: id, redirect_uris: ['https://client.example/cb'] }), created_at: Date.now() }, true);
    for (const id of ['a-active', 'a-revoked', 'a-revoked-arc', 'a-disabled', 'b-active', 'b-revoked']) addClient(id);
    store.recordOAuthConnection(a.id, 'a-active', resource);
    store.recordOAuthConnection(a.id, 'a-revoked', resource);
    store.recordOAuthConnection(a.id, 'a-revoked-arc', arcResource);
    store.recordOAuthConnection(a.id, 'a-disabled', resource);
    store.recordOAuthConnection(b.id, 'b-active', resource);
    store.recordOAuthConnection(b.id, 'b-revoked', resource);
    store.revokeOAuthGrant(a.id, 'a-revoked', resource);
    store.revokeOAuthGrant(a.id, 'a-revoked-arc', arcResource);
    store.revokeOAuthGrant(b.id, 'b-revoked', resource);
    store.setOAuthClientDisabled('a-disabled', true);
    setClientServiceAccess(store.db, 'a-revoked', 'brc', 'read', []);
    const activeToken = 'brc_at_' + randomBytes(32).toString('base64url');
    store.insertToken({ token_hash: createHash('sha256').update(activeToken).digest('hex'), kind: 'access', client_id: 'a-active', user_id: a.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 3600_000, created_at: Date.now(), revoked: 0 });
    const revokedToken = 'brc_at_' + randomBytes(32).toString('base64url');
    store.insertToken({ token_hash: createHash('sha256').update(revokedToken).digest('hex'), kind: 'access', client_id: 'a-revoked', user_id: a.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 3600_000, created_at: Date.now(), revoked: 1 });

    // Active and disabled rows are never deleted by a targeted delete.
    assert.equal(store.deleteRevokedOAuthGrant(a.id, 'a-active', resource), 0);
    assert.equal(store.deleteRevokedOAuthGrant(a.id, 'a-disabled', resource), 0);
    assert.equal(store.deleteRevokedOAuthGrant(b.id, 'a-revoked', resource), 0);
    // Only the owner's revoked row in the matching resource is deleted.
    assert.equal(store.deleteRevokedOAuthGrant(a.id, 'a-revoked', resource), 1);
    assert.equal(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(a.id, 'a-revoked', resource), undefined);
    assert.equal(store.deleteRevokedOAuthGrant(a.id, 'a-revoked', resource), 0);
    // Client registration, its service access policy, tokens and other grants survive.
    assert.ok(store.getClient('a-revoked'));
    assert.equal(store.db.prepare("SELECT mode FROM security_service_access WHERE client_id='a-revoked' AND service='brc'").get().mode, 'read');
    assert.ok(store.findToken(revokedToken, 'access'));
    assert.ok(store.getToken(activeToken, 'access'));
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-active'));
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-disabled'));

    // Per-user bulk delete touches only that user's revoked rows in the requested resource.
    assert.equal(store.deleteRevokedOAuthGrants(a.id, resource), 0);
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-revoked-arc'));
    assert.equal(store.deleteRevokedOAuthGrants(a.id), 1);
    assert.equal(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-revoked-arc'), undefined);
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(b.id, 'b-revoked'));
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-active'));
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-disabled'));

    // Resource-scoped bulk delete (used by ARC) leaves other resources alone.
    store.recordOAuthConnection(b.id, 'b-revoked', arcResource);
    store.revokeOAuthGrant(b.id, 'b-revoked', arcResource);
    assert.equal(store.deleteRevokedOAuthGrants(undefined, arcResource), 1);
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(b.id, 'b-revoked', resource));
    assert.equal(store.deleteRevokedOAuthGrants(undefined, arcResource), 0);

    // Admin-wide bulk delete removes remaining revoked rows, never active or disabled ones.
    assert.equal(store.deleteRevokedOAuthGrants(), 1);
    assert.equal(store.deleteRevokedOAuthGrants(), 0);
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-active'));
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(a.id, 'a-disabled'));
    assert.ok(store.db.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=?').get(b.id, 'b-active'));
    assert.ok(store.getToken(activeToken, 'access'));
  } finally { store.close(); }
});

test('BRC revoked OAuth grant deletion routes enforce ownership, CSRF/origin and leave active grants intact', async () => {
  const password = randomBytes(24).toString('hex');
  const secondPassword = randomBytes(24).toString('hex');
  const origin = 'https://relay.example.test';
  const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: origin, trustProxy: false, dbFile: ':memory:', sessionSecret: randomBytes(32).toString('hex'), adminUser: 'owner', adminPassword: password, relayVersion: 'test' }, () => {});
  await new Promise((resolve) => relay.http.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + relay.http.address().port;
  const post = (path, fields, cookie, headers = {}) => fetch(base + path, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', ...(cookie ? { cookie } : {}), ...headers }, body: new URLSearchParams(fields) });
  const get = (path, cookie) => fetch(base + path, { redirect: 'manual', headers: cookie ? { cookie } : {} });
  const login = async (username, pw) => {
    const r = await post('/auth/login', { username, password: pw, returnTo: '/brc' });
    assert.equal(r.status, 302);
    return cookieOf(r);
  };
  try {
    const owner = relay.store.getUserByName('owner');
    const second = relay.store.createUser('second', secondPassword);
    const ownerCookie = await login('owner', password);
    const secondCookie = await login('second', secondPassword);
    const ownerCsrf = (await (await get('/api/session/status', ownerCookie)).json()).csrf;
    const secondCsrf = (await (await get('/api/session/status', secondCookie)).json()).csrf;
    const resource = origin + '/mcp';
    const addClient = (id, name) => relay.store.insertClient({ client_id: id, client_secret: null, metadata: JSON.stringify({ client_name: name, redirect_uris: ['https://client.example/cb'] }), created_at: Date.now() }, true);
    const connect = (user, client) => relay.store.recordOAuthConnection(user.id, client, resource);
    addClient('c-active', 'Active'); connect(owner, 'c-active');
    addClient('c-owner-revoked', 'Owner Revoked'); connect(owner, 'c-owner-revoked'); relay.store.revokeOAuthGrant(owner.id, 'c-owner-revoked', resource);
    addClient('c-owner-revoked2', 'Owner Revoked 2'); connect(owner, 'c-owner-revoked2'); relay.store.revokeOAuthGrant(owner.id, 'c-owner-revoked2', resource);
    addClient('c-second-active', 'Second Active'); connect(second, 'c-second-active');
    addClient('c-second-revoked', 'Second Revoked'); connect(second, 'c-second-revoked'); relay.store.revokeOAuthGrant(second.id, 'c-second-revoked', resource);
    addClient('c-second-revoked2', 'Second Revoked 2'); connect(second, 'c-second-revoked2'); relay.store.revokeOAuthGrant(second.id, 'c-second-revoked2', resource);
    addClient('c-disabled', 'Disabled Client'); connect(owner, 'c-disabled'); relay.store.setOAuthClientDisabled('c-disabled', true);
    setClientServiceAccess(relay.store.db, 'c-owner-revoked', 'brc', 'read', []);
    const activeToken = 'brc_at_' + randomBytes(32).toString('base64url');
    relay.store.insertToken({ token_hash: createHash('sha256').update(activeToken).digest('hex'), kind: 'access', client_id: 'c-active', user_id: owner.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 3600_000, created_at: Date.now(), revoked: 0 });
    const revokedToken = 'brc_at_' + randomBytes(32).toString('base64url');
    relay.store.insertToken({ token_hash: createHash('sha256').update(revokedToken).digest('hex'), kind: 'access', client_id: 'c-owner-revoked', user_id: owner.id, scopes: 'mcp:tools', resource, expires_at: Date.now() + 3600_000, created_at: Date.now(), revoked: 1 });
    const grantRow = (user, client) => relay.store.db.prepare('SELECT revoked FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(user, client, resource);

    // User page markup: revoked rows get a POST delete form, active rows keep 연결 해제, disabled keeps —.
    const userHtml = await (await get('/auth/connections', ownerCookie)).text();
    const revokedRow = rowFor(userHtml, 'c-owner-revoked');
    assert.match(revokedRow, /action="\/auth\/connections\/delete"/);
    assert.match(revokedRow, /data-confirm="해제된 OAuth 연결 기록을 삭제하시겠습니까\?"/);
    assert.match(revokedRow, />기록 삭제<\/button>/);
    assert.match(revokedRow, /name="csrf" value="[^"]+"/);
    assert.doesNotMatch(revokedRow, /\/auth\/connections\/disconnect/);
    assert.match(rowFor(userHtml, 'c-active'), /action="\/auth\/connections\/disconnect"/);
    assert.match(rowFor(userHtml, 'c-disabled'), /<td>—<\/td><\/tr>/);
    assert.match(userHtml, /<form method="post" data-confirm="해제된 OAuth 연결 기록을 모두 삭제하시겠습니까\?" action="\/auth\/connections\/delete">/);
    assert.match(userHtml, />해제 기록 전체 삭제<\/button>/);
    assert.doesNotMatch(userHtml, /href="[^"]*\/delete/);

    // Admin page markup uses the admin routes and carries the owner id.
    const adminHtml = await (await get('/auth/clients', ownerCookie)).text();
    const adminRevokedRow = rowFor(adminHtml, 'c-owner-revoked');
    assert.match(adminRevokedRow, /action="\/auth\/clients\/grants\/delete"/);
    assert.match(adminRevokedRow, /name="user_id" value="[^"]+"/);
    assert.match(adminRevokedRow, />기록 삭제<\/button>/);
    assert.match(adminHtml, /action="\/auth\/clients\/grants\/delete"/);
    assert.match(adminHtml, />해제 기록 전체 삭제<\/button>/);

    // Unauthenticated, missing CSRF, wrong CSRF, cross-site and same-site requests are rejected.
    const anon = await post('/auth/connections/delete', { client_id: 'c-owner-revoked', resource });
    assert.equal(anon.status, 302); assert.match(anon.headers.get('location') ?? '', /^\/auth\/login\?returnTo=/);
    assert.equal((await post('/auth/connections/delete', { client_id: 'c-owner-revoked', resource }, ownerCookie)).status, 403);
    assert.equal((await post('/auth/connections/delete', { csrf: 'wrong', client_id: 'c-owner-revoked', resource }, ownerCookie)).status, 403);
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-owner-revoked', resource }, ownerCookie, { origin: 'https://evil.invalid' })).status, 403);
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-owner-revoked', resource }, ownerCookie, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-owner-revoked', resource }, ownerCookie, { 'sec-fetch-site': 'same-site' })).status, 403);
    assert.ok(grantRow(owner.id, 'c-owner-revoked'));

    // A user can only delete their own revoked grants; supplying user_id or another user's grant is rejected.
    assert.equal((await post('/auth/connections/delete', { csrf: secondCsrf, client_id: 'c-owner-revoked', resource }, secondCookie)).status, 404);
    assert.equal((await post('/auth/connections/delete', { csrf: secondCsrf, client_id: 'c-owner-revoked', resource, user_id: owner.id }, secondCookie)).status, 400);
    assert.equal((await post('/auth/clients/grants/delete', { csrf: secondCsrf, user_id: owner.id, client_id: 'c-owner-revoked', resource }, secondCookie)).status, 403);
    assert.ok(grantRow(owner.id, 'c-owner-revoked'));

    // Active, disabled-client and unknown grants are refused instead of silently reported as deleted.
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-active', resource }, ownerCookie)).status, 404);
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-disabled', resource }, ownerCookie)).status, 404);
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-missing', resource }, ownerCookie)).status, 404);
    assert.equal((await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-owner-revoked' }, ownerCookie)).status, 400);
    assert.ok(grantRow(owner.id, 'c-active'));
    assert.ok(grantRow(owner.id, 'c-disabled'));

    // A user deletes one own revoked grant; policy, tokens and the client registration stay.
    let r = await post('/auth/connections/delete', { csrf: ownerCsrf, client_id: 'c-owner-revoked', resource }, ownerCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/auth/connections');
    assert.equal(grantRow(owner.id, 'c-owner-revoked'), undefined);
    assert.equal(relay.store.db.prepare("SELECT mode FROM security_service_access WHERE client_id='c-owner-revoked' AND service='brc'").get().mode, 'read');
    assert.ok(relay.store.findToken(revokedToken, 'access'));
    assert.ok(relay.store.getToken(activeToken, 'access'));
    assert.ok(relay.store.getClient('c-owner-revoked'));
    assert.ok(Number(relay.store.db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE event='oauth_grant_record_deleted' AND ok=1").get().n) >= 1);

    // A second user's bulk delete only removes their own revoked grants.
    r = await post('/auth/connections/delete', { csrf: secondCsrf, all: 'yes', user_id: owner.id }, secondCookie);
    assert.equal(r.status, 400);
    r = await post('/auth/connections/delete', { csrf: secondCsrf, all: 'yes' }, secondCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/auth/connections');
    assert.equal(grantRow(second.id, 'c-second-revoked'), undefined);
    assert.equal(grantRow(second.id, 'c-second-revoked2'), undefined);
    assert.ok(grantRow(owner.id, 'c-owner-revoked2'));
    assert.ok(grantRow(second.id, 'c-second-active'));
    assert.equal((await post('/auth/connections/delete', { csrf: secondCsrf, all: 'yes' }, secondCookie)).status, 404);

    // The operator deletes one revoked grant for a named user, then bulk-deletes the remaining revoked history.
    r = await post('/auth/clients/grants/delete', { csrf: ownerCsrf, user_id: owner.id, client_id: 'c-owner-revoked2', resource }, ownerCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/auth/clients');
    assert.equal(grantRow(owner.id, 'c-owner-revoked2'), undefined);
    assert.equal((await post('/auth/clients/grants/delete', { csrf: ownerCsrf, user_id: owner.id, client_id: 'c-active', resource }, ownerCookie)).status, 404);
    addClient('c-owner-revoked3', 'Owner Revoked 3'); connect(owner, 'c-owner-revoked3'); relay.store.revokeOAuthGrant(owner.id, 'c-owner-revoked3', resource);
    assert.equal((await post('/auth/clients/grants/delete', { csrf: ownerCsrf, all: 'yes', user_id: owner.id }, ownerCookie)).status, 400);
    assert.equal((await post('/auth/clients/grants/delete', { csrf: '', all: 'yes' }, ownerCookie)).status, 403);
    assert.equal((await post('/auth/clients/grants/delete', { csrf: ownerCsrf, all: 'yes' }, ownerCookie, { origin: 'https://evil.invalid' })).status, 403);
    r = await post('/auth/clients/grants/delete', { csrf: ownerCsrf, all: 'yes' }, ownerCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/auth/clients');
    assert.equal(grantRow(owner.id, 'c-owner-revoked3'), undefined);
    assert.ok(grantRow(owner.id, 'c-active'));
    assert.ok(grantRow(owner.id, 'c-disabled'));
    assert.ok(grantRow(second.id, 'c-second-active'));
    assert.equal((await post('/auth/clients/grants/delete', { csrf: ownerCsrf, all: 'yes' }, ownerCookie)).status, 404);
    assert.ok(relay.store.getToken(activeToken, 'access'));
  } finally { relay.http.closeAllConnections(); await relay.close(); }
});
