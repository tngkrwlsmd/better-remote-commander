import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { SqliteStore, sha256, hashPassword } from '../dist/store/sqlite.js';
import { RelayOAuthProvider } from '../dist/auth/provider.js';
import { buildRelay } from '../dist/app.js';

const issuer = 'https://relay.example';
const resource = issuer + '/mcp';

function setup(store, events = []) {
  const user = store.upsertUser('reuse-owner', 'pw');
  const client = { client_id: 'reuse-client', client_name: 'Reuse', redirect_uris: ['https://client.example/cb'], token_endpoint_auth_method: 'none' };
  store.insertClient({ client_id: client.client_id, client_secret: null, metadata: JSON.stringify(client), created_at: Date.now() });
  const provider = new RelayOAuthProvider({
    store, issuer, resource, allowedResources: [resource],
    currentUserId: () => user.id, renderLogin: () => {}, renderConsent: () => {},
    onSecurityEvent: (kind, userId) => events.push({ kind, userId }),
  });
  return { user, client, provider };
}

async function grant(provider, client, user) {
  const params = { resource: new URL(resource), redirectUri: client.redirect_uris[0], codeChallenge: 'pkce-challenge', scopes: ['mcp:tools'], state: 's' };
  await provider.authorize(client, params, {});
  const pendingId = [...provider.pending.keys()].at(-1);
  const redirect = provider.issueCode(pendingId, user.id);
  const code = new URL(redirect).searchParams.get('code');
  return provider.exchangeAuthorizationCode(client, code, 'verifier', params.redirectUri, new URL(resource));
}

function familyRows(store, familyId) {
  return store.db.prepare('SELECT token_hash,kind,revoked,rotated_at,family_id FROM tokens WHERE family_id=?').all(familyId);
}

test('BRC-01: normal multi-step rotation keeps one family and rotates the refresh token each time', async () => {
  const store = new SqliteStore(':memory:');
  const events = [];
  const { user, client, provider } = setup(store, events);
  try {
    const first = await grant(provider, client, user);
    const firstAccess = store.findToken(first.access_token, 'access');
    const firstRefresh = store.findToken(first.refresh_token, 'refresh');
    assert.ok(firstAccess?.family_id, 'authorization code grant assigns a token family');
    assert.equal(firstRefresh?.family_id, firstAccess.family_id, 'access and refresh tokens share the family');
    assert.equal(firstRefresh.rotated_at, null);

    const second = await provider.exchangeRefreshToken(client, first.refresh_token, undefined, new URL(resource));
    assert.notEqual(second.refresh_token, first.refresh_token);
    assert.notEqual(second.access_token, first.access_token);
    const rotated = store.findToken(first.refresh_token, 'refresh');
    assert.equal(rotated.revoked, 1);
    assert.ok(rotated.rotated_at > 0, 'old refresh token is marked as rotated');
    assert.equal(store.findToken(second.refresh_token, 'refresh').family_id, firstAccess.family_id, 'rotation keeps the same family_id');
    assert.equal(store.findToken(second.access_token, 'access').family_id, firstAccess.family_id, 'new access token joins the family');
    assert.equal((await provider.verifyAccessToken(second.access_token)).extra.userId, user.id);

    const third = await provider.exchangeRefreshToken(client, second.refresh_token, undefined, new URL(resource));
    assert.equal(store.findToken(third.refresh_token, 'refresh').family_id, firstAccess.family_id);
    const rows = familyRows(store, firstAccess.family_id);
    assert.equal(rows.length, 6, 'three grants x (access + refresh) in a single family');
    assert.equal(rows.filter((r) => r.kind === 'access').length, 3);
    assert.equal(events.length, 0, 'normal rotation is not a security event');
  } finally { store.close(); }
});

test('BRC-01: replaying an already-rotated refresh token revokes the active descendant access and refresh tokens', async () => {
  const store = new SqliteStore(':memory:');
  const events = [];
  const { user, client, provider } = setup(store, events);
  try {
    const first = await grant(provider, client, user);
    const second = await provider.exchangeRefreshToken(client, first.refresh_token, undefined, new URL(resource));
    const third = await provider.exchangeRefreshToken(client, second.refresh_token, undefined, new URL(resource));
    const familyId = store.findToken(third.refresh_token, 'refresh').family_id;
    assert.ok(store.getToken(third.access_token, 'access'), 'latest access token works before reuse');

    // A stolen old refresh token is replayed after rotation.
    await assert.rejects(provider.exchangeRefreshToken(client, first.refresh_token, undefined, new URL(resource)), /invalid refresh token/);

    assert.deepEqual(events, [{ kind: 'oauth_refresh_token_reuse', userId: user.id }]);
    assert.equal(store.getToken(third.access_token, 'access'), undefined, 'active descendant access token is revoked');
    assert.equal(store.getToken(third.refresh_token, 'refresh'), undefined, 'active descendant refresh token is revoked');
    assert.ok(familyRows(store, familyId).every((r) => r.revoked === 1), 'every token in the family is revoked');
    await assert.rejects(provider.verifyAccessToken(third.access_token), /invalid or expired access token/);
    await assert.rejects(provider.exchangeRefreshToken(client, third.refresh_token, undefined, new URL(resource)), /invalid refresh token/);
    // Unknown tokens are rejected but do not raise reuse events.
    const before = events.length;
    await assert.rejects(provider.exchangeRefreshToken(client, 'not-a-real-token', undefined, new URL(resource)), /invalid refresh token/);
    assert.equal(events.length, before);
  } finally { store.close(); }
});

test('BRC-01: legacy database rows migrate in place and a legacy token family is tracked after rotation', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'brc-reuse-migrate-'));
  const file = path.join(dir, 'legacy.sqlite');
  const rawAccess = 'legacy_access_' + randomBytes(12).toString('hex');
  const rawRefresh = 'legacy_refresh_' + randomBytes(12).toString('hex');
  const userId = 'legacy-user';
  try {
    // Old schema: tokens has no family_id / rotated_at columns.
    const old = new DatabaseSync(file);
    old.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE oauth_clients (client_id TEXT PRIMARY KEY, client_secret TEXT, metadata TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE tokens (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL, user_id TEXT NOT NULL, scopes TEXT NOT NULL, resource TEXT, expires_at INTEGER, created_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);`);
    old.prepare('INSERT INTO users VALUES (?,?,?,?)').run(userId, 'legacy-owner', hashPassword('pw'), Date.now());
    const client = { client_id: 'legacy-client', redirect_uris: ['https://client.example/cb'] };
    old.prepare('INSERT INTO oauth_clients VALUES (?,?,?,?)').run(client.client_id, null, JSON.stringify(client), Date.now());
    const now = Date.now();
    old.prepare('INSERT INTO tokens VALUES (?,?,?,?,?,?,?,?,?)').run(sha256(rawAccess), 'access', client.client_id, userId, 'mcp:tools', resource, now + 600_000, now, 0);
    old.prepare('INSERT INTO tokens VALUES (?,?,?,?,?,?,?,?,?)').run(sha256(rawRefresh), 'refresh', client.client_id, userId, 'mcp:tools', resource, now + 86_400_000, now, 0);
    old.close();

    const store = new SqliteStore(file);
    try {
      const columns = store.db.prepare('PRAGMA table_info(tokens)').all().map((c) => c.name);
      assert.ok(columns.includes('family_id') && columns.includes('rotated_at'), 'migration adds the new columns');
      const legacy = store.findToken(rawRefresh, 'refresh');
      assert.equal(legacy.family_id, null);
      assert.equal(legacy.rotated_at, null);
      const events = [];
      const provider = new RelayOAuthProvider({ store, issuer, resource, allowedResources: [resource], currentUserId: () => userId, renderLogin: () => {}, renderConsent: () => {}, onSecurityEvent: (kind, uid) => events.push({ kind, uid }) });
      const next = await provider.exchangeRefreshToken(client, rawRefresh, undefined, new URL(resource));
      const oldRow = store.findToken(rawRefresh, 'refresh');
      const familyId = oldRow.family_id;
      assert.ok(familyId, 'rotating a legacy token assigns a family');
      assert.ok(oldRow.rotated_at > 0);
      assert.equal(store.findToken(next.access_token, 'access').family_id, familyId);
      assert.equal(store.findToken(next.refresh_token, 'refresh').family_id, familyId);
      // Replaying the legacy refresh token now triggers family revocation.
      await assert.rejects(provider.exchangeRefreshToken(client, rawRefresh, undefined, new URL(resource)), /invalid refresh token/);
      assert.equal(events[0].kind, 'oauth_refresh_token_reuse');
      assert.equal(store.getToken(next.access_token, 'access'), undefined);
      assert.equal(store.getToken(next.refresh_token, 'refresh'), undefined);
    } finally { store.close(); }
    // Re-opening an already-migrated database is safe.
    const reopened = new SqliteStore(file);
    reopened.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('BRC-01: /token refresh reuse is rejected with invalid_grant and recorded as a security event without token material', async () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'brc-reuse-http-'));
  const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: 'http://127.0.0.1:3301', trustProxy: false, dbFile: path.join(dir, 'r.sqlite'), sessionSecret: 's', adminUser: 'admin', adminPassword: 'pw', relayVersion: 't' }, () => {});
  try {
    await new Promise((r) => relay.http.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + relay.http.address().port;
    const user = relay.store.getUserByName('admin');
    const client = { client_id: 'http-reuse-client', client_name: 'HTTP Reuse', redirect_uris: ['https://client.example/cb'], token_endpoint_auth_method: 'none' };
    relay.store.insertClient({ client_id: client.client_id, client_secret: null, metadata: JSON.stringify(client), created_at: Date.now() });
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const publicUrl = 'http://127.0.0.1:3301';
    relay.store.insertAuthCode({ code: 'http-reuse-code', client_id: client.client_id, user_id: user.id, code_challenge: challenge, redirect_uri: client.redirect_uris[0], scopes: 'mcp:tools', resource: publicUrl + '/mcp', expires_at: Date.now() + 60_000 });
    const token = (fields) => fetch(base + '/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString() });
    const first = await token({ grant_type: 'authorization_code', code: 'http-reuse-code', client_id: client.client_id, redirect_uri: client.redirect_uris[0], code_verifier: verifier, resource: publicUrl + '/mcp' });
    assert.equal(first.status, 200);
    const tokens1 = await first.json();
    const second = await token({ grant_type: 'refresh_token', refresh_token: tokens1.refresh_token, client_id: client.client_id, resource: publicUrl + '/mcp' });
    assert.equal(second.status, 200);
    const tokens2 = await second.json();
    const replay = await token({ grant_type: 'refresh_token', refresh_token: tokens1.refresh_token, client_id: client.client_id, resource: publicUrl + '/mcp' });
    assert.equal(replay.status, 400);
    assert.equal((await replay.json()).error, 'invalid_grant');
    assert.equal(relay.store.getToken(tokens2.access_token, 'access'), undefined);
    assert.equal(relay.store.getToken(tokens2.refresh_token, 'refresh'), undefined);
    const events = relay.store.db.prepare("SELECT event, ip, ok, user_id FROM security_events WHERE event='oauth_refresh_token_reuse'").all();
    assert.equal(events.length, 1);
    assert.equal(events[0].ok, 0);
    assert.equal(events[0].user_id, user.id);
    assert.ok(!JSON.stringify(events).includes(tokens1.refresh_token), 'security event never stores the raw token');
    assert.ok(!JSON.stringify(events).includes(tokens2.refresh_token));
  } finally { relay.http.closeAllConnections(); await relay.close(); rmSync(dir, { recursive: true, force: true }); }
});
