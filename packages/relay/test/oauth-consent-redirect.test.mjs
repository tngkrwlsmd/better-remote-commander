import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { buildRelay } from '../dist/app.js';
import { consentPage } from '../dist/pages/html.js';

const origin = 'http://127.0.0.1:3304';
const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: origin, trustProxy: false, dbFile: ':memory:', sessionSecret: randomBytes(32).toString('hex'), adminUser: 'fixture', adminPassword: 'fixture-password', relayVersion: 'test' }, () => {});
await new Promise((resolve) => relay.http.listen(0, '127.0.0.1', resolve));
const base = 'http://127.0.0.1:' + relay.http.address().port;
after(async () => { relay.http.closeAllConnections(); await relay.close(); });

const get = (path, cookie) => fetch(base + path, { redirect: 'manual', headers: cookie ? { cookie } : {} });
const post = (path, data, cookie) => fetch(base + path, { method: 'POST', redirect: 'manual', headers: { ...(cookie ? { cookie } : {}), 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(data) });

const login = await post('/auth/login', { username: 'fixture', password: 'fixture-password', returnTo: '/brc' });
const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0];
const user = relay.store.getUserByName('fixture');

const cb1 = 'https://client.example.test/first';
const cb2 = 'https://client.example.test/second';
const cb3 = 'https://evil.example.test/steal';
const client = { client_id: 'multi-cb-client', client_name: 'Multi Callback', redirect_uris: [cb1, cb2], token_endpoint_auth_method: 'none' };
relay.store.insertClient({ client_id: client.client_id, client_secret: null, metadata: JSON.stringify(client), created_at: Date.now() });

const verifier = randomBytes(32).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const authorizeUrl = (redirectUri) => '/authorize?' + new URLSearchParams({ response_type: 'code', client_id: client.client_id, redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: 'S256', scope: 'mcp:tools', resource: origin + '/mcp' });

test('BRC-04: consent page shows the requested 2nd redirect_uri, not the first registered one', async () => {
  const page = await get(authorizeUrl(cb2), cookie);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(html.includes(cb2), 'consent page displays the actual requested redirect_uri');
  assert.ok(!html.includes(cb1), 'consent page does not display the first registered redirect_uri');
  const pending = html.match(/name="pending" value="([^"]+)"/)[1];
  // Re-entry after login renders the same requested redirect_uri.
  const reentry = await (await get('/auth/consent?pending=' + encodeURIComponent(pending), cookie)).text();
  assert.ok(reentry.includes(cb2) && !reentry.includes(cb1));
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const allowed = await post('/auth/consent', { pending, decision: 'allow', csrf }, cookie);
  assert.equal(allowed.status, 302);
  const target = new URL(allowed.headers.get('location'));
  assert.equal(target.origin + target.pathname, cb2);
  assert.ok(target.searchParams.get('code'));
  assert.equal(relay.store.db.prepare('SELECT redirect_uri FROM auth_codes WHERE code=?').get(target.searchParams.get('code')).redirect_uri, cb2);
});

test('BRC-04: requesting the first redirect_uri displays the first one', async () => {
  const html = await (await get(authorizeUrl(cb1), cookie)).text();
  assert.ok(html.includes(cb1));
  assert.ok(!html.includes(cb2));
});

test('BRC-04: unregistered or altered redirect_uri values are rejected before any consent page', async () => {
  for (const bad of [cb3, cb2 + '/extra', cb1 + '?x=1', 'https://client.example.test/Second']) {
    const r = await get(authorizeUrl(bad), cookie);
    assert.equal(r.status, 400, bad);
    assert.match(r.headers.get('content-type') ?? '', /application\/json/);
    assert.deepEqual(await r.json(), { error: 'invalid_request', error_description: 'Unregistered redirect_uri' });
  }
});

test('BRC-04: consent page HTML-escapes the displayed redirect_uri', () => {
  const hostile = 'https://app.example/cb?x="><script>alert(1)</script>';
  const html = consentPage('pending-1', 'Hostile', hostile, ['mcp:tools'], 'csrf');
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(html.includes('&quot;&gt;'));
});
