import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { createEmulatorGateway } from './emulator-gateway.mjs';

const base = 'https://relay.example.invalid';
const audience = base + '/arc-emulator/mcp';
const owner = 'test-owner';
const tmp = mkdtempSync(join(tmpdir(), 'arc-emulator-gateway-test-'));
const dbPath = join(tmp, 'db.sqlite');
const tokenPath = join(tmp, 'emulator.token');
const phoneAccess = 'brc_at_' + 'p'.repeat(40);
const db = new DatabaseSync(dbPath);
db.exec('CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER)');
const access = 'brc_at_' + 'x'.repeat(40);
db.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?)').run(
  createHash('sha256').update(access).digest('hex'),
  'access', owner, 'mcp:tools', audience, Date.now() + 60000, 0
);
db.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?)').run(
  createHash('sha256').update(phoneAccess).digest('hex'),
  'access', owner, 'mcp:tools', base + '/arc/mcp', Date.now() + 60000, 0
);
db.close();

const listen = server => new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
const close = server => new Promise(resolve => server.close(resolve));

test('emulator endpoint advertises its dedicated OAuth audience', async () => {
  const gateway = createEmulatorGateway({ dbPath, ownerId: owner, tokenPath, publicBase: base });
  const port = await listen(gateway);
  try {
    const response = await fetch('http://127.0.0.1:' + port + '/metadata');
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.resource, audience);
    assert.deepEqual(body.scopes_supported, ['mcp:tools']);
  } finally {
    await close(gateway);
  }
});

test('phone ARC audience and legacy /mcp alias cannot access the emulator gateway', async () => {
  const gateway = createEmulatorGateway({ dbPath, ownerId: owner, tokenPath, publicBase: base });
  const port = await listen(gateway);
  try {
    const phone = await fetch('http://127.0.0.1:' + port + '/arc-emulator/mcp', { headers: { Authorization: 'Bearer ' + phoneAccess } });
    assert.equal(phone.status, 401);
    const alias = await fetch('http://127.0.0.1:' + port + '/mcp', { headers: { Authorization: 'Bearer ' + phoneAccess } });
    assert.equal(alias.status, 401);
  } finally { await close(gateway); }
});

test('missing or invalid OAuth token is rejected before upstream access', async () => {
  let hits = 0;
  const upstream = http.createServer((_req, res) => { hits++; res.end('unexpected'); });
  const upstreamPort = await listen(upstream);
  const gateway = createEmulatorGateway({ dbPath, ownerId: owner, tokenPath, publicBase: base, upstreamHost: '127.0.0.1', upstreamPort });
  const port = await listen(gateway);
  try {
    const response = await fetch('http://127.0.0.1:' + port + '/arc-emulator/mcp');
    assert.equal(response.status, 401);
    assert.match(response.headers.get('www-authenticate') ?? '', /resource_metadata=/);
    assert.equal(hits, 0);
  } finally {
    await close(gateway);
    await close(upstream);
  }
});

test('authorized request replaces OAuth token with emulator ARC token and preserves MCP headers', async () => {
  writeFileSync(tokenPath, 'INTERNAL_TEST_SECRET');
  let hits = 0;
  const upstream = http.createServer((req, res) => {
    hits++;
    assert.equal(req.headers.authorization, 'Bearer INTERNAL_TEST_SECRET');
    assert.equal(req.url, '/mcp?probe=1');
    assert.equal(req.headers['mcp-session-id'], 'session-emulator');
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Mcp-Session-Id': 'session-emulator' });
    res.end('data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n');
  });
  const upstreamPort = await listen(upstream);
  const gateway = createEmulatorGateway({ dbPath, ownerId: owner, tokenPath, publicBase: base, upstreamHost: '127.0.0.1', upstreamPort });
  const port = await listen(gateway);
  try {
    const response = await fetch('http://127.0.0.1:' + port + '/mcp?probe=1', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + access,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'Mcp-Session-Id': 'session-emulator'
      },
      body: '{}'
    });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('mcp-session-id'), 'session-emulator');
    assert.match(await response.text(), /data:/);
    assert.equal(hits, 1);
  } finally {
    await close(gateway);
    await close(upstream);
  }
});

test('missing internal ARC token fails closed', async () => {
  const gateway = createEmulatorGateway({ dbPath, ownerId: owner, tokenPath: join(tmp, 'missing.token'), publicBase: base });
  const port = await listen(gateway);
  try {
    const response = await fetch('http://127.0.0.1:' + port + '/arc-emulator/mcp', {
      headers: { Authorization: 'Bearer ' + access }
    });
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, 'emulator_not_configured');
  } finally {
    await close(gateway);
  }
});

test.after(() => rmSync(tmp, { recursive: true, force: true }));
