import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdtempSync, rmSync } from 'node:fs';
import { buildRelay } from '../dist/app.js';

const dir = mkdtempSync(path.join(os.tmpdir(), 'brc-pairing-binding-'));
const relay = buildRelay({ port: 0, host: '127.0.0.1', publicUrl: 'http://127.0.0.1:3302', trustProxy: false, dbFile: path.join(dir, 'r.sqlite'), sessionSecret: 's', adminUser: 'admin', adminPassword: 'pw', relayVersion: 't' }, () => {});
await new Promise((r) => relay.http.listen(0, '127.0.0.1', r));
const base = 'http://127.0.0.1:' + relay.http.address().port;
after(async () => { relay.http.closeAllConnections(); await relay.close(); rmSync(dir, { recursive: true, force: true }); });

const form = (o) => new URLSearchParams(o).toString();
const postForm = (p, b, cookie) => fetch(base + p, { method: 'POST', redirect: 'manual', headers: { ...(cookie ? { cookie } : {}), 'content-type': 'application/x-www-form-urlencoded' }, body: form(b) });
async function login(username, password) {
  const r = await postForm('/auth/login', { username, password, returnTo: '/brc' });
  assert.equal(r.status, 302);
  const cookie = (r.headers.get('set-cookie') ?? '').split(';')[0];
  const page = await (await fetch(base + '/device/verify', { headers: { cookie } })).text();
  return { cookie, csrf: page.match(/name="csrf" value="([^"]+)"/)[1] };
}
const admin = await login('admin', 'pw');
const adminUser = relay.store.getUserByName('admin');

const start = async (body) => {
  const r = await fetch(base + '/device/start', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
};
const poll = async (body) => {
  const r = await fetch(base + '/device/poll', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
};
const verify = (userCode, session = admin) => postForm('/device/verify', { user_code: userCode, csrf: session.csrf }, session.cookie);
const approve = (userCode, extra = {}, session = admin) => postForm('/device/approve', { user_code: userCode, decision: 'allow', csrf: session.csrf, ...extra }, session.cookie);

test('BRC-02: normal new device pairing pins the requested device id and registers it', async () => {
  const s = await start({ client_name: 'New PC', device_id: 'dev-new-1' });
  assert.equal(s.status, 200);
  const row = relay.store.getDeviceCode(s.json.device_code);
  assert.equal(row.device_id, 'dev-new-1', 'device id is pinned at pairing start');
  const page = await verify(s.json.user_code);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /dev-new-1/);
  assert.doesNotMatch(html, /name="replace"/);
  const approved = await approve(s.json.user_code);
  assert.equal(approved.status, 200);
  const p = await poll({ device_code: s.json.device_code, device_id: 'dev-new-1', name: 'New PC', platform: 'linux/x64' });
  assert.equal(p.status, 200);
  assert.equal(p.json.device_id, 'dev-new-1');
  assert.equal(relay.store.getDeviceByToken(p.json.device_token)?.user_id, adminUser.id);
  assert.equal(relay.store.getDevice('dev-new-1')?.name, 'New PC');
  assert.equal(relay.store.getDeviceCode(s.json.device_code), undefined, 'pairing code is consumed');
});

test('BRC-02: a device id different from the approved pairing is rejected', async () => {
  const s = await start({ client_name: 'Pinned PC', device_id: 'dev-pin-2' });
  assert.equal((await approve(s.json.user_code)).status, 200);
  const wrong = await poll({ device_code: s.json.device_code, device_id: 'dev-someone-else', name: 'Pinned PC', platform: 'linux/x64' });
  assert.equal(wrong.status, 400);
  assert.equal(wrong.json.error, 'invalid_grant');
  assert.equal(relay.store.getDevice('dev-someone-else'), undefined, 'mismatched id is never registered');
  assert.equal(relay.store.getDevice('dev-pin-2'), undefined);
  // The approved device can still complete with its pinned id.
  const ok = await poll({ device_code: s.json.device_code, device_id: 'dev-pin-2', name: 'Pinned PC', platform: 'linux/x64' });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.device_id, 'dev-pin-2');
});

test('BRC-02: an existing same-account device is never silently overwritten', async () => {
  const oldToken = relay.store.issueDeviceToken('dev-existing', adminUser.id, 'Old PC', 'win32');

  // Pinned replacement requires the explicit replace confirmation on the approval form.
  const pinned = await start({ client_name: 'Replace PC', device_id: 'dev-existing' });
  const page = await (await verify(pinned.json.user_code)).text();
  assert.match(page, /name="replace" value="yes"/);
  assert.match(page, /이미 내 계정에 등록되어 있습니다/);
  const noConfirm = await approve(pinned.json.user_code);
  assert.equal(noConfirm.status, 400);
  assert.match(await noConfirm.text(), /교체 승인 필요/);
  assert.equal(relay.store.getDeviceCode(pinned.json.device_code).approved, 0);
  const stillPending = await poll({ device_code: pinned.json.device_code, device_id: 'dev-existing', name: 'Replace PC', platform: 'linux/x64' });
  assert.equal(stillPending.status, 400);
  assert.equal(stillPending.json.error, 'authorization_pending');
  assert.equal(relay.store.getDeviceByToken(oldToken)?.device_id, 'dev-existing', 'old token still works');

  // A legacy/unpinned pairing approval cannot be redirected at poll time to overwrite an existing device.
  const legacy = await start({ client_name: 'Legacy PC' });
  assert.equal((await approve(legacy.json.user_code)).status, 200);
  const hijack = await poll({ device_code: legacy.json.device_code, device_id: 'dev-existing', name: 'Legacy PC', platform: 'linux/x64' });
  assert.equal(hijack.status, 409);
  assert.equal(hijack.json.error, 'replacement_required');
  assert.equal(relay.store.getDeviceByToken(oldToken)?.device_id, 'dev-existing', 'old token survives the overwrite attempt');
  assert.equal(relay.store.getDevice('dev-existing')?.name, 'Old PC');
});

test('BRC-02: explicit replacement approval succeeds and rotates the device token', async () => {
  const oldToken = relay.store.getDevice('dev-existing') ? relay.store.issueDeviceToken('dev-existing', adminUser.id, 'Old PC', 'win32') : relay.store.issueDeviceToken('dev-existing', adminUser.id, 'Old PC', 'win32');
  const s = await start({ client_name: 'Replacement PC', device_id: 'dev-existing' });
  assert.equal((await approve(s.json.user_code, { replace: 'yes' })).status, 200);
  const approvedRow = relay.store.getDeviceCode(s.json.device_code);
  assert.equal(approvedRow.approved, 1);
  assert.equal(approvedRow.replace_approved, 1);
  const p = await poll({ device_code: s.json.device_code, device_id: 'dev-existing', name: 'Replacement PC', platform: 'win32/x64' });
  assert.equal(p.status, 200);
  assert.equal(p.json.device_id, 'dev-existing');
  assert.equal(relay.store.getDeviceByToken(oldToken), undefined, 'old device token is invalidated');
  assert.equal(relay.store.getDeviceByToken(p.json.device_token)?.name, 'Replacement PC');
  assert.equal(relay.store.getDevice('dev-existing')?.user_id, adminUser.id);
});

test('BRC-02: another account\'s device id cannot be approved or overwritten', async () => {
  const other = relay.store.createUser('other-owner', 'pw2');
  const otherToken = relay.store.issueDeviceToken('dev-other-user', other.id, 'Other PC', 'linux');
  const s = await start({ client_name: 'Intruder PC', device_id: 'dev-other-user' });
  const page = await (await verify(s.json.user_code)).text();
  assert.match(page, /다른 계정에 이미 등록되어 있어/);
  assert.doesNotMatch(page, /name="decision" value="allow"/);
  const blocked = await approve(s.json.user_code, { replace: 'yes' });
  assert.equal(blocked.status, 403);
  const p = await poll({ device_code: s.json.device_code, device_id: 'dev-other-user', name: 'Intruder PC', platform: 'linux' });
  assert.equal(p.status, 400);
  assert.equal(p.json.error, 'authorization_pending');
  assert.equal(relay.store.getDeviceByToken(otherToken)?.user_id, other.id, 'other account token is untouched');
  assert.equal(relay.store.getDevice('dev-other-user')?.name, 'Other PC');
  // Store-level guard is just as strict.
  assert.equal(relay.store.approveDeviceCode(s.json.device_code, adminUser.id, 'dev-other-user', true), false);
});

test('BRC-02: malformed device ids are refused at pairing start', async () => {
  const bad = await start({ client_name: 'Bad', device_id: { nested: true } });
  assert.equal(bad.status, 400);
  const long = await start({ client_name: 'Bad', device_id: 'x'.repeat(300) });
  assert.equal(long.status, 400);
});
