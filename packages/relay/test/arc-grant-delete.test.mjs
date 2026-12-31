import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createHash } from 'node:crypto';
import { once } from 'node:events';
import { SqliteStore } from '../dist/store/sqlite.js';
import { createArcWebAuthority } from '../dist/arc-web.js';
import { setClientServiceAccess } from '../dist/auth/client-service-access.js';

const publicBase = 'https://standalone.example.test';
const csrfOf = (html) => html.match(/name="csrf" value="([^"]+)"/)?.[1];
const rowFor = (html, id) => html.split('<tr>').find((row) => row.startsWith('<td') && row.includes('>'+id+'<'));

test('ARC revoked OAuth grant deletion stays inside the owner, ARC resource and operator boundary', async () => {
  const arc = new SqliteStore(':memory:');
  const admin = arc.createUser('admin', 'admin-password');
  const member = arc.createUser('member', 'member-password');
  const other = arc.createUser('other', 'other-password');
  const web = createArcWebAuthority(arc, publicBase, 'standalone-arc-grant-delete-test-secret');
  const server = web.app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const call = async (method, path, { body, cookie = '', headers = {} } = {}) => {
    const r = await fetch(base + path, { method, redirect: 'manual', headers: { ...(body ? { 'content-type': 'application/x-www-form-urlencoded', origin: publicBase } : {}), ...(cookie ? { cookie } : {}), ...headers }, ...(body ? { body: new URLSearchParams(body) } : {}) });
    return { status: r.status, headers: r.headers, text: await r.text() };
  };
  const get = (path, cookie = '') => call('GET', path, { cookie });
  const post = (path, body, cookie = '', headers = {}) => call('POST', path, { body, cookie, headers });
  try {
    const login = async (username, password, returnTo) => {
      const r = await post('/arc/auth/login', { username, password, returnTo });
      assert.equal(r.status, 302);
      return r.headers.get('set-cookie').split(';')[0];
    };
    const adminCookie = await login('admin', 'admin-password', '/arc/admin/clients');
    const memberCookie = await login('member', 'member-password', '/arc/auth/connections');
    const otherCookie = await login('other', 'other-password', '/arc/manage');
    const resource = publicBase + '/arc/mcp', brcResource = publicBase + '/mcp';
    const add = (id, name) => arc.insertClient({ client_id: id, client_secret: null, metadata: JSON.stringify({ client_name: name, redirect_uris: ['https://client.example/cb'] }), created_at: Date.now() }, true);
    const grantRow = (user, client, res = resource) => arc.db.prepare('SELECT revoked FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(user, client, res);

    add('a-active', 'Member Active'); arc.recordOAuthConnection(member.id, 'a-active', resource);
    add('a-revoked', 'Member Revoked'); arc.recordOAuthConnection(member.id, 'a-revoked', resource); arc.revokeOAuthGrant(member.id, 'a-revoked', resource);
    add('a-revoked2', 'Member Revoked 2'); arc.recordOAuthConnection(member.id, 'a-revoked2', resource); arc.revokeOAuthGrant(member.id, 'a-revoked2', resource);
    add('a-disabled', 'Member Disabled'); arc.recordOAuthConnection(member.id, 'a-disabled', resource); arc.setOAuthClientDisabled('a-disabled', true);
    add('b-revoked', 'Admin Revoked'); arc.recordOAuthConnection(admin.id, 'b-revoked', resource); arc.revokeOAuthGrant(admin.id, 'b-revoked', resource);
    add('b-revoked2', 'Admin Revoked 2'); arc.recordOAuthConnection(admin.id, 'b-revoked2', resource); arc.revokeOAuthGrant(admin.id, 'b-revoked2', resource);
    add('b-active', 'Admin Active'); arc.recordOAuthConnection(admin.id, 'b-active', resource);
    add('c-brc-revoked', 'BRC Resource'); arc.recordOAuthConnection(member.id, 'c-brc-revoked', brcResource); arc.revokeOAuthGrant(member.id, 'c-brc-revoked', brcResource);
    setClientServiceAccess(arc.db, 'a-revoked', 'arc', 'read', []);
    const activeToken = 'arc_at_' + randomBytes(32).toString('base64url');
    arc.db.prepare("INSERT INTO tokens(token_hash,kind,client_id,user_id,scopes,resource,expires_at,created_at,revoked) VALUES(?,'access',?,?,'mcp:tools',?,?,?,0)").run(createHash('sha256').update(activeToken).digest('hex'), 'a-active', member.id, resource, Date.now() + 3600000, Date.now());

    // User page markup.
    let page = await get('/arc/auth/connections', memberCookie);
    assert.equal(page.status, 200);
    assert.match(rowFor(page.text, 'a-revoked'), /action="\/arc\/auth\/connections\/delete"/);
    assert.match(rowFor(page.text, 'a-revoked'), /data-confirm="해제된 OAuth 연결 기록을 삭제하시겠습니까\?"/);
    assert.match(rowFor(page.text, 'a-revoked'), />기록 삭제<\/button>/);
    assert.match(rowFor(page.text, 'a-revoked'), /name="csrf" value="[^"]+"/);
    assert.doesNotMatch(rowFor(page.text, 'a-revoked'), /\/arc\/auth\/connections\/disconnect/);
    assert.match(rowFor(page.text, 'a-active'), /action="\/arc\/auth\/connections\/disconnect"/);
    assert.match(rowFor(page.text, 'a-disabled'), /<td>—<\/td><\/tr>/);
    assert.match(page.text, /action="\/arc\/auth\/connections\/delete"[^>]*>/);
    assert.match(page.text, />해제 기록 전체 삭제<\/button>/);
    assert.match(page.text, /data-confirm="해제된 OAuth 연결 기록을 모두 삭제하시겠습니까\?"/);
    assert.doesNotMatch(page.text, /href="[^"]*\/delete/);
    assert.equal(rowFor(page.text, 'c-brc-revoked'), undefined);
    const csrf = csrfOf(page.text);

    // Admin page markup.
    page = await get('/arc/admin/clients', adminCookie);
    assert.equal(page.status, 200);
    assert.match(rowFor(page.text, 'b-revoked'), /action="\/arc\/admin\/clients\/grants\/delete"/);
    assert.match(rowFor(page.text, 'b-revoked'), />기록 삭제<\/button>/);
    assert.match(rowFor(page.text, 'b-revoked'), /name="user_id" value="[^"]+"/);
    assert.match(page.text, /action="\/arc\/admin\/clients\/grants\/delete"[^>]*>/);
    assert.match(page.text, />해제 기록 전체 삭제<\/button>/);
    const adminCsrf = csrfOf(page.text);

    // Guards: login, CSRF, origin, operator-only and ownership.
    let r = await post('/arc/auth/connections/delete', { csrf, client_id: 'a-revoked', resource });
    assert.equal(r.status, 302); assert.match(r.headers.get('location') ?? '', /^\/arc\/auth\/login\?returnTo=/);
    assert.equal((await post('/arc/auth/connections/delete', { client_id: 'a-revoked', resource }, memberCookie)).status, 403);
    assert.equal((await post('/arc/auth/connections/delete', { csrf: 'invalid', client_id: 'a-revoked', resource }, memberCookie)).status, 403);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'a-revoked', resource }, memberCookie, { origin: 'https://evil.example' })).status, 403);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'a-revoked', resource }, memberCookie, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await post('/arc/admin/clients/grants/delete', { csrf, user_id: member.id, client_id: 'a-revoked', resource }, memberCookie)).status, 403);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'b-revoked', resource }, memberCookie)).status, 404);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'a-revoked', resource, user_id: admin.id }, memberCookie)).status, 400);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'c-brc-revoked', resource: brcResource }, memberCookie)).status, 400);

    // Active, disabled and missing rows are refused and remain.
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'a-active', resource }, memberCookie)).status, 404);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'a-disabled', resource }, memberCookie)).status, 404);
    assert.equal((await post('/arc/auth/connections/delete', { csrf, client_id: 'missing', resource }, memberCookie)).status, 404);
    assert.ok(grantRow(member.id, 'a-active'));
    assert.ok(grantRow(member.id, 'a-disabled'));

    // Owner deletes one revoked record; policy, client and active token stay.
    r = await post('/arc/auth/connections/delete', { csrf, client_id: 'a-revoked', resource }, memberCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/arc/auth/connections');
    assert.equal(grantRow(member.id, 'a-revoked'), undefined);
    assert.equal(arc.db.prepare("SELECT mode FROM security_service_access WHERE client_id='a-revoked' AND service='arc'").get().mode, 'read');
    assert.ok(arc.getClient('a-revoked'));
    assert.ok(arc.db.prepare('SELECT 1 FROM tokens WHERE token_hash=? AND revoked=0').get(createHash('sha256').update(activeToken).digest('hex')));
    assert.ok(Number(arc.db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE event='oauth_grant_record_deleted' AND ok=1").get().n) >= 1);

    // Member bulk delete clears own revoked ARC grants only; admin's and other-resource rows remain.
    r = await post('/arc/auth/connections/delete', { csrf, all: 'yes', client_id: 'a-revoked2' }, memberCookie);
    assert.equal(r.status, 400);
    r = await post('/arc/auth/connections/delete', { csrf, all: 'yes' }, memberCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/arc/auth/connections');
    assert.equal(grantRow(member.id, 'a-revoked2'), undefined);
    assert.ok(grantRow(admin.id, 'b-revoked'));
    assert.ok(grantRow(member.id, 'c-brc-revoked', brcResource));
    assert.ok(grantRow(member.id, 'a-active'));
    assert.equal((await post('/arc/auth/connections/delete', { csrf, all: 'yes' }, memberCookie)).status, 404);

    // Operator deletes a named user's revoked grant, then bulk-deletes only ARC revoked history.
    r = await post('/arc/admin/clients/grants/delete', { csrf: adminCsrf, user_id: admin.id, client_id: 'b-revoked', resource }, adminCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/arc/admin/clients');
    assert.equal(grantRow(admin.id, 'b-revoked'), undefined);
    assert.equal((await post('/arc/admin/clients/grants/delete', { csrf: adminCsrf, user_id: admin.id, client_id: 'b-active', resource }, adminCookie)).status, 404);
    assert.equal((await post('/arc/admin/clients/grants/delete', { csrf: adminCsrf, user_id: admin.id, client_id: 'b-revoked2', resource: brcResource }, adminCookie)).status, 400);
    r = await post('/arc/admin/clients/grants/delete', { csrf: adminCsrf, all: 'yes' }, adminCookie);
    assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/arc/admin/clients');
    assert.equal(grantRow(admin.id, 'b-revoked2'), undefined);
    assert.ok(grantRow(admin.id, 'b-active'));
    assert.ok(grantRow(member.id, 'c-brc-revoked', brcResource));
    assert.ok(grantRow(member.id, 'a-active'));
    assert.ok(grantRow(member.id, 'a-disabled'));
    assert.equal((await post('/arc/admin/clients/grants/delete', { csrf: adminCsrf, all: 'yes' }, adminCookie)).status, 404);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    arc.close();
  }
});
