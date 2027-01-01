/**
 * ARC standalone web UI: shares the BRC visual language (theme CSS, shell,
 * sidebar, topbar, account menu) while keeping every route and label inside
 * the independent /arc authority. No BRC paths or branding appear here.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { createRequire } from 'node:module';
import { CSS } from './theme.js';
import { esc, uiMessage, type PageKind } from './html.js';
import { connectionAccessCell, connectionAccessKey, connectionAccessNotice, type ConnectionAccessOptions } from './connection-access.js';
import { formatKst } from './time.js';
import { IDLE_OPTIONS, type Sessions } from '../auth/sessions.js';
import type { EventFilter, SecurityEvent } from '../auth/security.js';
import { labelEvent } from '../auth/security-event-labels.js';
import type { SqliteStore } from '../store/sqlite.js';

type KeyRow = ReturnType<SqliteStore['managedApiKeys']>[number];
type GrantRow = ReturnType<SqliteStore['oauthGrants']>[number];

const require = createRequire(import.meta.url);
const QRCode = require('../vendor/qrcode/index.cjs') as new (version: number, level: number) => {
  addData(s: string): void;
  make(): void;
  getModuleCount(): number;
  isDark(r: number, c: number): boolean;
};
const ISSUER = 'Android Remote Control (ARC)';

export function arcAuthenticatorUri(seed: string, account: string): string {
  if (!/^[A-Z2-7]{32}$/.test(seed)) throw Error('Invalid TOTP seed');
  const label = encodeURIComponent(ISSUER) + ':' + encodeURIComponent(account.slice(0, 80));
  return 'otpauth://totp/' + label + '?secret=' + seed + '&issuer=' + encodeURIComponent(ISSUER) + '&algorithm=SHA1&digits=6&period=30';
}

export function arcAuthenticatorQr(seed: string, account: string): string {
  const qr = new QRCode(-1, 0);
  qr.addData(arcAuthenticatorUri(seed, account));
  qr.make();
  const n = qr.getModuleCount(), size = n + 8;
  let path = '';
  for (let row = 0; row < n; row++) for (let col = 0; col < n; col++) if (qr.isDark(row, col)) path += 'M' + (col + 4) + ' ' + (row + 4) + 'h1v1h-1z';
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + size + ' ' + size + '" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h' + size + 'v' + size + 'H0z"/><path fill="#000" d="' + path + '"/></svg>';
  return 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64');
}

export type ArcWorkspaceContext = { username: string; path: string; operator: boolean; publicOrigin: string; brcAdminOrigin: string; privateOrigin?: string };
export const arcWorkspace = new AsyncLocalStorage<ArcWorkspaceContext>();

const ICONS = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  devices: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  keys: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9 2 2-2 2-2-2-2 2 2 2-3 3"/>',
  oauth: '<path d="M12 3 4 7v5c0 5 3.4 8.5 8 9 4.6-.5 8-4 8-9V7l-8-4Z"/><path d="m9 12 2 2 4-4"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
  clients: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M9 4v16"/>',
  shield: '<path d="M12 3 4 7v5c0 5 3.4 8.5 8 9 4.6-.5 8-4 8-9V7l-8-4Z"/><path d="M12 8v4M12 16h.01"/>',
} as const;
type IconName = keyof typeof ICONS;
const svg = (n: IconName) => `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${ICONS[n]}</svg>`;

const ARC_NAV: { heading: string; items: { href: string; label: string; icon: IconName; titles: string[] }[] }[] = [
  { heading: '기기', items: [
    { href: '/arc/manage', label: '내 Android 기기', icon: 'devices', titles: ['ARC · 내 Android 기기', 'Android 기기 등록', '기기 삭제', '내 Android 기기'] },
  ] },
  { heading: '접근 관리', items: [
    { href: '/arc/auth/apikeys', label: 'API 키', icon: 'keys', titles: ['ARC API 키', 'API 키'] },
    { href: '/arc/auth/connections', label: 'OAuth 연결 관리', icon: 'oauth', titles: ['OAuth 연결 관리'] },
    { href: '/arc/auth/security/personal', label: '보안', icon: 'oauth', titles: ['내 보안', '인증 앱 설정', '복구 코드 저장'] },
  ] },
];

const ARC_ADMIN_NAV: { heading: string; items: { href: string; label: string; icon: IconName; titles: string[] }[] }[] = [
  { heading: '운영', items: [
    { href: '/arc/admin', label: '대시보드', icon: 'overview', titles: ['대시보드'] },
    { href: '/arc/admin/accounts', label: '사용자 계정', icon: 'users', titles: ['사용자 계정'] },
    { href: '/arc/admin/devices', label: 'ARC 기기 관리', icon: 'devices', titles: ['ARC 기기 관리', 'ARC 기기 등록 해제'] },
  ] },
  { heading: '접근 관리', items: [
    { href: '/arc/admin/clients', label: 'OAuth 클라이언트', icon: 'clients', titles: ['OAuth 클라이언트 관리'] },
    { href: '/arc/admin/apikeys', label: '전체 API 키', icon: 'keys', titles: ['전체 API 키 관리', 'API 키 기록 삭제'] },
    { href: '/arc/admin/security', label: '서버 보안', icon: 'shield', titles: ['서버 보안 관리', 'OAuth 클라이언트 접근 권한'] },
  ] },
];

const activePath = (href: string, path: string | undefined): boolean => {
  if (!path) return false;
  if (href === '/arc/auth/security/personal') return path.startsWith('/arc/auth/security/personal') || path.startsWith('/arc/auth/sessions');
  if (href === '/arc/admin') return path === '/arc/admin';
  return path === href || path.startsWith(href + '/');
};

/** 'auth' = centred card; 'narrow'/'wide' = full shell with sidebar, topbar and account menu. */
export function arcLayout(title: string, body: string, kind: PageKind = 'narrow', _lang: 'en' | 'ko' = 'ko'): string {
  const ctx = arcWorkspace.getStore();
  const head = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>${esc(title)} · ARC 릴레이</title><style>${CSS}</style></head><body><a class="skip" href="#main">본문으로 이동</a>`;
  if (kind === 'auth') {
    return `${head}<main class="auth" id="main"><div class="auth-card"><div class="brand">Android Remote Control (ARC)</div>${body}</div></main><script src="/arc/assets/ui.js" defer></script></body></html>`;
  }
  const operatorMode = !!ctx?.operator && (ctx.path === '/arc/admin' || ctx.path.startsWith('/arc/admin/'));
  const navDefs = operatorMode ? ARC_ADMIN_NAV : ARC_NAV;
  const menu = navDefs.map((g) => `<div class="nav-head">${g.heading}</div>` + g.items.map((i) => {
    const on = ctx?.path ? activePath(i.href, ctx.path) : i.titles.includes(title);
    return `<a class="nav-link${on ? ' active' : ''}" href="${i.href}"${on ? ' aria-current="page"' : ''}>${svg(i.icon)}${esc(i.label)}</a>`;
  }).join('')).join('');
  const sidebar = `<aside class="sidebar"><div class="logo"><span class="logo-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4" width="8" height="8" rx="2"/><rect x="13" y="4" width="7.5" height="7.5" rx="2"/><rect x="3.5" y="13" width="8" height="7.5" rx="2"/><path d="m14 17 2 2 4-5"/></svg></span><div><strong>Android Remote Control (ARC)</strong><small>${operatorMode ? '관리자 콘솔' : 'ARC 릴레이'}</small></div></div><nav class="nav" aria-label="${operatorMode ? '관리자 콘솔 메뉴' : 'ARC 메뉴'}">${menu}</nav></aside>`;
  const username = ctx?.username ?? '';
  const account = username
    ? `<details class="account-menu"><summary class="btn secondary">${esc(username)}${operatorMode ? ' <span class="pill ok">관리자</span>' : ''}</summary><div class="account-popover">${ctx?.operator ? (operatorMode ? '<a href="'+esc((ctx.privateOrigin?ctx.publicOrigin:'')+'/arc/manage')+'">사용자 작업 공간</a>' : '<a href="'+esc((ctx.privateOrigin??'')+'/arc/admin')+'">관리자 콘솔</a>') : ''}<a href="/arc/auth/logout">로그아웃</a></div></details>`
    : '<a class="btn secondary" href="/arc/auth/logout">로그아웃</a>';
  const publicOrigin = ctx?.publicOrigin ?? '';
  const brcAdminOrigin = ctx?.brcAdminOrigin || publicOrigin;
  const brcHref = operatorMode ? (brcAdminOrigin || publicOrigin) + '/admin' : publicOrigin + '/brc';
  const arcHref = operatorMode ? '/arc/admin' : '/arc/manage';
  const topNav = `<a class="btn secondary" href="${esc(brcHref)}">BRC</a><a class="btn secondary" href="${esc(arcHref)}">ARC</a>`;
  return `${head}<div class="shell" data-workspace="${operatorMode ? 'operator' : 'user'}">${sidebar}<div class="main"><header class="topbar"><div class="crumb">${operatorMode ? '관리자 콘솔' : 'ARC 릴레이'} / <strong>${esc(title)}</strong></div><div class="top-right">${topNav}${account}</div></header><main class="content ${kind}" id="main"><p class="err" role="status" data-session-warning hidden></p>${body}</main></div></div><script src="/arc/assets/ui.js" defer></script></body></html>`;
}

export const hidden = (name: string, value: string) => '<input type="hidden" name="' + esc(name) + '" value="' + esc(value) + '">';
export const form = (path: string, body: string) => '<form method="post" action="' + path + '">' + body + '</form>';
const error = (text: string) => '<p class="err" role="alert">' + esc(text) + '</p>';

export function arcLoginPage(returnTo: string, mfa: boolean, message = ''): string {
  return arcLayout('로그인', '<h1>ARC 로그인</h1><p class="muted">Android 기기 원격 제어 계정으로 로그인하세요.</p>' + (message ? error(message) : '') +
    form('/arc/auth/login', hidden('returnTo', returnTo) +
      '<label for="login-user">사용자 이름</label><input id="login-user" name="username" autocomplete="username" required autofocus>' +
      '<label for="login-pass">비밀번호</label><input id="login-pass" name="password" type="password" autocomplete="current-password" required>' +
      (mfa ? '<label for="login-factor">인증번호 또는 복구 코드 (이중 인증 설정 계정)</label><input id="login-factor" name="factor" autocomplete="one-time-code" maxlength="32">' : '') +
      '<div class="row auth-actions"><button class="primary" type="submit">로그인</button></div>'), 'auth');
}

export function arcConsentPage(pending: string, csrf: string, client: string, redirectUri: string, scopes: string[]): string {
  const features = scopes.length ? scopes.map((s) => s === 'mcp:tools' ? '<li>허용된 Android 기기의 도구 사용 (접근 정책에 따라 제한됨)</li>' : '<li>' + esc(s) + '</li>').join('') : '<li>허용된 Android 기기의 도구 사용</li>';
  return arcLayout('연결 승인', `<h1>연결 승인: ${esc(client)}</h1>
<p><strong>${esc(client)}</strong>에서 이 ARC 릴레이를 통해 등록된 Android 기기를 제어하려고 합니다.</p>
<p>승인 후 돌아갈 주소: <code>${esc(redirectUri)}</code></p><h2>허용되는 기능</h2><ul>${features}</ul>
<p>신뢰하는 애플리케이션의 요청만 승인하세요. 실제 허용 기기와 접근 범위는 ARC의 접근 정책에 따릅니다.</p>` +
    form('/arc/auth/consent', hidden('pending', pending) + hidden('csrf', csrf) +
      '<div class="row"><button class="secondary" name="decision" value="deny">거부</button><button class="primary" name="decision" value="allow">승인</button></div>'), 'auth');
}

export function arcLogoutPage(): string {
  return arcLayout('로그아웃', '<h1>로그아웃</h1><p>현재 브라우저의 로그인 세션을 종료합니다. MCP 연결과 등록 기기는 유지됩니다.</p>' +
    form('/arc/auth/logout', '<div class="row"><button class="primary" type="submit">로그아웃</button><a class="btn secondary" href="/arc/manage">취소</a></div>'), 'auth');
}

export const arcTable = (headers: string[], rows: string[]) => '<div class="panel table-wrap admin-table"><table><thead><tr>' + headers.map((h) => '<th>' + h + '</th>').join('') + '</tr></thead><tbody>' + (rows.join('') || '<tr><td colspan="' + headers.length + '">등록 정보가 없습니다.</td></tr>') + '</tbody></table></div>';

const badge = (state: string, active = false) => '<span class="pill ' + (active ? 'ok' : 'muted') + '">' + esc(state) + '</span>';

export function arcApiKeysPage(rows: KeyRow[], publicOrigin: string, csrf: string, created?: { name: string; raw: string }): string {
  const endpoint = publicOrigin.replace(/\/$/, '') + '/arc/mcp';
  const list = rows.filter((k) => k.service === 'arc');
  const banner = created ? '<div class="panel" role="status"><h2>API 키 생성: ' + esc(created.name) + '</h2><p>지금 복사하세요. 다시 표시되지 않습니다.</p><label for="new-key">API 키</label><input id="new-key" readonly value="' + esc(created.raw) + '" class="mono" autocomplete="off" spellcheck="false"><div class="row"><button type="button" class="secondary" data-copy="new-key">API 키 복사</button></div><p>MCP 주소: <code>' + esc(endpoint) + '</code></p><p><code>Authorization: Bearer &lt;API_KEY&gt;</code></p></div>' : '';
  const create = '<div class="panel"><form method="post" action="/arc/auth/apikeys">' + hidden('csrf', csrf) + hidden('action', 'create') +
    '<label for="key-name">이름</label><input id="key-name" name="name" maxlength="80" required>' +
    '<label for="key-days">유효 기간</label><select id="key-days" name="days"><option value="30">30일</option><option value="90" selected>90일</option><option value="365">365일</option><option value="0">무기한(교체 권장)</option></select>' +
    '<div class="row"><button class="primary" type="submit">키 생성</button></div></form></div>';
  const headers = ['이름', '키 식별자', '생성', '최근 사용', '만료', '상태', '관리'];
  const tableRows = list.map((k) => {
    const state = k.revoked ? '폐기' : k.expires_at !== null && k.expires_at <= Date.now() ? '만료' : '활성';
    const del = '/arc/auth/apikeys/delete?' + new URLSearchParams({ service: 'arc', prefix: k.prefix }).toString();
    const manage = k.revoked
      ? '<a class="btn secondary danger" href="' + esc(del) + '">기록 삭제</a>'
      : '<form method="post" action="/arc/auth/apikeys" data-confirm="이 API 키를 폐기하시겠습니까?">' + hidden('csrf', csrf) + hidden('action', 'revoke') + hidden('prefix', k.prefix) + '<button class="secondary danger" type="submit">폐기</button></form>';
    return '<tr><td>' + esc(k.name) + '</td><td><code>' + esc(k.prefix) + '…</code></td><td>' + esc(formatKst(k.created_at)) + '</td><td>' + esc(formatKst(k.last_used)) + '</td><td>' + esc(k.expires_at === null ? '무기한(교체 권장)' : formatKst(k.expires_at)) + '</td><td>' + badge(state, state === '활성') + '</td><td>' + manage + '</td></tr>';
  });
  const clearHistory = list.some((k) => k.revoked) ? '<div class="section-head"><a class="btn secondary danger" href="/arc/auth/apikeys/delete?all=yes">폐기 기록 전체 삭제</a></div>' : '';
  return arcLayout('ARC API 키', '<div class="section-head"><div><h1>ARC API 키</h1><p>OAuth 없이 ARC MCP에 연결합니다. 키는 비밀번호처럼 보호하세요.</p></div></div>' + banner +
    '<div class="panel"><p class="muted" style="margin-top:0">MCP 주소</p><p><code>' + esc(endpoint) + '</code></p><p><code>Authorization: Bearer &lt;API_KEY&gt;</code></p></div>' + create +
    '<section class="section credential-table">' + clearHistory + arcTable(headers, tableRows) + '</section>', 'wide');
}

export function arcConnectionsPage(rows: GrantRow[], publicOrigin: string, csrf: string, access?: ConnectionAccessOptions): string {
  const target = publicOrigin.replace(/\/$/, '') + '/arc/mcp';
  const list = rows.filter((g) => g.resource === target);
  const headers = ['클라이언트', '상태', '최초 연결', '최근 인증·갱신', '최근 사용', '액세스 만료', '권한', ...(access ? ['접근 권한'] : []), '관리'];
  const tableRows = list.map((g) => {
    let name = g.client_id;
    try { name = JSON.parse(g.metadata).client_name || name; } catch { /* keep client id */ }
    const state = g.disabled ? '비활성화' : g.revoked ? '연결 해제' : g.active ? '활성' : g.expired ? '만료' : '유효 권한 없음';
    const fields = hidden('csrf', csrf) + hidden('client_id', g.client_id) + hidden('resource', g.resource);
    const manage = g.revoked && !g.disabled
      ? '<form method="post" action="/arc/auth/connections/delete" data-confirm="해제된 OAuth 연결 기록을 삭제하시겠습니까?">' + fields + '<button class="secondary danger" type="submit">기록 삭제</button></form>'
      : !g.revoked && !g.disabled
        ? '<form method="post" action="/arc/auth/connections/disconnect" data-confirm="이 인증 정보를 철회하시겠습니까?">' + fields + '<button class="secondary danger" type="submit">연결 해제</button></form>'
        : '—';
    const accessCell = access ? '<td>' + connectionAccessCell(access.action, access.csrf, access.views.get(connectionAccessKey(g.client_id, g.resource))) + '</td>' : '';
    return '<tr><td>' + esc(name) + '<br><small class="muted">' + esc(g.client_id) + '</small></td><td>' + badge(state, state === '활성') + '</td><td>' + esc(formatKst(g.first_connected)) + '</td><td>' + esc(formatKst(g.last_authenticated)) + '</td><td>' + esc(formatKst(g.last_used)) + '</td><td>' + esc(formatKst(g.access_expires)) + '</td><td>' + esc(g.scopes || '—') + '</td>' + accessCell + '<td>' + manage + '</td></tr>';
  });
  const clearHistory = list.some((g) => g.revoked && !g.disabled)
    ? '<div class="section-head"><form method="post" action="/arc/auth/connections/delete" data-confirm="해제된 OAuth 연결 기록을 모두 삭제하시겠습니까?">' + hidden('csrf', csrf) + hidden('all', 'yes') + '<button class="secondary danger" type="submit">해제 기록 전체 삭제</button></form></div>'
    : '';
  return arcLayout('OAuth 연결 관리', '<div class="section-head"><div><h1>OAuth 연결 관리</h1><p>사용자별 OAuth 연결 상태입니다. 활성은 유효한 접근 또는 갱신 권한이 있다는 뜻이며 실시간 접속 상태가 아닙니다. 일시는 한국 표준시(KST)입니다.</p></div></div>' + connectionAccessNotice(access?.notice) +
    '<section class="section credential-table">' + clearHistory + arcTable(headers, tableRows) + '</section>', 'wide');
}

const passwordField = (id: string) => '<label for="' + id + '">현재 비밀번호</label><input id="' + id + '" name="password" type="password" autocomplete="current-password" required>';
const factorField = (id: string) => '<label for="' + id + '">새 인증번호 또는 사용하지 않은 복구 코드</label><input id="' + id + '" name="factor" autocomplete="one-time-code" maxlength="32" required>';
const select = (name: string, value: string, options: [string, string][]) => '<select name="' + esc(name) + '" aria-label="' + esc(({ review: '보안 이벤트 분류', status: '결과', period: '기간', mode: '접근 수준' } as Record<string, string>)[name] ?? name) + '">' + options.map(([key, label]) => '<option value="' + esc(key) + '"' + (key === value ? ' selected' : '') + '>' + esc(label) + '</option>').join('') + '</select>';

const personalRoot = '/arc/auth/security/personal';
const eventUrl = (f: EventFilter, page: number): string => personalRoot + '?' + new URLSearchParams({ q: f.q, status: f.status, review: f.review, period: f.period, page: String(page) });

export function arcPersonalSecurityPage(o: { enabled: boolean; remaining: number; failures: number; events: SecurityEvent[]; csrf: string; notice: string; filter: EventFilter; sessionHtml: string }): string {
  const states: Record<string, string> = { unreviewed: '미확인', check: '보안 점검', suspicious: '의심 접근' };
  const rows = o.events.slice(0, 50).map((e) => '<tr><td>' + esc(formatKst(e.ts)) + '</td><td title="' + esc(labelEvent(e.event)) + '">' + esc(labelEvent(e.event)) + '</td><td>' + esc(e.ip) + '</td><td class="' + (e.ok ? 'ok' : 'err') + '">' + (e.ok ? '성공' : '차단 / 실패') + '</td><td>' + esc(e.ok ? '정상' : (states[e.review] ?? '미확인')) + '</td></tr>').join('');
  const nav = '<div class="row">' + (o.filter.page > 1 ? '<a class="btn secondary" href="' + esc(eventUrl(o.filter, o.filter.page - 1)) + '">이전</a>' : '') + '<span>' + o.filter.page + ' 페이지</span>' + (o.events.length > 50 && o.filter.page < 40 ? '<a class="btn secondary" href="' + esc(eventUrl(o.filter, o.filter.page + 1)) + '">다음</a>' : '') + '</div>';
  const mfa = o.enabled
    ? '<p class="ok">활성화됨 · 남은 복구 코드 ' + o.remaining + '개</p><details><summary>복구 코드 재발급</summary><p>기존 복구 코드는 모두 무효화됩니다.</p><form method="post" action="' + personalRoot + '/mfa-change">' + hidden('csrf', o.csrf) + hidden('action', 'regenerate') + passwordField('regen-password') + factorField('regen-factor') + '<div class="row"><button class="primary" type="submit">복구 코드 재발급</button></div></form></details>' +
      '<details><summary>이중 인증 비활성화</summary><p class="err">비활성화하면 로그인이 비밀번호만으로 가능해집니다.</p><form method="post" action="' + personalRoot + '/mfa-change">' + hidden('csrf', o.csrf) + hidden('action', 'disable') + passwordField('disable-password') + factorField('disable-factor') + '<label><input type="checkbox" name="confirm_disable" value="yes" required> 이중 인증을 해제합니다.</label><div class="row"><button class="danger" type="submit">이중 인증 비활성화</button></div></form></details>'
    : '<p>비활성화됨 · 인증 앱을 등록해 로그인을 보호하세요.</p><form method="post" action="' + personalRoot + '/enroll">' + hidden('csrf', o.csrf) + passwordField('mfa-password') + '<div class="row"><button class="primary" type="submit">인증 앱 설정</button></div></form>';
  const filters = '<form method="get" action="' + personalRoot + '"><label for="security-search">이벤트 또는 IP 검색</label><input id="security-search" name="q" value="' + esc(o.filter.q) + '" maxlength="100" placeholder="이벤트 이름, IP 주소"><div style="display:flex;gap:12px;flex-wrap:wrap"><label>결과 ' + select('status', o.filter.status, [['all', '전체'], ['failed', '차단 / 실패'], ['success', '성공']]) + '</label><label>분류 ' + select('review', o.filter.review, [['all', '전체'], ['unreviewed', '미확인'], ['check', '보안 점검'], ['suspicious', '의심 접근']]) + '</label><label>기간 ' + select('period', o.filter.period, [['all', '전체'], ['24h', '최근 24시간'], ['7d', '최근 7일']]) + '</label></div><div class="row"><button class="primary" type="submit">검색</button><a class="btn secondary" href="' + personalRoot + '">초기화</a></div></form>';
  return arcLayout('내 보안', '<h1>내 보안</h1>' + (o.notice ? '<p role="status">' + esc(o.notice) + '</p>' : '') +
    '<div class="panel"><h2>이중 인증</h2>' + mfa + '</div>' + o.sessionHtml +
    '<div class="panel" id="security-events"><h2>보안 이벤트</h2><p data-security-failures class="' + (o.failures ? 'err' : 'ok') + '">최근 24시간 확인이 필요한 차단 / 실패 기록 ' + o.failures + '건</p><p>차단 기록만으로 공격 여부를 확정할 수 없습니다.</p>' + filters +
    '<div class="table-wrap"><table><thead><tr><th>시간 (KST)</th><th>이벤트</th><th>IP</th><th>결과</th><th>분류</th></tr></thead><tbody>' + (rows || '<tr><td colspan="5">검색 결과가 없습니다.</td></tr>') + '</tbody></table></div><div data-event-nav>' + nav + '</div></div>', 'wide');
}

export function arcEnrollPage(seed: string, csrf: string, notice = '', account = ''): string {
  const qr = arcAuthenticatorQr(seed, account);
  return arcLayout('인증 앱 설정', '<h1>인증 앱 설정</h1><p>인증 앱에서 QR 코드를 스캔하세요.</p><div style="text-align:center"><img alt="인증 앱 등록 QR 코드" src="' + esc(qr) + '" width="240" height="240" style="max-width:100%;height:auto;background:white;image-rendering:pixelated"></div><details><summary>직접 등록</summary><p>시간 기반 인증 · SHA-1 · 6자리 · 30초</p><p>등록 키: <code>' + esc(seed) + '</code></p></details><p>설정은 10분 후 만료됩니다. QR 코드와 등록 키를 공유하지 마세요.</p>' + (notice ? '<p role="alert" class="err">' + esc(notice) + '</p>' : '') +
    '<form method="post" action="' + personalRoot + '/confirm">' + hidden('csrf', csrf) + '<label for="mfa-code">인증 앱의 6자리 코드</label><input id="mfa-code" name="factor" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required><div class="row"><button class="primary" type="submit">이중 인증 활성화</button><a class="btn secondary" href="' + personalRoot + '">취소</a></div></form>', 'auth');
}

export function arcRecoveryPage(codes: string[], regenerated = false): string {
  return arcLayout('복구 코드 저장', '<h1>' + (regenerated ? '복구 코드 재발급 완료' : '이중 인증 활성화 완료') + '</h1><p>다음 일회용 복구 코드를 안전한 곳에 저장하세요. 각 코드는 인증번호 대신 한 번 사용할 수 있습니다. 다시 표시되지 않습니다.</p><pre id="recovery-codes">' + esc(codes.join('\n')) + '</pre><button type="button" class="secondary" data-copy="recovery-codes">복구 코드 복사</button><p>이전 브라우저 세션은 만료되었습니다. 기존 MCP 연결과 등록된 기기는 유지됩니다.</p><div class="row"><a class="btn primary" href="' + personalRoot + '">계속</a></div>', 'auth');
}

const browserName = (ua: string): string => {
  const os = /Windows/i.test(ua) ? 'Windows' : /Android/i.test(ua) ? 'Android' : /iPhone|iPad/i.test(ua) ? 'iOS' : /Macintosh/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : '알 수 없는 기기';
  const browser = /Edg\//i.test(ua) ? 'Edge' : /Firefox\//i.test(ua) ? 'Firefox' : /Chrome\//i.test(ua) ? 'Chrome' : /Safari\//i.test(ua) ? 'Safari' : '기타 브라우저';
  return os + ' · ' + browser;
};

export function arcSessionsPanel(rows: ReturnType<Sessions['list']>, policy: { idle: number }, csrf: string, notice = '', errorState = false): string {
  const action = '/arc/auth/sessions';
  const actionForm = (name: string, id: string, button: string) => '<form method="post" action="' + action + '">' + hidden('csrf', csrf) + hidden('action', name) + (id ? hidden('id', id) : '') + '<button class="secondary danger" type="submit">' + esc(button) + '</button></form>';
  const cards = rows.map((r) => '<div class="panel"><div class="section-head"><div><h3>' + esc(browserName(r.browser)) + '</h3><p>' + esc(r.ip || 'IP 확인 불가') + '</p></div>' + (r.current ? '<span class="pill ok">현재 세션</span>' : '') + '</div><p>로그인: ' + esc(formatKst(r.createdAt)) + '<br>최근 활동: ' + esc(formatKst(r.lastAt)) + '<br>만료 예정: ' + esc(r.expiresAt === null ? '무제한' : formatKst(r.expiresAt)) + '</p>' + actionForm('revoke', r.id, r.current ? '현재 세션 종료' : '세션 종료') + '</div>').join('');
  const idleLabel = (v: number) => v === 0 ? '무제한' : v + '분';
  const selectIdle = '<select id="idle" name="idle">' + IDLE_OPTIONS.map((v) => '<option value="' + v + '"' + (v === policy.idle ? ' selected' : '') + '>' + idleLabel(v) + '</option>').join('') + '</select>';
  return '<section id="login-sessions" aria-labelledby="login-sessions-heading"><h2 id="login-sessions-heading">로그인 세션 관리</h2><p>브라우저 로그인만 관리합니다. MCP 연결과 등록 기기는 유지됩니다. 시간은 한국 시간입니다.</p>' + (notice ? '<p role="' + (errorState ? 'alert' : 'status') + '" class="' + (errorState ? 'err' : 'ok') + '">' + esc(notice) + '</p>' : '') +
    '<div class="panel"><h3>세션 유지 시간</h3><p>미사용 ' + idleLabel(policy.idle) + ' · 동시 로그인 최대 10개</p><details><summary>유지 시간 변경</summary><form method="post" action="' + action + '">' + hidden('csrf', csrf) + hidden('action', 'policy') + '<label for="idle">미사용 만료 시간</label>' + selectIdle + '<p>변경한 정책은 기존 세션에도 적용됩니다. 세션이 10개를 초과하면 가장 오래된 로그인부터 종료됩니다.</p><div class="row"><button class="primary">저장</button></div></form></details></div>' +
    '<h3>로그인 중인 세션 (' + rows.length + '개)</h3>' + cards +
    '<div class="panel"><h3>여러 세션 종료</h3><div class="row">' + actionForm('others', '', '다른 모든 세션 종료') + actionForm('all', '', '모든 세션 종료') + '</div></div></section>';
}

export function arcMessagePage(title: string, text: string, backHref: string, backLabel = '돌아가기'): string {
  return arcLayout(title, '<h1>' + esc(title) + '</h1><div class="panel"><p role="status">' + esc(text) + '</p><div class="row"><a class="btn secondary" href="' + esc(backHref) + '">' + esc(backLabel) + '</a></div></div>', 'narrow');
}

/* ---------- ARC admin console (operator only) ---------- */

export type ArcAdminAccountRow = { id: string; username: string; created_at: number; operator: boolean; state: string };
export type ArcAdminDeviceRow = { device_id: string; name: string; username: string; enabled: number; created_at: number | null; online: boolean | null; lastSeen: number | null; pending: boolean };
export type ArcAdminClientView = { client_id: string; name: string; redirect_uris: string[]; hasSecret: boolean; created_at: number; disabled: boolean };
export type ArcAdminGrantView = { user_id: string; client_id: string; resource: string; username: string; metadata: string; first_connected: number | null; last_authenticated: number | null; last_used: number | null; revoked: number; disabled: number; active: number; expired: number; access_expires: number | null; scopes: string | null };
export type ArcAdminKeyView = { prefix: string; name: string; created_at: number; last_used: number | null; expires_at: number | null; revoked: number; user_id: string; username: string };

const adminStat = (label: string, n: number, href: string) => '<a class="panel stat" href="' + href + '"><span class="muted">' + esc(label) + '</span><strong>' + n + '</strong></a>';

export function arcAdminDashboardPage(o: { users: number; clients: number; keys: number; devices: number; online: number; offline: number; unknown: number; enabled: number; failures: number; events: SecurityEvent[] }): string {
  const stateMap: Record<string, string> = { unreviewed: '미확인', check: '보안 점검', suspicious: '의심 접근' };
  const evRows = o.events.slice(0, 5).map((e) => '<tr><td>' + esc(formatKst(e.ts)) + '</td><td>' + esc(labelEvent(e.event)) + '</td><td>' + esc(e.ip) + '</td><td class="' + (e.ok ? 'ok' : 'err') + '">' + (e.ok ? '성공' : (stateMap[e.review] ?? '차단 / 실패')) + '</td></tr>');
  return arcLayout('대시보드', '<h1>대시보드</h1>' +
    '<div class="grid admin-stats section">' + adminStat('사용자 계정', o.users, '/arc/admin/accounts') + adminStat('ARC 등록 기기', o.devices, '/arc/admin/devices') + adminStat('OAuth 클라이언트', o.clients, '/arc/admin/clients') + adminStat('전체 API 키', o.keys, '/arc/admin/apikeys') + '</div>' +
    '<div class="device-grid section"><div class="panel"><div class="section-head"><h2>ARC 기기 현황</h2><a href="/arc/admin/devices">전체 보기</a></div><p>온라인 ' + o.online + '대 · 오프라인 ' + o.offline + '대' + (o.unknown ? ' · 미확인 ' + o.unknown + '대' : '') + '</p><p>등록 활성 ' + o.enabled + '대 · 비활성 ' + (o.devices - o.enabled) + '대</p></div>' +
    '<div class="panel"><div class="section-head"><h2>보안 요약</h2><a href="/arc/admin/security">전체 보기</a></div><p class="' + (o.failures ? 'err' : 'ok') + '">최근 24시간 확인이 필요한 차단 / 실패 기록 ' + o.failures + '건</p>' +
    '<div class="table-wrap"><table><thead><tr><th>시간 (KST)</th><th>이벤트</th><th>IP</th><th>결과</th></tr></thead><tbody>' + (evRows.join('') || '<tr><td colspan="4">보안 이벤트가 없습니다.</td></tr>') + '</tbody></table></div></div></div>', 'wide');
}

export function arcAdminAccountsPage(rows: ArcAdminAccountRow[]): string {
  const trs = rows.map((u) => {
    const stateLabel = u.state === 'removing' ? '제거 대기' : u.state === 'disabled' ? '비활성' : '활성';
    const base = '/arc/admin/accounts/confirm?id=' + esc(encodeURIComponent(u.id));
    const manage = !u.operator && u.state !== 'removing'
      ? '<a class="btn secondary" href="' + base + '&amp;action=' + (u.state === 'disabled' ? 'enable' : 'disable') + '">' + (u.state === 'disabled' ? '재활성화' : '비활성화') + '</a> <a class="btn secondary danger" href="' + base + '&amp;action=remove">제거</a>'
      : '—';
    return '<tr><td>' + esc(u.username) + '</td><td>' + badge(u.operator ? '관리자' : '일반 사용자', u.operator) + '</td><td>' + esc(formatKst(u.created_at)) + '</td><td>' + esc(stateLabel) + '</td><td>' + manage + '</td></tr>';
  });
  return arcLayout('사용자 계정', '<div class="section-head"><div><h1>사용자 계정</h1><p>ARC에 등록된 계정을 관리합니다. 새 계정은 BRC 회원가입을 통해 동기화됩니다.</p></div></div><p>전체 계정 ' + rows.length + '개</p>' + arcTable(['사용자 이름', '권한', '가입 일시', '상태', '관리'], trs), 'wide');
}

export function arcAdminConfirmPage(title: string, target: string, detail: string, route: string, id: string, action: string, csrf: string, back: string, notice = ''): string {
  const fields = hidden('csrf', csrf) + hidden('id', id) + hidden('action', action);
  return arcLayout(title, '<h1>' + esc(title) + '</h1><div class="panel"><h2>' + esc(target) + '</h2><p>' + esc(detail) + '</p>' + (notice ? '<p role="alert" class="err">' + esc(notice) + '</p>' : '') +
    '<form method="post" action="' + esc(route) + '">' + fields + '<label><input type="checkbox" name="confirm" value="yes" required> 변경 내용을 확인했습니다.</label><div class="row"><button type="submit" class="danger">' + esc(title) + '</button><a class="btn secondary" href="' + esc(back) + '">취소</a></div></form></div>', 'narrow');
}

export function arcAdminDevicesPage(rows: ArcAdminDeviceRow[], notice = ''): string {
  const online = rows.filter((d) => d.online === true).length, offline = rows.filter((d) => d.online === false).length, unknown = rows.length - online - offline;
  const trs = rows.map((d) => {
    const conn = d.online === null ? '<span class="pill muted">미확인</span>' : badge(d.online ? '온라인' : '오프라인', d.online);
    const reg = d.pending ? '<span class="pill muted">등록 해제 대기</span>' : badge(d.enabled ? '활성' : '비활성', !!d.enabled);
    return '<tr><td>' + esc(d.name) + '</td><td>' + esc(d.username) + '</td><td>' + conn + '</td><td>' + reg + '</td><td>' + esc(d.lastSeen === null ? '기록 없음' : formatKst(d.lastSeen)) + '</td><td><a class="btn secondary danger" href="/arc/admin/devices/delete?device_id=' + esc(encodeURIComponent(d.device_id)) + '">등록 해제</a></td></tr>';
  });
  return arcLayout('ARC 기기 관리', '<h1>ARC 기기 관리</h1>' + (notice ? '<p class="ok" role="status">' + esc(notice) + '</p>' : '') +
    '<div class="grid admin-stats section"><div class="panel stat">등록 기기<strong>' + rows.length + '</strong></div><div class="panel stat">온라인<strong>' + online + '</strong></div><div class="panel stat">오프라인<strong>' + offline + '</strong></div><div class="panel stat">연결 미확인<strong>' + unknown + '</strong></div></div>' +
    '<div class="section"><h2>전체 등록 기기</h2><p class="muted">연결 상태는 확인된 ARC Relay 연결 정보입니다. 등록 상태는 접근 허용 여부입니다.</p>' + arcTable(['기기 이름', '소유 계정', '연결 상태', '등록 상태', '최근 연결 확인', '관리'], trs) + '</div>', 'wide');
}

export function arcAdminClientsPage(clients: ArcAdminClientView[], grants: ArcAdminGrantView[], csrf: string, recovery?: { authorizeUrl: string; clientId: string; redirectUri: string }, feedback?: { ok: boolean; message: string }): string {
  let recoveryHost = '';
  if (recovery) { try { recoveryHost = new URL(recovery.redirectUri).host; } catch { recoveryHost = recovery.redirectUri; } }
  const review = recovery ? '<div class="panel" role="status"><h2>이 콜백 주소를 승인하시겠습니까?</h2>' +
    '<p>콜백 호스트: <strong>' + esc(recoveryHost) + '</strong></p><p>클라이언트 ID: <code>' + esc(recovery.clientId) + '</code><br>전체 콜백 주소: <code>' + esc(recovery.redirectUri) + '</code></p>' +
    '<p class="err">인증 코드를 전달해도 되는 신뢰할 수 있는 주소만 승인하세요. 승인 후 별도의 OAuth 동의가 필요합니다.</p>' +
    '<form method="post" action="/arc/admin/clients/import">' + hidden('csrf', csrf) + hidden('authorization_url', recovery.authorizeUrl) +
    '<label for="rc-name">표시 이름 (선택)</label><input id="rc-name" name="client_name" maxlength="80" placeholder="ChatGPT">' +
    '<label for="rc-pw">관리자 비밀번호 확인</label><input id="rc-pw" name="password" type="password" autocomplete="current-password" required>' +
    '<label for="rc-trust"><input id="rc-trust" type="checkbox" name="trust" value="yes" required> 다음 주소를 확인했고 신뢰합니다: <strong>' + esc(recoveryHost) + '</strong></label>' +
    '<div class="row"><button class="primary" type="submit">콜백 승인</button></div></form></div>' : '';
  const note = feedback ? '<div class="panel" role="status"><p class="' + (feedback.ok ? 'ok' : 'err') + '" style="margin:0">' + esc(uiMessage(feedback.message).replace(/BRC/g, 'ARC')) + '</p></div>' : '';
  const cards = clients.length
    ? '<div class="device-grid">' + clients.map((c) => '<div class="device"><div class="device-top"><div><h3>' + esc(c.name) + '</h3><p><code>' + esc(c.client_id) + '</code></p></div><span class="pill">' + (c.hasSecret ? '비밀키 사용' : '공개 클라이언트 (PKCE)') + '</span></div>' +
      '<p><small>' + c.redirect_uris.map((u) => esc(u)).join('<br>') + '</small></p><p>' + (c.disabled ? '비활성화' : '등록 활성') + '</p>' +
      '<form method="post" data-confirm="이 클라이언트의 등록 상태를 변경하시겠습니까?" action="/arc/admin/clients/status">' + hidden('csrf', csrf) + hidden('client_id', c.client_id) + '<button class="secondary" name="status" value="' + (c.disabled ? 'enable' : 'disable') + '">' + (c.disabled ? '활성화' : '비활성화') + '</button></form>' +
      '<form method="post" data-confirm="클라이언트를 삭제하고 토큰을 폐기하시겠습니까?" action="/arc/admin/clients/delete">' + hidden('csrf', csrf) + hidden('client_id', c.client_id) + '<div class="actions"><button class="secondary danger" type="submit">삭제</button></div></form></div>').join('') + '</div>'
    : '<div class="empty">등록된 OAuth 클라이언트가 없습니다. ChatGPT와 Claude는 MCP 연결 시 자동 등록됩니다.</div>';
  const grantRows = grants.map((g) => {
    let name = g.client_id; try { name = JSON.parse(g.metadata).client_name || name; } catch { /* keep id */ }
    const state = g.disabled ? '비활성화' : g.revoked ? '연결 해제' : g.active ? '활성' : g.expired ? '만료' : '유효 권한 없음';
    const fields = hidden('csrf', csrf) + hidden('user_id', g.user_id) + hidden('client_id', g.client_id) + hidden('resource', g.resource);
    const manage = g.revoked && !g.disabled
      ? '<form method="post" action="/arc/admin/clients/grants/delete" data-confirm="해제된 OAuth 연결 기록을 삭제하시겠습니까?">' + fields + '<button class="secondary danger" type="submit">기록 삭제</button></form>'
      : !g.revoked && !g.disabled
        ? '<form method="post" action="/arc/admin/clients/disconnect" data-confirm="이 인증 정보를 철회하시겠습니까?">' + fields + '<button class="secondary danger" type="submit">연결 해제</button></form>'
        : '—';
    return '<tr><td>' + esc(name) + '<br><small class="muted">' + esc(g.client_id) + '</small></td><td>' + esc(g.username) + '</td><td>' + badge(state, state === '활성') + '</td><td>' + esc(formatKst(g.first_connected)) + '</td><td>' + esc(formatKst(g.last_authenticated)) + '</td><td>' + esc(formatKst(g.last_used)) + '</td><td>' + esc(formatKst(g.access_expires)) + '</td><td>' + esc(g.scopes || '—') + '</td><td>' + manage + '</td></tr>';
  });
  return arcLayout('OAuth 클라이언트 관리', '<div class="section-head"><div><h1>OAuth 클라이언트 관리</h1><p>ARC 클라이언트 등록 상태와 사용자별 연결을 구분하여 관리합니다. 비활성화하면 해당 클라이언트의 모든 사용자 연결이 철회됩니다.</p></div></div>' +
    note + review + '<section class="section"><h2>등록된 클라이언트</h2>' + cards + '</section>' +
    '<section class="section credential-table"><h2>사용자별 OAuth 연결</h2><p class="muted">활성은 유효한 접근 또는 갱신 권한이 있다는 뜻이며 실시간 접속 상태가 아닙니다. 일시는 한국 표준시(KST)입니다.</p>' +
    (grants.some((g) => g.revoked && !g.disabled) ? '<div class="section-head"><form method="post" action="/arc/admin/clients/grants/delete" data-confirm="해제된 OAuth 연결 기록을 모두 삭제하시겠습니까?">' + hidden('csrf', csrf) + hidden('all', 'yes') + '<button class="secondary danger" type="submit">해제 기록 전체 삭제</button></form></div>' : '') +
    arcTable(['클라이언트', '사용자', '상태', '최초 연결', '최근 인증·갱신', '최근 사용', '액세스 만료', '권한', '관리'], grantRows) + '</section>', 'wide');
}

export function arcAdminApiKeysPage(rows: ArcAdminKeyView[], csrf: string): string {
  const trs = rows.map((k) => {
    const state = k.revoked ? '폐기' : k.expires_at !== null && k.expires_at <= Date.now() ? '만료' : '활성';
    const manage = !k.revoked
      ? '<form method="post" action="/arc/admin/apikeys/revoke" data-confirm="이 API 키를 폐기하시겠습니까?">' + hidden('csrf', csrf) + hidden('user_id', k.user_id) + hidden('service', 'arc') + hidden('prefix', k.prefix) + '<button class="secondary danger" type="submit">폐기</button></form>'
      : '<a class="btn secondary danger" href="/arc/admin/apikeys/delete?' + esc(new URLSearchParams({ user_id: k.user_id, service: 'arc', prefix: k.prefix }).toString()) + '">기록 삭제</a>';
    return '<tr><td>' + esc(k.name) + '</td><td>' + esc(k.username) + '</td><td><code>' + esc(k.prefix) + '…</code></td><td>' + esc(formatKst(k.created_at)) + '</td><td>' + esc(formatKst(k.last_used)) + '</td><td>' + esc(k.expires_at === null ? '무기한(교체 권장)' : formatKst(k.expires_at)) + '</td><td>' + badge(state, state === '활성') + '</td><td>' + manage + '</td></tr>';
  });
  const clear = rows.some((k) => k.revoked) ? '<div class="section-head"><a class="btn secondary danger" href="/arc/admin/apikeys/delete?all=yes">폐기 기록 전체 삭제</a></div>' : '';
  return arcLayout('전체 API 키 관리', '<div class="section-head"><div><h1>전체 API 키 관리</h1><p>모든 ARC 사용자의 API 키 현황입니다. 관리 화면에서는 폐기와 기록 삭제만 지원합니다.</p></div></div>' +
    '<section class="section credential-table">' + clear + arcTable(['이름', '사용자', '키 식별자', '생성', '최근 사용', '만료', '상태', '관리'], trs) + '</section>', 'wide');
}

const adminEventUrl = (f: EventFilter, page: number): string => '/arc/admin/security?' + new URLSearchParams({ q: f.q, status: f.status, review: f.review, period: f.period, page: String(page) }).toString();

export function arcAdminSecurityPage(o: { enabled: boolean; failures: number; events: SecurityEvent[]; filter: EventFilter; csrf: string; notice?: string; clients: number; adminUsername: string }): string {
  const reviewLabels: [string, string][] = [['unreviewed', '미확인'], ['check', '보안 점검'], ['suspicious', '의심 접근']];
  const rows = o.events.slice(0, 50).map((e) => {
    const manage = e.ok ? '<span class="ok">정상</span>'
      : '<form method="post" action="/arc/admin/security/events/review" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">' + hidden('csrf', o.csrf) + hidden('event_id', String(e.id)) + hidden('return_to', adminEventUrl(o.filter, o.filter.page)) + select('review', e.review, reviewLabels) + '<button class="btn secondary" type="submit">저장</button></form>';
    return '<tr><td>' + esc(formatKst(e.ts)) + '</td><td title="' + esc(labelEvent(e.event)) + '">' + esc(labelEvent(e.event)) + '</td><td>' + esc(e.ip) + '</td><td class="' + (e.ok ? 'ok' : 'err') + '">' + (e.ok ? '성공' : '차단 / 실패') + '</td><td>' + manage + '</td></tr>';
  }).join('');
  const nav = '<div class="row">' + (o.filter.page > 1 ? '<a class="btn secondary" href="' + esc(adminEventUrl(o.filter, o.filter.page - 1)) + '">이전</a>' : '') + '<span>' + o.filter.page + ' 페이지</span>' + (o.events.length > 50 && o.filter.page < 40 ? '<a class="btn secondary" href="' + esc(adminEventUrl(o.filter, o.filter.page + 1)) + '">다음</a>' : '') + '</div>';
  const filters = '<form method="get" action="/arc/admin/security"><label for="admin-security-search">이벤트 또는 IP 검색</label><input id="admin-security-search" name="q" value="' + esc(o.filter.q) + '" maxlength="100" placeholder="이벤트 이름, IP 주소"><div style="display:flex;gap:12px;flex-wrap:wrap"><label>결과 ' + select('status', o.filter.status, [['all', '전체'], ['failed', '차단 / 실패'], ['success', '성공']]) + '</label><label>분류 ' + select('review', o.filter.review, [['all', '전체'], ...reviewLabels]) + '</label><label>기간 ' + select('period', o.filter.period, [['all', '전체'], ['24h', '최근 24시간'], ['7d', '최근 7일']]) + '</label></div><div class="row"><button class="primary" type="submit">검색</button><a class="btn secondary" href="/arc/admin/security">초기화</a></div></form>';
  return arcLayout('서버 보안 관리', '<h1>서버 보안 관리</h1>' + (o.notice ? '<p role="status">' + esc(o.notice) + '</p>' : '') +
    '<div class="device-grid section"><div class="panel"><h2>관리자 계정 이중 인증</h2><p class="' + (o.enabled ? 'ok' : 'err') + '">' + esc(o.adminUsername) + ' · ' + (o.enabled ? '이중 인증 활성화됨' : '이중 인증 비활성화됨') + '</p><p class="muted">관리자 계정의 비밀번호·인증 앱·로그인 세션은 내 보안에서 관리합니다.</p><a class="btn secondary" href="/arc/auth/security/personal">내 보안으로 이동</a></div>' +
    '<div class="panel"><h2>OAuth 클라이언트 접근 권한</h2><p>클라이언트별 읽기 전용 또는 전체 접근과 허용 기기를 설정합니다.</p><p class="muted">등록된 OAuth 클라이언트 ' + o.clients + '개</p><a class="btn secondary" href="/arc/admin/security/access">접근 권한 관리</a></div></div>' +
    '<div class="panel" id="security-events"><h2>보안 이벤트</h2><p data-security-failures class="' + (o.failures ? 'err' : 'ok') + '">최근 24시간 확인이 필요한 차단 / 실패 기록 ' + o.failures + '건</p><p>차단 기록만으로 공격 여부를 확정할 수 없습니다.</p>' + filters +
    '<div class="table-wrap"><table><thead><tr><th>시간 (KST)</th><th>이벤트</th><th>IP</th><th>결과</th><th>분류</th></tr></thead><tbody>' + (rows || '<tr><td colspan="5">검색 결과가 없습니다.</td></tr>') + '</tbody></table></div><div data-event-nav>' + nav + '</div></div>', 'wide');
}

export type ArcAdminAccessClient = { id: string; name: string; policy: { mode: 'read' | 'full'; deviceIds: string[] | null } };

export function arcAdminAccessPage(o: { clients: ArcAdminAccessClient[]; devices: { id: string; name: string }[]; csrf: string; notice?: string }): string {
  const panels = o.clients.map((c) => {
    const deviceList = o.devices.length
      ? '<div class="row access-selection"><button class="secondary" type="button" data-device-selection="all">전체 선택</button><button class="secondary" type="button" data-device-selection="none">전체 해제</button></div><div class="access-device-list">' + o.devices.map((d) => '<label><input type="checkbox" name="device_ids" value="' + esc(d.id) + '"' + (c.policy.deviceIds === null || c.policy.deviceIds.includes(d.id) ? ' checked' : '') + '> ' + esc(d.name) + '</label>').join('') + '</div>'
      : '<p class="muted">등록된 ARC 기기가 없습니다.</p>';
    return '<div class="panel"><h2>' + esc(c.name) + ' <span class="pill">ARC</span></h2><form method="post" action="/arc/admin/security/access">' + hidden('csrf', o.csrf) + hidden('client_id', c.id) +
      '<label>접근 수준</label>' + select('mode', c.policy.mode, [['full', '전체 접근'], ['read', '읽기 전용']]) + deviceList +
      '<label>현재 비밀번호</label><input type="password" name="password" aria-label="현재 비밀번호" autocomplete="current-password" required><div class="row"><button class="primary" type="submit">접근 정책 저장</button></div></form></div>';
  }).join('');
  return arcLayout('OAuth 클라이언트 접근 권한', '<div class="section-head"><h1>OAuth 클라이언트 접근 권한</h1><a class="btn secondary security-back" href="/arc/admin/security">← 보안 관리로 돌아가기</a></div>' +
    '<p>서비스별 접근 범위를 설정합니다. 읽기 전용은 명령 실행과 파일 수정 등 전체 접근 도구를 차단합니다. 저장하면 선택한 기기만 허용하며 신규 기기는 자동으로 추가되지 않습니다. 선택한 기기가 없으면 기기 접근이 차단됩니다.</p>' +
    (o.notice ? '<p role="status">' + esc(o.notice) + '</p>' : '') + (panels ? '<div class="device-grid client-access-grid">' + panels + '</div>' : '<p>ARC에 연결된 OAuth 클라이언트가 없습니다.</p>'), 'wide');
}
