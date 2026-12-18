/**
 * ARC standalone web UI: shares the BRC visual language (theme CSS, shell,
 * sidebar, topbar, account menu) while keeping every route and label inside
 * the independent /arc authority. No BRC paths or branding appear here.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { createRequire } from 'node:module';
import { CSS } from './theme.js';
import { esc, type PageKind } from './html.js';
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

export const arcWorkspace = new AsyncLocalStorage<{ username: string; path: string }>();

const ICONS = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  devices: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  keys: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9 2 2-2 2-2-2-2 2 2 2-3 3"/>',
  oauth: '<path d="M12 3 4 7v5c0 5 3.4 8.5 8 9 4.6-.5 8-4 8-9V7l-8-4Z"/><path d="m9 12 2 2 4-4"/>',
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

const activePath = (href: string, path: string | undefined): boolean => {
  if (!path) return false;
  if (href === '/arc/auth/security/personal') return path.startsWith('/arc/auth/security/personal') || path.startsWith('/arc/auth/sessions');
  return path === href || path.startsWith(href + '/');
};

/** 'auth' = centred card; 'narrow'/'wide' = full shell with sidebar, topbar and account menu. */
export function arcLayout(title: string, body: string, kind: PageKind = 'narrow', _lang: 'en' | 'ko' = 'ko'): string {
  const ctx = arcWorkspace.getStore();
  const head = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>${esc(title)} · ARC 릴레이</title><style>${CSS}</style></head><body><a class="skip" href="#main">본문으로 이동</a>`;
  if (kind === 'auth') {
    return `${head}<main class="auth" id="main"><div class="auth-card"><div class="brand">Android Remote Control (ARC)</div>${body}</div></main><script src="/arc/assets/ui.js" defer></script></body></html>`;
  }
  const menu = ARC_NAV.map((g) => `<div class="nav-head">${g.heading}</div>` + g.items.map((i) => {
    const on = ctx?.path ? activePath(i.href, ctx.path) : i.titles.includes(title);
    return `<a class="nav-link${on ? ' active' : ''}" href="${i.href}"${on ? ' aria-current="page"' : ''}>${svg(i.icon)}${esc(i.label)}</a>`;
  }).join('')).join('');
  const sidebar = `<aside class="sidebar"><div class="logo"><span class="logo-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4" width="8" height="8" rx="2"/><rect x="13" y="4" width="7.5" height="7.5" rx="2"/><rect x="3.5" y="13" width="8" height="7.5" rx="2"/><path d="m14 17 2 2 4-5"/></svg></span><div><strong>Android Remote Control (ARC)</strong><small>ARC 릴레이</small></div></div><nav class="nav" aria-label="ARC 메뉴">${menu}</nav></aside>`;
  const username = ctx?.username ?? '';
  const account = username
    ? `<details class="account-menu"><summary class="btn secondary">${esc(username)}</summary><div class="account-popover"><a href="/arc/auth/security/personal">내 보안</a><a href="/arc/auth/logout">로그아웃</a></div></details>`
    : '<a class="btn secondary" href="/arc/auth/logout">로그아웃</a>';
  return `${head}<div class="shell" data-workspace="user">${sidebar}<div class="main"><header class="topbar"><div class="crumb">ARC 릴레이 / <strong>${esc(title)}</strong></div><div class="top-right">${account}</div></header><main class="content ${kind}" id="main"><p class="err" role="status" data-session-warning hidden></p>${body}</main></div></div><script src="/arc/assets/ui.js" defer></script></body></html>`;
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

export function arcConnectionsPage(rows: GrantRow[], publicOrigin: string, csrf: string): string {
  const target = publicOrigin.replace(/\/$/, '') + '/arc/mcp';
  const list = rows.filter((g) => g.resource === target);
  const headers = ['클라이언트', '상태', '최초 연결', '최근 인증·갱신', '최근 사용', '액세스 만료', '권한', '관리'];
  const tableRows = list.map((g) => {
    let name = g.client_id;
    try { name = JSON.parse(g.metadata).client_name || name; } catch { /* keep client id */ }
    const state = g.disabled ? '비활성화' : g.revoked ? '연결 해제' : g.active ? '활성' : g.expired ? '만료' : '유효 권한 없음';
    const fields = hidden('csrf', csrf) + hidden('client_id', g.client_id) + hidden('resource', g.resource);
    const manage = !g.revoked && !g.disabled
      ? '<form method="post" action="/arc/auth/connections/disconnect" data-confirm="이 인증 정보를 철회하시겠습니까?">' + fields + '<button class="secondary danger" type="submit">연결 해제</button></form>'
      : '—';
    return '<tr><td>' + esc(name) + '<br><small class="muted">' + esc(g.client_id) + '</small></td><td>' + badge(state, state === '활성') + '</td><td>' + esc(formatKst(g.first_connected)) + '</td><td>' + esc(formatKst(g.last_authenticated)) + '</td><td>' + esc(formatKst(g.last_used)) + '</td><td>' + esc(formatKst(g.access_expires)) + '</td><td>' + esc(g.scopes || '—') + '</td><td>' + manage + '</td></tr>';
  });
  return arcLayout('OAuth 연결 관리', '<div class="section-head"><div><h1>OAuth 연결 관리</h1><p>사용자별 OAuth 연결 상태입니다. 활성은 유효한 접근 또는 갱신 권한이 있다는 뜻이며 실시간 접속 상태가 아닙니다. 일시는 한국 표준시(KST)입니다.</p></div></div>' +
    arcTable(headers, tableRows), 'wide');
}

const passwordField = (id: string) => '<label for="' + id + '">현재 비밀번호</label><input id="' + id + '" name="password" type="password" autocomplete="current-password" required>';
const factorField = (id: string) => '<label for="' + id + '">새 인증번호 또는 사용하지 않은 복구 코드</label><input id="' + id + '" name="factor" autocomplete="one-time-code" maxlength="32" required>';
const select = (name: string, value: string, options: [string, string][]) => '<select name="' + esc(name) + '" aria-label="' + esc(({ review: '보안 이벤트 분류', status: '결과', period: '기간' } as Record<string, string>)[name] ?? name) + '">' + options.map(([key, label]) => '<option value="' + esc(key) + '"' + (key === value ? ' selected' : '') + '>' + esc(label) + '</option>').join('') + '</select>';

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
