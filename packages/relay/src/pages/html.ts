/**
 * Server-rendered HTML pages for the relay (no framework, no client JS, no external assets).
 * Every dynamic value goes through esc(); POST forms must start with `<form method="post"` so
 * app.ts can add the session `csrf` hidden field.
 */
import { CSS, sidebar } from './theme.js';
import { workspace } from './workspace.js';

export const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

// Localize relay-generated messages without modifying user/plugin-supplied data.
export function uiMessage(message: string): string {
  const ko: Record<string,string> = {
    'Invalid authorization request':'인증 요청이 올바르지 않습니다.',
    'Could not approve callback':'콜백 주소를 승인하지 못했습니다.',
    'Invalid connection access mode':'접근 권한을 확인하세요.',
    'Invalid connection lifetime':'유효 기간을 확인하세요.',
    'Connection name is required':'연결 이름을 입력하세요.',
    'Maximum 20 active connection URLs. Revoke an unused URL first.':'활성 연결 URL은 최대 20개입니다. 사용하지 않는 URL을 먼저 폐기하세요.',
    'Callback URL must be absolute':'전체 콜백 URL을 입력하세요.',
    'Callback URLs cannot include credentials or fragments':'콜백 URL에는 인증정보나 프래그먼트를 포함할 수 없습니다.',
    'Callback must be HTTPS (or HTTP on localhost for native apps)':'콜백에는 HTTPS가 필요합니다. 로컬 앱의 localhost HTTP는 허용됩니다.',
    'Authorization link is too long':'인증 링크가 너무 깁니다.',
    'Paste a complete authorization URL':'전체 인증 URL을 붙여넣으세요.',
    'This is not an authorization URL for your BRC relay':'이 BRC 릴레이의 인증 URL이 아닙니다.',
    'Only OAuth authorization code requests are supported':'OAuth 인증 코드 요청만 지원합니다.',
    'OAuth PKCE S256 is required':'OAuth PKCE S256이 필요합니다.',
    'A valid PKCE code challenge is required':'유효한 PKCE 코드 챌린지가 필요합니다.',
    'The OAuth resource does not match this relay':'OAuth 리소스가 이 릴레이와 일치하지 않습니다.',
    'This client uses a secret. Re-register it through its original client flow.':'비밀키를 사용하는 클라이언트입니다. 기존 클라이언트 연결 절차로 다시 등록하세요.',
    'Registered callback metadata is invalid':'등록된 콜백 정보가 올바르지 않습니다.',
    'Maximum 16 callbacks per OAuth client':'OAuth 클라이언트당 콜백은 최대 16개입니다.',
    'Skill ID must look like owner/repo/skill or local/name':'스킬 ID는 owner/repo/skill 또는 local/name 형식이어야 합니다.',
    'Invalid skill name, description or source':'스킬 이름, 설명 또는 출처를 확인하세요.',
    'Invalid skill path or content':'스킬 경로 또는 내용을 확인하세요.',
    'Duplicate skill path':'중복된 스킬 경로입니다.',
    'Skill content exceeds 128 KiB':'스킬 내용이 128KiB를 초과합니다.',
    'SKILL.md is required':'SKILL.md가 필요합니다.',
    'failed':'실패'
  };
  return Object.prototype.hasOwnProperty.call(ko,message)?ko[message]:message;
}

/** 'auth' = centred card (sign-in, consent, pairing, messages); 'narrow'/'wide' = admin shell with sidebar. */
export type PageKind = 'auth' | 'narrow' | 'wide';

export function layout(title: string, body: string, kind: PageKind = 'narrow', lang: 'en'|'ko' = 'ko'): string {
  const titleKo: Record<string,string> = {'Authorize':'OAuth 승인','Pair device':'기기 등록','Approve device':'기기 등록 승인','Relay':'릴레이','Admin':'관리자','Approve OAuth callback':'OAuth 콜백 승인','OAuth clients':'OAuth 클라이언트','Private MCP links':'비공개 MCP 링크','API keys':'API 키','Marketplace':'플러그인 마켓','Install plugin':'플러그인 설치','Plugin install':'플러그인 설치 결과','Skills':'스킬 라이브러리'};
  const displayTitle = lang==='ko'?(titleKo[title]??title):title;
  const head = `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>${esc(displayTitle)} · Better Remote Commander (BRC)</title><style>${CSS}</style></head><body><a class="skip" href="#main">${lang==='ko'?'본문으로 이동':'Skip to content'}</a>`;
  if (kind === 'auth') {
    return `${head}<main class="auth" id="main"><div class="auth-card"><div class="brand">Better Remote Commander (BRC)</div>${body}</div></main><script src="/assets/ui.js" defer></script></body></html>`;
  }
  const ctx=workspace.getStore();
  const operatorMode=!!ctx?.console;
  const root=operatorMode?'관리자 콘솔':lang==='ko'?'작업 공간':'Workspace';
  const publicOrigin=ctx?.publicOrigin??'';
  const account=ctx?'<details class="account-menu"><summary class="btn secondary">'+esc(ctx.username)+(operatorMode?' <span class="pill ok">관리자</span>':'')+'</summary><div class="account-popover">'+
    (ctx.operator?(operatorMode?'<a href="'+esc(publicOrigin+'/brc')+'">사용자 작업 공간</a>':'<a href="'+esc(ctx.privateOrigin+'/admin')+'">관리자 콘솔</a>'):'')+
    (!operatorMode&&!ctx.operator?'<a href="/auth/account/withdraw">회원 탈퇴</a>':'')+
    '<a href="/auth/logout">로그아웃</a></div></details>':'<a class="btn secondary" href="/auth/logout">로그아웃</a>';
  const isolated=!!ctx?.isolated;
  const nav=operatorMode?['/admin',isolated&&publicOrigin?publicOrigin+'/arc/admin':'/admin/arc']:['/brc',isolated&&publicOrigin?publicOrigin+'/arc/manage':'/arc/manage'];
  return `${head}<div class="shell" data-workspace="${operatorMode?'operator':'user'}">${sidebar(title,lang,ctx)}<div class="main"><header class="topbar"><div class="crumb">${root} / <strong>${esc(displayTitle)}</strong></div>
<div class="top-right"><a class="btn secondary" href="${nav[0]}">BRC</a><a class="btn secondary" href="${nav[1]}">ARC</a>${account}</div></header>
<main class="content ${kind}" id="main"><p class="err" role="status" data-session-warning hidden></p>${body}</main></div></div><script src="/assets/ui.js" defer></script></body></html>`;
}

export function loginPage(returnTo: string, error?: string, mfa = false, invited=false): string {
  return layout('로그인', `<h1>로그인</h1><p class="muted">계정이나 인증 앱에 접근할 수 없다면 릴레이 관리자에게 문의하세요.</p>
${invited ? '<p class="ok" role="status">초대가 확인되었습니다. 회원가입을 진행하세요.</p>' : ''}
${error ? `<p class="err" role="alert">${esc(error)}</p>` : ''}
<form method="post" action="/auth/login"><input type="hidden" name="returnTo" value="${esc(returnTo)}">
<label for="login-user">사용자 이름</label><input id="login-user" name="username" autocomplete="username" required autofocus>
<label for="login-pass">비밀번호</label><input id="login-pass" name="password" type="password" autocomplete="current-password" required>
${mfa ? '<label for="login-factor">인증번호 또는 복구 코드 (이중 인증 설정 계정)</label><input id="login-factor" name="factor" autocomplete="one-time-code" maxlength="32">' : ''}
<div class="row auth-actions"><button class="primary" type="submit">로그인</button>${process.env.BRC_INVITES_ENABLED==='1' ? '<a class="btn secondary" href="/signup?returnTo='+esc(encodeURIComponent(returnTo))+'">회원가입</a>' : ''}</div></form>`, 'auth', 'ko');
}

export function consentPage(pendingId: string, clientName: string, redirectUri: string, scopes: string[], csrf = ''): string {
  return layout('Authorize', `<h1>연결 승인: ${esc(clientName)}</h1>
<p><strong>${esc(clientName)}</strong>에서 이 릴레이를 통해 등록된 기기를 제어하려고 합니다.</p>
<p>승인 후 돌아갈 주소: <code>${esc(redirectUri)}</code></p><h2>허용되는 기능</h2><ul>${scopes.map(s=>s==='mcp:tools'?'<li>허용된 기기의 파일 조회 및 원격 도구 사용 (접근 정책에 따라 파일 변경과 명령 실행도 가능)</li>':'<li>'+esc(s)+'</li>').join('')}</ul><p>신뢰하는 애플리케이션의 요청만 승인하세요. 실제 허용 기기와 읽기 전용 여부는 보안의 접근 권한 설정을 따릅니다. 신규 클라이언트는 관리자가 허용 기기와 권한을 지정하기 전에는 기기에 접근할 수 없습니다.</p>
<form method="post" action="/auth/consent"><input type="hidden" name="pending" value="${esc(pendingId)}"><input type="hidden" name="csrf" value="${esc(csrf)}">
<div class="row"><button class="secondary" name="decision" value="deny">거부</button><button class="primary" name="decision" value="allow">허용</button></div></form>`, 'auth');
}

export function deviceVerifyPage(prefill: string, error?: string, relayUrl = ''): string {
  const relay = relayUrl.trim();
  const winInstall = 'irm https://raw.githubusercontent.com/tngkrwlsmd/better-remote-commander/main/install.ps1 -OutFile install.ps1; powershell -NoProfile -ExecutionPolicy Bypass -File .\\install.ps1'
    + (relay ? ' -Relay &quot;' + esc(relay) + '&quot;' : '') + ' -Name &quot;Windows-PC&quot;';
  const linuxInstall = 'curl -fsSL https://raw.githubusercontent.com/tngkrwlsmd/better-remote-commander/main/install.sh | bash -s --'
    + (relay ? ' --relay ' + esc(relay) : '') + ' --name &quot;Linux-PC&quot;';
  return layout('Pair device', `<h1>컴퓨터 등록</h1><p>연결할 컴퓨터에서 에이전트를 설치하고 표시된 등록 코드를 승인하세요. 등록 코드는 15분 동안 유효합니다.</p>
<div class="panel"><h2>새 기기 연결</h2><p>Node.js를 따로 설치하지 않아도 됩니다. 연결할 컴퓨터에서 아래 명령을 실행하면 최신 BRC 에이전트를 내려받아 설치하고 브라우저로 기기 승인 페이지를 엽니다. 승인을 마치면 로그인 시 자동 시작까지 설정됩니다.</p>
<details><summary>Windows (PowerShell)</summary><p>PowerShell을 열고 다음 명령을 한 줄로 실행하세요.</p><pre id="win-install">${winInstall}</pre><button class="secondary" type="button" data-copy="win-install">설치 명령 복사</button></details>
<details><summary>Linux (터미널)</summary><p>터미널을 열고 다음 명령을 실행하세요.</p><pre id="linux-install">${linuxInstall}</pre><button class="secondary" type="button" data-copy="linux-install">설치 명령 복사</button></details>
<p>브라우저 승인 페이지가 열리지 않거나 승인을 나중에 하려면, 에이전트가 터미널에 표시한 등록 코드를 아래에 입력하세요.</p></div>
${error ? `<p class="err" role="alert">${esc(error)}</p>` : ''}
<form method="post" action="/device/verify"><label for="pair-code">등록 코드</label>
<input id="pair-code" class="code" name="user_code" value="${esc(prefill)}" placeholder="XXXX-XXXX" maxlength="9" autocomplete="off" required autofocus>
<div class="row"><button class="primary" type="submit">계속</button><a class="btn secondary" href="/brc">관리 화면으로</a></div></form>`, 'auth');
}

export interface DeviceApproveTarget { deviceId?: string; state?: 'new' | 'replace' | 'foreign'; existingName?: string | null }
export function deviceApprovePage(userCode: string, clientName: string, target?: DeviceApproveTarget): string {
  const state = target?.state ?? 'new';
  const deviceId = target?.deviceId ?? '';
  const deviceLine = deviceId ? `<p>기기 ID: <code>${esc(deviceId)}</code></p>` : '';
  const intro = `<h1>컴퓨터 등록 승인</h1>
<p>기기 <strong>${esc(clientName)}</strong>에서 다음 코드로 릴레이 등록을 요청했습니다. <code>${esc(userCode)}</code>.</p>${deviceLine}
<p>본인이 실행한 에이전트의 기기 이름과 등록 코드가 일치할 때만 승인하세요. 승인하면 허용된 AI 클라이언트에서 해당 기기의 파일과 원격 도구에 접근할 수 있습니다.</p>`;
  if (state === 'foreign') {
    return layout('Approve device', `${intro}
<p class="err" role="alert">이 기기 ID는 다른 계정에 이미 등록되어 있어 승인할 수 없습니다. 기존 계정에서 기기를 제거한 뒤 다시 시도하세요.</p>
<div class="row"><a class="btn secondary" href="/brc">관리 화면으로</a></div>`, 'auth');
  }
  const replaceNotice = state === 'replace'
    ? `<p class="err" role="alert">이 기기 ID는 이미 내 계정에 등록되어 있습니다${target?.existingName ? ` (<strong>${esc(target.existingName)}</strong>)` : ''}. 승인하면 기존 등록이 새 연결로 교체되고 기존 에이전트 토큰은 즉시 무효화됩니다.</p>
<label for="pair-replace"><input id="pair-replace" type="checkbox" name="replace" value="yes" required> 기존 기기 등록을 교체하는 것에 동의합니다</label>`
    : '';
  return layout('Approve device', `${intro}
${replaceNotice}
<form method="post" action="/device/approve"><input type="hidden" name="user_code" value="${esc(userCode)}">
<div class="row"><button class="secondary" name="decision" value="deny">거부</button><button class="primary" name="decision" value="allow">${state === 'replace' ? '교체 승인' : '승인'}</button></div></form>`, 'auth');
}

export function messagePage(title: string, text: string, ok = true): string {
  return layout(title, `<h1>${esc(title)}</h1><p class="${ok ? 'ok' : 'err'}" role="status">${esc(text)}</p><p>이 창을 닫아도 됩니다.</p>`, 'auth');
}

export function homePage(publicUrl: string, loggedIn: boolean, devices: { device_id: string; name: string; platform: string | null; online: boolean; paused: number }[], signup = false): string {
  if (!loggedIn) {
    return layout('Relay', '<div class="row auth-actions"><a class="btn primary" href="/auth/login?returnTo=/brc">로그인</a>' + (signup ? '<a class="btn secondary" href="/signup">회원가입</a>' : '') + '</div>', 'auth');
  }
  const cards = devices.length
    ? `<div class="device-grid">${devices.map((d) => `<div class="device"><div class="device-top"><div><h3><code>${esc(d.name)}</code></h3><p>${esc(d.platform ?? '알 수 없는 플랫폼')}</p></div>${d.online ? '<span class="pill ok"><span class="dot"></span>온라인</span>' : '<span class="pill muted"><span class="dot"></span>오프라인</span>'}</div>${d.paused ? '<p><span class="pill err">일시 중지</span></p>' : ''}</div>`).join('')}</div>`
    : '<div class="empty">등록된 기기가 없습니다.</div>';
  return layout('Relay', `<h1>BRC 릴레이</h1>
<div class="panel"><p class="muted" style="margin-top:0">MCP 연결 주소</p><p><code>${esc(publicUrl)}/mcp</code></p></div>
<div class="section"><div class="section-head"><div><h2>기기</h2><p>등록된 기기 ${devices.length}대</p></div></div>${cards}</div>
<div class="row"><a class="btn primary" href="/brc">내 컴퓨터</a><a class="btn secondary" href="/device/verify">컴퓨터 등록</a><a class="btn secondary" href="/arc/manage">내 Android 기기</a><a class="btn secondary" href="/auth/logout">로그아웃</a></div>`);
}

export function clientsPage(clients: { client_id: string; name: string; redirect_uris: string[]; hasSecret: boolean; created_at: number; disabled?:boolean }[], recovery?: { authorizeUrl: string; clientId: string; redirectUri: string }, feedback?: { ok: boolean; message: string }, grants=''): string {
  let recoveryHost = '';
  if (recovery) { try { recoveryHost = new URL(recovery.redirectUri).host; } catch { recoveryHost = recovery.redirectUri; } }
  const review = recovery ? `<div class="panel" role="status"><h2>이 콜백 주소를 승인하시겠습니까?</h2>
<p>콜백 호스트: <strong>${esc(recoveryHost)}</strong></p><p>클라이언트 ID: <code>${esc(recovery.clientId)}</code><br>전체 콜백 주소: <code>${esc(recovery.redirectUri)}</code></p>
<p class="err">인증 코드를 전달해도 되는 신뢰할 수 있는 주소만 승인하세요. 승인 후 별도의 OAuth 동의가 필요합니다.</p>
<form method="post" action="/auth/clients/import"><input type="hidden" name="authorization_url" value="${esc(recovery.authorizeUrl)}">
<label for="rc-name">표시 이름 (선택)</label><input id="rc-name" name="client_name" maxlength="80" placeholder="ChatGPT">
<label for="rc-pw">관리자 비밀번호 확인</label><input id="rc-pw" name="password" type="password" autocomplete="current-password" required>
<label for="rc-trust"><input id="rc-trust" type="checkbox" name="trust" value="yes" required> 다음 주소를 확인했고 신뢰합니다: <strong>${esc(recoveryHost)}</strong></label>
<div class="row"><button class="primary" type="submit">콜백 승인</button></div></form></div>` : '';
  const note = feedback ? `<div class="panel" role="status"><p class="${feedback.ok ? 'ok' : 'err'}" style="margin:0">${esc(uiMessage(feedback.message))}</p></div>` : '';
  const rows = clients.length
    ? `<div class="device-grid">${clients.map((c) => `<div class="device"><div class="device-top"><div><h3>${esc(c.name)}</h3><p><code>${esc(c.client_id)}</code></p></div><span class="pill">${c.hasSecret ? '비밀키 사용' : '공개 클라이언트 (PKCE)'}</span></div>
<p><small>${c.redirect_uris.map(esc).join('<br>')}</small></p><p>${c.disabled?'비활성화':'등록 활성'}</p><form method="post" data-confirm="이 클라이언트의 등록 상태를 변경하시겠습니까?" action="/auth/clients/status"><input type="hidden" name="client_id" value="${esc(c.client_id)}"><button class="secondary" name="status" value="${c.disabled?'enable':'disable'}">${c.disabled?'활성화':'비활성화'}</button></form>
<form method="post" action="/auth/clients/delete"><input type="hidden" name="client_id" value="${esc(c.client_id)}"><div class="actions"><button class="secondary danger" onclick="return confirm('클라이언트를 삭제하고 토큰을 폐기하시겠습니까?')">삭제</button></div></form></div>`).join('')}</div>`
    : '<div class="empty">등록된 OAuth 클라이언트가 없습니다. ChatGPT와 Claude는 MCP 연결 시 자동 등록됩니다.</div>';
  return layout('OAuth clients', `<div class="section-head"><div><h1>OAuth 클라이언트 관리</h1>
<p>클라이언트 등록 상태와 사용자별 연결을 구분하여 관리합니다. 비활성화하면 해당 클라이언트의 모든 사용자 연결이 철회됩니다.</p></div><a class="btn secondary" href="/brc">돌아가기</a></div>
${note}${review}${rows}${grants}`, 'wide');
}
