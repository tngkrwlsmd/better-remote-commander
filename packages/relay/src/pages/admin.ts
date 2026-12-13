/** Admin dashboard pages: devices (pause/rename/delete), audit log, client edit. */
import { layout, esc, uiMessage } from './html.js';

export interface DeviceView { device_id: string; name: string; platform: string | null; online: boolean; paused: number; unregisterPending?:boolean; last_seen: number | null; created_at: number }
export interface AuditView { ts: number; device: string; client: string | null; tool: string; ok: number; ms: number | null; error: string | null }

const ago = (t: number | null) => {
  if (!t) return '기록 없음';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  return s < 60 ? `${s}초 전` : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86_400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86_400)}일 전`;
};

export function renderAuditRows(audit:AuditView[]):string {
  return audit.length ? audit.map((a) => `<tr><td data-call-ts="${a.ts}">${ago(a.ts)}</td><td>${esc(a.device)}</td><td><code>${esc(a.tool)}</code></td><td>${a.ok ? '<span class="pill ok">성공</span>' : '<span class="pill err">실패</span>'}</td><td>${a.ms ?? '—'}</td><td class="muted">${esc((a.error ?? '').slice(0, 80))}</td></tr>`).join('') : '<tr><td colspan="6" class="muted">호출 기록이 없습니다.</td></tr>';
}

/** `pluginHtml` = plugin requests + plugins sections (pages/plugins.ts), `flash` = escaped status line. */
export function adminPage(publicUrl: string, devices: DeviceView[], audit: AuditView[], stats: { total: number; failed: number; last24h: number; arcAvailable?:boolean }, pluginHtml = '', flash = '', extraHtml = '', activityCursor = 0): string {
  const devRows = devices.length ? devices.map((d) => `<div class="device"><form method="post" action="/brc/device">
<input type="hidden" name="device_id" value="${esc(d.device_id)}"><div class="device-top"><div><label for="dn-${esc(d.device_id)}" style="margin-top:0">기기 이름</label><input id="dn-${esc(d.device_id)}" name="name" value="${esc(d.name)}" maxlength="80"><p>${esc(d.platform ?? '알 수 없는 플랫폼')} · 최근 연결 ${ago(d.last_seen)}</p></div>${d.online ? '<span class="pill ok"><span class="dot"></span>온라인</span>' : '<span class="pill muted"><span class="dot"></span>오프라인</span>'}</div>
<p><code>${esc(d.device_id)}</code>${d.unregisterPending ? ' <span class="pill err">등록 해제 대기</span>' : d.paused ? ' <span class="pill err">일시 중지</span>' : ''}</p><div class="actions">${d.unregisterPending ? '<label><input type="checkbox" name="confirm" value="yes" required> 클라이언트 정리 미확인 상태에서 강제 해제</label><button class="secondary danger" name="action" value="force-delete">강제 해제</button>' : `<button class="secondary" name="action" value="rename">이름 저장</button><button class="secondary" name="action" value="${d.paused ? 'resume' : 'pause'}">${d.paused ? '재개' : '일시 중지'}</button><button class="secondary danger" name="action" value="delete">등록 해제</button>`}</div></form></div>`).join('') : '<div class="empty">등록된 기기가 없습니다.</div>';

  const auditRows = renderAuditRows(audit);

  return layout('BRC · 내 컴퓨터', `<div class="section-head"><div><h1>BRC · 내 컴퓨터</h1><p>기기, 인증정보, 최근 MCP 활동을 관리합니다.</p></div><div class="row" style="margin-top:0"><a class="btn primary" href="/device/verify">컴퓨터 등록</a></div></div>
<div class="panel"><p class="muted">MCP 연결 주소</p><p><code id="admin-mcp">${esc(publicUrl)}/mcp</code></p><button type="button" class="secondary" data-copy="admin-mcp">주소 복사</button></div>
<div class="grid section"><div class="panel stat"><span class="muted">전체 호출</span><strong data-live-total>${stats.total}</strong></div><div class="panel stat"><span class="muted">최근 24시간</span><strong data-live-last24>${stats.last24h}</strong></div><div class="panel stat"><span class="muted">실패한 호출</span><strong data-live-failed class="${stats.failed ? 'err' : ''}">${stats.failed}</strong></div></div>
${flash}${extraHtml}<div class="row"><a class="btn secondary" href="/auth/apikeys">API 키</a><a class="btn secondary" href="/auth/links">비공개 링크</a><a class="btn secondary" href="/brc/marketplace">플러그인 마켓</a></div>
<div class="section" id="devices"><div class="section-head"><div><h2>기기</h2><p>등록된 기기 ${devices.length}대</p></div></div><div class="device-grid">${devRows}</div></div>${pluginHtml}
<div class="section" id="activity" ${stats.arcAvailable!==undefined?'data-audit-snapshot="1"':''} data-activity-stream="/api/activity/stream" data-activity-cursor="${activityCursor}"><div class="section-head"><div><h2>최근 MCP 호출</h2><p>등록된 기기의 최근 활동입니다.</p>${stats.arcAvailable!==undefined?'<p data-arc-audit-status class="muted">'+(stats.arcAvailable?'ARC 기록 연동 중':'ARC 감사 기록을 불러오지 못했습니다.')+'</p>':''}</div></div><p data-live-status class="muted" aria-live="polite">실시간 연결 준비 중</p><div class="panel table-wrap"><table><thead><tr><th>시각</th><th>기기</th><th>도구</th><th>결과</th><th>처리 시간 (ms)</th><th>오류</th></tr></thead><tbody data-activity-body>${auditRows}</tbody></table></div></div><script src="/assets/activity.js" defer></script>`, 'wide');
}

export interface ConnectionLinkView { id: string; name: string; mode: 'read' | 'full'; created_at: number; expires_at: number }
const until = (t: number) => new Intl.DateTimeFormat('ko-KR',{timeZone:'Asia/Seoul',dateStyle:'medium',timeStyle:'medium'}).format(t)+' (KST)';
export function connectionLinksPage(links: ConnectionLinkView[], csrf: string, created?: { name: string; url: string; expiresAt: number }, error?: string): string {
  const banner = created ? `<div class="panel" role="status"><h2>비공개 URL 생성: ${esc(created.name)}</h2>
<p>지금 복사하세요. URL 자체가 인증정보이며 다시 표시되지 않습니다. 만료: ${esc(until(created.expiresAt))}.</p>
<label for="new-url">비공개 URL</label><input id="new-url" class="mono" readonly value="${esc(created.url)}" onclick="this.select()" autocomplete="off" spellcheck="false"><div class="row"><button type="button" class="secondary" data-copy="new-url">주소 복사</button></div></div>` : '';
  const rows = links.length ? links.map((l) => `<div class="panel"><strong>${esc(l.name)}</strong> <span class="pill ${l.mode === 'read' ? 'ok' : 'err'}">${l.mode === 'read' ? '읽기 전용' : '전체 접근'}</span>
<p class="muted">생성 ${ago(l.created_at)} · 만료 ${esc(until(l.expires_at))}</p>
<form method="post" action="/auth/links/revoke"><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="link_id" value="${esc(l.id)}"><button class="secondary danger" onclick="return confirm('이 URL을 즉시 폐기하시겠습니까?')">폐기</button></form></div>`).join('') : '<div class="empty">활성 비공개 URL이 없습니다.</div>';
  return layout('Private MCP links', `<h1>비공개 MCP 링크</h1>
<p>비공개 Streamable HTTP URL로 OAuth 없이 MCP 클라이언트를 연결합니다. URL을 아는 사람은 만료 또는 폐기 전까지 허용된 도구를 사용할 수 있습니다. HTTPS를 사용하세요. 읽기 전용은 파일 조회, Git 조회 및 검색만 가능하며 전체 접근은 명령 실행도 가능합니다.</p>
${error ? `<p class="err" role="alert">${esc(uiMessage(error))}</p>` : ''}${banner}
<div class="panel"><form method="post" action="/auth/links"><input type="hidden" name="csrf" value="${esc(csrf)}">
<label for="link-name">이름</label><input id="link-name" name="name" maxlength="80" placeholder="예: 내 ChatGPT 연동" required>
<label for="link-mode">접근 권한</label><select id="link-mode" name="mode"><option value="read" selected>읽기 전용 (권장)</option><option value="full">전체 접근 (파일, 터미널, 플러그인)</option></select>
<label for="link-days">유효 기간</label><select id="link-days" name="days"><option value="1">1일</option><option value="7" selected>7일</option><option value="30">30일</option><option value="90">90일</option></select>
<div class="row"><button class="primary" type="submit">비공개 URL 생성</button></div></form></div>
<h2 style="margin-top:26px">활성 URL</h2>${rows}<div class="row"><a class="btn secondary" href="/brc">돌아가기</a></div>`);
}

export function apiKeysPage(keys: { prefix: string; name: string; created_at: number; last_used: number | null }[], created?: { name: string; raw: string }): string {
  const banner = created ? `<p class="ok">API 키 "${esc(created.name)}"를 생성했습니다. 지금 복사하세요. 다시 표시되지 않습니다.</p>
<label for="new-key">API 키</label><input id="new-key" class="mono" readonly value="${esc(created.raw)}" onclick="this.select()" autocomplete="off" spellcheck="false"><div class="row"><button type="button" class="secondary" data-copy="new-key">API 키 복사</button></div>
<p>인증 헤더 <code>Authorization: Bearer ${esc(created.raw.slice(0, 18))}…</code>를 <code>/mcp</code> 요청에 사용하세요.</p>` : '';
  const rows = keys.length ? `<div class="device-grid">${keys.map((k) => `<div class="device"><strong>${esc(k.name)}</strong> <code>${esc(k.prefix)}…</code> · 생성 ${ago(k.created_at)} · 최근 사용 ${ago(k.last_used)}
<form method="post" action="/auth/apikeys/revoke"><input type="hidden" name="prefix" value="${esc(k.prefix)}"><div class="actions"><button class="secondary danger" onclick="return confirm('이 키를 폐기하시겠습니까?')">폐기</button></div></form></div>`).join('')}</div>` : '<div class="empty">등록된 API 키가 없습니다.</div>';
  return layout('API keys', `<h1>API 키</h1>${banner}
<p>OAuth 대신 사용하는 장기 인증 토큰입니다. 키를 아는 사람은 등록된 기기를 제어할 수 있으므로 비밀번호처럼 보호하세요.</p>
<div class="panel"><form method="post" action="/auth/apikeys"><label for="key-name" style="margin-top:0">이름</label><input id="key-name" name="name" placeholder="MCP client" required>
<div class="row"><button class="primary" type="submit">키 생성</button></div></form></div>
<h2 style="margin-top:26px">등록된 키</h2>${rows}<div class="row"><a class="btn secondary" href="/brc">돌아가기</a></div>`);
}
