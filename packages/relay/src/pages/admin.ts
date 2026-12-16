import { formatKst } from './time.js';
/** Admin dashboard pages: devices (pause/rename/delete), audit log, client edit. */
import { layout, esc, uiMessage } from './html.js';

import type { PrivacyStatus } from "brc-shared";

export interface DeviceView { privacy?: PrivacyStatus; privacyPending?:boolean; privacyOutcome?:string; device_id: string; name: string; platform: string | null; online: boolean; paused: number; unregisterPending?:boolean; last_seen: number | null; created_at: number }
export interface AuditView { service?:'BRC'|'ARC'; owner?:string; auth?:string; ts: number; device: string; client: string | null; tool: string; ok: number; ms: number | null; error: string | null }

const ago = (t: number | null) => {
  if (!t) return '기록 없음';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  return s < 60 ? `${s}초 전` : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86_400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86_400)}일 전`;
};

export interface AuditSelection { service?:string; auth?:string; result?:string; period?:string; q?:string; owner?:string }
export function auditFilters(selection:AuditSelection={},owners?:{id:string;username:string}[]):string {
  const select=(key:keyof AuditSelection,label:string,options:[string,string][])=>'<label>'+label+'<select name="'+key+'">'+options.map(([v,l])=>'<option value="'+esc(v)+'"'+((selection[key]??'')===v?' selected':'')+'>'+esc(l)+'</option>').join('')+'</select></label>';
  return '<form method="get" class="audit-filters" action="'+(owners?'/admin/audit':'/brc#activity')+'">'+
    select('service','서비스',[['','전체'],['brc','BRC'],['arc','ARC']])+
    (owners?select('owner','사용자',[['','전체'],...owners.map(u=>[u.id,u.username] as [string,string])]):'')+
    select('auth','인증 방식',[['','전체'],['oauth','OAuth'],['apikey','API 키'],['link','비공개 링크'],['admin','관리 화면']])+
    select('result','결과',[['','전체'],['success','성공'],['failed','실패 / 미확인']])+
    select('period','기간',[['','최근 7일'],['24h','최근 24시간'],['1h','최근 1시간']])+
    '<label>검색<input name="q" maxlength="80" placeholder="기기 또는 도구" value="'+esc(selection.q??'')+'"></label><button class="secondary" type="submit">조회</button></form>';
}
export function renderAuditRows(audit:AuditView[],admin=false):string {
  const stamp=formatKst;
  return audit.length?audit.map(a=>'<tr><td title="'+esc(stamp(a.ts))+' (KST)">'+esc(stamp(a.ts))+'</td><td>'+esc(a.service??'BRC')+'</td>'+(admin?'<td>'+esc(a.owner??'—')+'</td>':'')+'<td>'+esc(a.device)+'</td><td>'+esc(a.auth??'—')+'</td><td><code>'+esc(a.tool)+'</code></td><td>'+(a.error==='execution_pending_or_unknown'||a.error==='execution_unknown'?'<span class="pill muted">미확인</span>':a.ok?'<span class="pill ok">성공</span>':'<span class="pill err">실패</span>')+'</td><td>'+esc(a.ms??'—')+'</td><td class="muted mcp-audit-error">'+esc((a.error??'').slice(0,80))+'</td></tr>').join(''):'<tr><td colspan="'+(admin?9:8)+'" class="muted">호출 기록이 없습니다.</td></tr>';
}
function auditTable(rows:string,admin=false):string {
  return '<div class="panel table-wrap mcp-audit"><table><thead><tr><th>시각 (KST)</th><th>서비스</th>'+(admin?'<th>사용자</th>':'')+'<th>기기</th><th>인증</th><th>도구</th><th>결과</th><th>처리 시간 (ms)</th><th>오류</th></tr></thead><tbody data-activity-body>'+rows+'</tbody></table></div>';
}
export function allAuditPage(audit:AuditView[],selection:AuditSelection,owners:{id:string;username:string}[],arcAvailable?:boolean):string {
  return layout('MCP 호출 기록','<h1>MCP 호출 기록</h1><p>전체 사용자 · 보존 기간 7일 · 조회 결과 최신 100건</p>'+(arcAvailable===false?'<p class="err">ARC 기록을 불러오지 못했습니다.</p>':'')+auditFilters(selection,owners)+auditTable(renderAuditRows(audit,true),true),'wide');
}

/** `pluginHtml` = plugin requests + plugins sections (pages/plugins.ts), `flash` = escaped status line. */
export function adminPage(publicUrl: string, devices: DeviceView[], audit: AuditView[], stats: { total: number; failed: number; last24h: number; arcAvailable?:boolean }, pluginHtml = '', flash = '', extraHtml = '', activityCursor = 0, selection:AuditSelection={}): string {
  const devRows = devices.length ? devices.map((d) => `<div class="device"><form method="post" action="/brc/device">
<input type="hidden" name="device_id" value="${esc(d.device_id)}"><div class="device-top"><div><label for="dn-${esc(d.device_id)}" style="margin-top:0">기기 이름</label><input id="dn-${esc(d.device_id)}" name="name" value="${esc(d.name)}" maxlength="80"><p>${esc(d.platform ?? '알 수 없는 플랫폼')} · 최근 연결 ${ago(d.last_seen)}</p></div>${d.online ? '<span class="pill ok"><span class="dot"></span>온라인</span>' : '<span class="pill muted"><span class="dot"></span>오프라인</span>'}</div>
<p><code>${esc(d.device_id)}</code>${d.unregisterPending ? ' <span class="pill err">등록 해제 대기</span>' : d.paused ? ' <span class="pill err">일시 중지</span>' : ''}</p><p>개인정보 보호: ${!d.online?'오프라인 · 확인 불가':!d.privacy?'이전 에이전트 · 확인 불가':d.privacy.mode==='normal'?'일반 모드':d.privacy.mode==='locked'?'접근 차단':'보호형 유지보수'} · 모델: ${!d.online||!d.privacy?'확인 불가':d.privacy.model==='off'?'사용 안 함':d.privacy.state==='ready'?'Newmean Large · 준비됨':'Newmean Large · 사용 불가'}</p>${d.privacyPending?'<p>기기에서 60초 안에 승인하세요. 백그라운드 실행 중이면 서비스 계정의 터미널에서 <code>brc-agent --review-model</code>을 실행하세요.</p>':d.privacyOutcome==='denied'?'<p>변경 승인 거부 또는 기기 사용 중</p>':d.privacyOutcome==='failed'?'<p>변경 실패 · 모델 상태를 확인하세요.</p>':d.privacyOutcome==='timeout'?'<p>변경 확인 시간 초과 · 기기 상태 확인 필요</p>':''}${d.online&&d.privacy?.canChange&&!d.privacyPending&&!d.unregisterPending?'<div class="actions"><button class="secondary" name="action" value="privacy-large">AI 모델 사용</button><button class="secondary" name="action" value="privacy-off">AI 모델 끄기</button></div><p>이 기기에서 직접 승인해야 적용됩니다. 백그라운드 실행 시 <code>brc-agent --review-model</code>로 확인하세요.</p>':''}<div class="actions">${d.unregisterPending ? `<a class="btn secondary" href="/brc/device/unregister?device_id=${esc(encodeURIComponent(d.device_id))}">등록 해제 상태</a>` : `<button class="secondary" name="action" value="rename">이름 저장</button><button class="secondary" name="action" value="${d.paused ? 'resume' : 'pause'}">${d.paused ? '재개' : '일시 중지'}</button><a class="btn secondary danger" href="/brc/device/unregister?device_id=${esc(encodeURIComponent(d.device_id))}">등록 해제</a>`}</div></form></div>`).join('') : '<div class="empty">등록된 기기가 없습니다.</div>';

  const auditRows = renderAuditRows(audit);

  return layout('BRC · 내 컴퓨터', `<div class="section-head"><div><h1>BRC · 내 컴퓨터</h1><p>기기, 인증정보, 최근 MCP 활동을 관리합니다.</p></div><div class="row" style="margin-top:0"><a class="btn primary" href="/device/verify">컴퓨터 등록</a></div></div>
<div class="panel"><p class="muted">MCP 연결 주소</p><p><code id="admin-mcp">${esc(publicUrl)}/mcp</code></p><button type="button" class="secondary" data-copy="admin-mcp">주소 복사</button></div>
<div class="grid section"><div class="panel stat"><span class="muted">전체 호출</span><strong data-live-total>${stats.total}</strong></div><div class="panel stat"><span class="muted">최근 24시간</span><strong data-live-last24>${stats.last24h}</strong></div><div class="panel stat"><span class="muted">실패한 호출</span><strong data-live-failed class="${stats.failed ? 'err' : ''}">${stats.failed}</strong></div></div>
${flash}${extraHtml}<div class="row"><a class="btn secondary" href="/auth/apikeys">API 키</a><a class="btn secondary" href="/auth/links">비공개 링크</a><a class="btn secondary" href="/brc/marketplace">플러그인 마켓</a></div>
<div class="section" id="devices"><div class="section-head"><div><h2>기기</h2><p>등록된 기기 ${devices.length}대</p></div></div><div class="device-grid">${devRows}</div></div>${pluginHtml}
<div class="section" id="activity" data-audit-snapshot="1" data-activity-stream="/api/activity/stream" data-activity-cursor="${activityCursor}"><div class="section-head"><div><h2>MCP 호출 기록</h2><p>최근 MCP 호출 · BRC 및 ARC · 조회 결과 최신 100건 (최대 7일)</p>${stats.arcAvailable!==undefined?'<p data-arc-audit-status class="muted">'+(stats.arcAvailable?'ARC 기록 연동 중':'ARC 감사 기록을 불러오지 못했습니다.')+'</p>':''}</div></div><p data-live-status class="muted" aria-live="polite">실시간 연결 준비 중</p>${auditFilters(selection)}${auditTable(auditRows)}</div><script src="/assets/activity.js" defer></script>`, 'wide');
}

export function unregisterDevicePage(dev:{device_id:string;name:string},online:boolean,pending:{canCancel:boolean}|null,csrf:string,notice=''):string {
 const form=(action:string,label:string)=>'<form method="post" action="/brc/device/unregister"><input type="hidden" name="csrf" value="'+esc(csrf)+'"><input type="hidden" name="device_id" value="'+esc(dev.device_id)+'"><input type="hidden" name="confirm" value="yes"><button type="submit" name="action" value="'+action+'" class="secondary danger">'+label+'</button></form>';
 return layout('기기 등록 해제','<h1>기기 등록 해제</h1><div class="panel"><h2>'+esc(dev.name)+'</h2><p>'+esc(dev.device_id)+' · '+(online?'온라인':'오프라인')+'</p>'+(notice?'<p class="err" role="alert">'+esc(notice)+'</p>':'')+(pending?'<p>등록 해제 대기 중입니다. 클라이언트가 저장된 등록 정보를 정리하고 완료를 알릴 때까지 서버 등록과 연동 데이터는 유지됩니다.</p>'+(pending.canCancel?form('cancel','등록 해제 요청 취소'):'<p>클라이언트 정리가 시작됐거나 상태가 확인되지 않아 요청을 취소할 수 없습니다.</p>'):'<p>이 기기의 등록을 정말 해제하시겠습니까?</p><p>확인하면 기기 연결이 중지됩니다. 클라이언트의 등록 정보 정리 완료가 확인된 후 서버 등록과 관련 연결 권한을 제거합니다. 기기의 사용자 파일은 삭제하지 않습니다.</p>'+form('request','등록 해제'))+'<div class="row"><a class="btn secondary" href="/brc">'+(pending?'기기 목록':'취소')+'</a></div></div>','narrow');
}

export interface ConnectionLinkView { id: string; name: string; mode: 'read' | 'full'; created_at: number; expires_at: number }
const until = (t: number) => formatKst(t)+' (KST)';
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
