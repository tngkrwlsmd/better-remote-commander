import { createRequire } from 'node:module';
import { esc, layout } from './html.js';
import type { EventFilter, SecurityEvent } from '../auth/security.js';
const require = createRequire(import.meta.url);
const QRCode = require('../vendor/qrcode/index.cjs') as new (version:number,level:number)=>{addData(s:string):void;make():void;getModuleCount():number;isDark(r:number,c:number):boolean};
export function authenticatorUri(seed:string, account:string):string {
  if(!/^[A-Z2-7]{32}$/.test(seed))throw Error('Invalid TOTP seed');
  const issuer='Better Remote Commander';
  const label=encodeURIComponent(issuer)+':'+encodeURIComponent(account.slice(0,80));
  return 'otpauth://totp/'+label+'?secret='+seed+'&issuer='+encodeURIComponent(issuer)+'&algorithm=SHA1&digits=6&period=30';
}
export function authenticatorQr(seed:string,account:string):string {
  const qr=new QRCode(-1,0);qr.addData(authenticatorUri(seed,account));qr.make();
  const n=qr.getModuleCount(),size=n+8;let path='';
  for(let row=0;row<n;row++)for(let col=0;col<n;col++)if(qr.isDark(row,col))path+='M'+(col+4)+' '+(row+4)+'h1v1h-1z';
  const svg='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+size+' '+size+'" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h'+size+'v'+size+'H0z"/><path fill="#000" d="'+path+'"/></svg>';
  return 'data:image/svg+xml;base64,'+Buffer.from(svg).toString('base64');
}
const hidden=(name:string,value:string)=>'<input type="hidden" name="'+esc(name)+'" value="'+esc(value)+'">';
const select=(name:string,value:string,options:[string,string][])=>'<select name="'+esc(name)+'" aria-label="'+esc(({review:'보안 이벤트 분류',mode:'접근 수준',device_scope:'기기 범위',status:'결과',period:'기간'} as Record<string,string>)[name]??name)+'">'+options.map(([key,label])=>'<option value="'+esc(key)+'"'+(key===value?' selected':'')+'>'+esc(label)+'</option>').join('')+'</select>';
const timeFormat=new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Seoul',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
const eventNames:Record<string,string>={
 discord_settings_auth_failed:'알림 설정 인증 실패',discord_settings_saved:'알림 설정 저장',discord_targets_saved:'알림 대상 변경',discord_removed:'알림 수신 주소 삭제',discord_test_success:'알림 테스트 전송 성공',discord_test_failed:'알림 테스트 전송 실패',
 mcp_auth_failed:'MCP 인증 실패',agent_auth_failed:'기기 인증 실패',login_failed:'로그인 실패',login_success:'로그인 성공',mfa_login_failed:'이중 인증 실패',mfa_login_success:'이중 인증 로그인 성공',mfa_enabled:'이중 인증 활성화',mfa_disabled:'이중 인증 비활성화',mfa_recovery_regenerated:'복구 코드 재발급',mfa_setup_password_failed:'설정 비밀번호 확인 실패',mfa_setup_code_failed:'인증 앱 등록 실패',mfa_change_failed:'이중 인증 변경 확인 실패',access_policy_changed:'접근 정책 변경',access_policy_password_failed:'접근 정책 비밀번호 확인 실패',login_cross_site_rejected:'다른 사이트 로그인 요청 차단',consent_csrf_rejected:'OAuth 승인 위조 방어',oauth_consent_approved:'OAuth 승인',device_pairing_started:'기기 등록 시작',device_pairing_approved:'기기 등록 승인',security_event_reviewed:'보안 이벤트 분류 변경'
};
Object.assign(eventNames,{session_logout:'로그아웃',session_revoked:'로그인 세션 종료',session_others_revoked:'다른 세션 종료',session_all_revoked:'모든 세션 종료',session_policy_changed:'세션 유지 시간 변경',session_policy_auth_failed:'세션 정책 인증 실패'});
const labelEvent=(name:string)=>eventNames[name]??(name.startsWith('rate_limit:')?'요청 횟수 제한 · '+name.slice(11):name);
const reviewOptions:[string,string][]=[['unreviewed','미확인'],['check','보안 점검'],['suspicious','의심 접근']];
function eventUrl(f:EventFilter,page:number):string{
 const p=new URLSearchParams({q:f.q,status:f.status,review:f.review,period:f.period,page:String(page)});return '/auth/security?'+p;
}
function reviewForm(e:SecurityEvent,csrf:string,filter:EventFilter):string{
 if(e.ok)return '<span class="ok">정상</span>';
 return '<form method="post" action="/auth/security/events/review" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">'+hidden('csrf',csrf)+hidden('event_id',String(e.id))+hidden('return_to',eventUrl(filter,filter.page))+select('review',e.review,reviewOptions)+'<button class="btn secondary" type="submit">저장</button></form>';
}
const password=(id:string)=>'<label for="'+id+'">현재 관리자 비밀번호</label><input id="'+id+'" name="password" type="password" autocomplete="current-password" required>';
const factor=(id:string)=>'<label for="'+id+'">새 인증번호 또는 사용하지 않은 복구 코드</label><input id="'+id+'" name="factor" autocomplete="one-time-code" maxlength="32" required>';
export function securityEventSnapshot(events:SecurityEvent[],csrf:string,filter:EventFilter,failures:number){
  const rows=events.slice(0,50).map(e=>'<tr><td>'+esc(timeFormat.format(e.ts))+'</td><td title="'+esc(labelEvent(e.event))+'">'+esc(labelEvent(e.event))+'</td><td>'+esc(e.ip)+'</td><td class="'+(e.ok?'ok':'err')+'">'+(e.ok?'성공':'차단 / 실패')+'</td><td>'+reviewForm(e,csrf,filter)+'</td></tr>').join('');
  const nav='<div class="row">'+(filter.page>1?'<a class="btn secondary" href="'+esc(eventUrl(filter,filter.page-1))+'">이전</a>':'')+'<span>'+filter.page+' 페이지</span>'+(events.length>50&&filter.page<40?'<a class="btn secondary" href="'+esc(eventUrl(filter,filter.page+1))+'">다음</a>':'')+'</div>';
 return {rows:rows||'<tr><td colspan="5">검색 결과가 없습니다.</td></tr>',nav,failures};
}
export function securityPage(enabled:boolean,remaining:number,failures:number,events:SecurityEvent[],csrf:string,notice:string,filter:EventFilter,notificationHtml='',activityCursor=0):string{
  const {rows,nav}=securityEventSnapshot(events,csrf,filter,failures);
  const mfa=enabled?'<p class="ok">활성화됨 · 남은 복구 코드 '+remaining+'개</p><details><summary>복구 코드 재발급</summary><p>기존 복구 코드는 모두 무효화됩니다.</p><form method="post" action="/auth/security/mfa-change">'+hidden('csrf',csrf)+hidden('action','regenerate')+password('regen-password')+factor('regen-factor')+'<div class="row"><button class="primary" type="submit">복구 코드 재발급</button></div></form></details><details><summary>이중 인증 비활성화</summary><p class="err">비활성화하면 관리자 로그인이 비밀번호만으로 가능해집니다.</p><form method="post" action="/auth/security/mfa-change">'+hidden('csrf',csrf)+hidden('action','disable')+password('disable-password')+factor('disable-factor')+'<label><input type="checkbox" name="confirm_disable" value="yes" required> 이중 인증을 해제합니다.</label><div class="row"><button class="danger" type="submit">이중 인증 비활성화</button></div></form></details>':
  '<p>비활성화됨 · 인증 앱을 등록해 관리자 로그인을 보호하세요.</p><form method="post" action="/auth/security/enroll">'+hidden('csrf',csrf)+password('mfa-password')+'<div class="row"><button class="primary" type="submit">인증 앱 설정</button></div></form>';
  const filters='<form method="get" action="/auth/security"><label for="security-search">이벤트 또는 IP 검색</label><input id="security-search" name="q" value="'+esc(filter.q)+'" maxlength="100" placeholder="이벤트 이름, IP 주소"><div style="display:flex;gap:12px;flex-wrap:wrap"><label>결과 '+select('status',filter.status,[['all','전체'],['failed','차단 / 실패'],['success','성공']])+'</label><label>분류 '+select('review',filter.review,[['all','전체'],...reviewOptions])+'</label><label>기간 '+select('period',filter.period,[['all','전체'],['24h','최근 24시간'],['7d','최근 7일']])+'</label></div><div class="row"><button class="primary" type="submit">검색</button><a class="btn secondary" href="/auth/security">초기화</a></div></form>';
  return layout('보안', '<h1>보안</h1>'+(notice?'<p role="status">'+esc(notice)+'</p>':'')+
    '<div class="panel"><h2>이중 인증</h2>'+mfa+'</div><div class="panel"><h2>로그인 세션 관리</h2><p>로그인 중인 브라우저와 세션 유지 시간을 관리합니다.</p><a class="btn secondary" href="/auth/security/sessions">세션 관리</a></div><div class="panel"><h2>OAuth 클라이언트 접근 권한</h2><p>읽기 전용 또는 전체 접근, 허용 기기를 설정합니다.</p><a class="btn secondary" href="/auth/security/access">접근 권한 관리</a></div>'+notificationHtml+'<div class="panel" id="security-events" data-activity-stream="/api/activity/stream" data-activity-cursor="'+activityCursor+'"><h2>보안 이벤트</h2><p data-security-failures class="'+(failures?'err':'ok')+'">최근 24시간 확인이 필요한 차단 / 실패 기록 '+failures+'건</p><p>차단 기록만으로 공격 여부를 확정할 수 없습니다. 확인한 점검 기록과 의심 접근을 분류하세요.</p>'+filters+'<p data-live-status class="muted" aria-live="polite">실시간 연결 준비 중</p><div class="table-wrap"><table><thead><tr><th>시간 (KST)</th><th>이벤트</th><th>IP</th><th>결과</th><th>분류</th></tr></thead><tbody data-activity-body>'+(rows||'<tr><td colspan="5">검색 결과가 없습니다.</td></tr>')+'</tbody></table></div><div data-event-nav>'+nav+'</div></div><script src="/assets/activity.js" defer></script>','wide','ko');
}
export function enrollPage(seed:string,csrf:string,notice='',account='admin'):string {
 const qr=authenticatorQr(seed,account);
 return layout('인증 앱 설정','<h1>인증 앱 설정</h1><p>인증 앱에서 QR 코드를 스캔하세요.</p><div style="text-align:center"><img alt="인증 앱 등록 QR 코드" src="'+esc(qr)+'" width="240" height="240" style="max-width:100%;height:auto;background:white;image-rendering:pixelated"></div><details><summary>직접 등록</summary><p>시간 기반 인증 · SHA-1 · 6자리 · 30초</p><p>등록 키: <code>'+esc(seed)+'</code></p></details><p>설정은 10분 후 만료됩니다. QR 코드와 등록 키를 공유하지 마세요.</p>'+(notice?'<p role="alert" class="err">'+esc(notice)+'</p>':'')+'<form method="post" action="/auth/security/confirm">'+hidden('csrf',csrf)+'<label for="mfa-code">인증 앱의 6자리 코드</label><input id="mfa-code" name="factor" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required><div class="row"><button class="primary" type="submit">이중 인증 활성화</button><a class="btn secondary" href="/auth/security">취소</a></div></form>','auth','ko');
}
export function recoveryPage(codes:string[],regenerated=false):string {
 return layout('복구 코드 저장','<h1>'+(regenerated?'복구 코드 재발급 완료':'이중 인증 활성화 완료')+'</h1><p>다음 일회용 복구 코드를 안전한 곳에 저장하세요. 각 코드는 인증번호 대신 한 번 사용할 수 있습니다. 다시 표시되지 않습니다.</p><pre id="recovery-codes">'+esc(codes.join('\n'))+'</pre><button type="button" class="secondary" data-copy="recovery-codes">복구 코드 복사</button><p>이전 브라우저 세션은 만료되었습니다. 기존 MCP 연결과 등록된 기기는 유지됩니다.</p><div class="row"><a class="btn primary" href="/auth/security">계속</a></div>','auth','ko');
}
export function accessPage(clients:{id:string;name:string;policy:{mode:'read'|'full';deviceIds:string[]|null}}[],devices:{id:string;name:string}[],csrf:string,notice=''):string{
 const panels=clients.map(c=>'<div class="panel"><h2>'+esc(c.name)+'</h2><form method="post" action="/auth/security/access">'+hidden('csrf',csrf)+hidden('client_id',c.id)+'<label>접근 수준</label>'+select('mode',c.policy.mode,[['full','전체 접근'],['read','읽기 전용']])+'<label>기기 범위</label>'+select('device_scope',c.policy.deviceIds===null?'all':'selected',[['all','등록된 모든 기기'],['selected','선택한 기기만']])+devices.map(d=>'<label><input type="checkbox" name="device_ids" value="'+esc(d.id)+'"'+(c.policy.deviceIds===null||c.policy.deviceIds.includes(d.id)?' checked':'')+'> '+esc(d.name)+'</label>').join('')+'<label>현재 관리자 비밀번호</label><input type="password" name="password" aria-label="현재 관리자 비밀번호" autocomplete="current-password" required><div class="row"><button class="primary" type="submit">접근 정책 저장</button></div></form></div>').join('');
 return layout('클라이언트 접근 권한','<h1>OAuth 클라이언트 접근 권한</h1><p>읽기 전용은 명령 실행, 파일 수정, 플러그인 실행을 차단합니다. 선택한 기기가 없으면 기기 접근이 차단됩니다. 변경은 다음 요청부터 적용됩니다.</p>'+(notice?'<p role="status">'+esc(notice)+'</p>':'')+(panels||'<p>등록된 클라이언트가 없습니다.</p>')+'<a class="btn secondary" href="/auth/security">보안으로 돌아가기</a>','wide','ko');
}
