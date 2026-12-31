import { layout,esc } from './html.js';
import { when,table } from './console.js';
import { connectionAccessCell,connectionAccessKey,connectionAccessNotice,type ConnectionAccessOptions } from './connection-access.js';
import type { SqliteStore } from '../store/sqlite.js';
type Key=ReturnType<SqliteStore['managedApiKeys']>[number];
type Grant=ReturnType<SqliteStore['oauthGrants']>[number];
const badge=(state:string,active=false)=>'<span class="pill '+(active?'ok':'muted')+'">'+esc(state)+'</span>';
const hidden=(n:string,v:string)=>'<input type="hidden" name="'+esc(n)+'" value="'+esc(v)+'">';
const action=(url:string,fields:string,label:string,confirm='이 인증 정보를 철회하시겠습니까?')=>'<form method="post" data-confirm="'+esc(confirm)+'" action="'+url+'">'+fields+'<button class="secondary danger" type="submit">'+esc(label)+'</button></form>';
const GRANT_DELETE_CONFIRM='해제된 OAuth 연결 기록을 삭제하시겠습니까?';
const GRANT_DELETE_ALL_CONFIRM='해제된 OAuth 연결 기록을 모두 삭제하시겠습니까?';
const service=(resource:string)=>{try{return new URL(resource).pathname==='/arc/mcp'?'ARC':new URL(resource).pathname==='/mcp'?'BRC':'기타';}catch{return '기타';}};
export function grantSection(rows:Grant[],admin=false,publicUrl?:string,access?:ConnectionAccessOptions):string {
 const headers=['클라이언트',...(admin?['사용자']:[]),'서비스','상태','최초 연결','최근 인증·갱신','최근 사용','액세스 만료','권한',...(access?['접근 권한']:[]),'관리'];
 const deletePath=admin?'/auth/clients/grants/delete':'/auth/connections/delete';
 const disconnectPath=admin?'/auth/clients/disconnect':'/auth/connections/disconnect';
 const clearHistory=rows.some(g=>g.revoked&&!g.disabled)?'<div class="section-head"><form method="post" data-confirm="'+GRANT_DELETE_ALL_CONFIRM+'" action="'+deletePath+'">'+hidden('all','yes')+'<button class="secondary danger" type="submit">해제 기록 전체 삭제</button></form></div>':'';
 return '<section class="section credential-table"><h2>사용자별 OAuth 연결</h2><p class="muted">활성은 유효한 접근 또는 갱신 권한이 있다는 뜻입니다. 실시간 접속 상태가 아닙니다. 일시는 한국 표준시(KST)입니다. 최초 연결 시각과 최근 인증 시각이 확인되지 않는 기존 연결은 기록 없음으로 표시합니다.</p>'+clearHistory+table(headers,rows.map(g=>{
   let name=g.client_id;try{name=JSON.parse(g.metadata).client_name||name;}catch{}
   const supported=!publicUrl||['/mcp','/arc/mcp'].some(path=>new URL(path,publicUrl).toString()===g.resource);
   const state=g.disabled?'비활성화':g.revoked?'연결 해제':!supported?'이전 연결 주소':g.active?'활성':g.expired?'만료':'유효 권한 없음';
   const fields=hidden('client_id',g.client_id)+hidden('resource',g.resource)+(admin?hidden('user_id',g.user_id):'');
   const accessCell=access?'<td>'+connectionAccessCell(access.action,access.csrf,access.views.get(connectionAccessKey(g.client_id,g.resource)))+'</td>':'';
   const manage=g.revoked&&!g.disabled?action(deletePath,fields,'기록 삭제',GRANT_DELETE_CONFIRM):!g.revoked&&!g.disabled?action(disconnectPath,fields,'연결 해제'):'—';
   return '<tr><td>'+esc(name)+'<br><small class="muted">'+esc(g.client_id)+'</small></td>'+(admin?'<td>'+esc(g.username)+'</td>':'')+'<td title="'+esc(g.resource)+'">'+service(g.resource)+'</td><td>'+badge(state,state==='활성')+'</td><td>'+esc(when(g.first_connected))+'</td><td>'+esc(when(g.last_authenticated))+'</td><td>'+esc(when(g.last_used))+'</td><td>'+esc(when(g.access_expires))+'</td><td>'+esc(g.scopes||'—')+'</td>'+accessCell+'<td>'+manage+'</td></tr>';
 }))+'</section>';
}
export function connectionsPage(rows:Grant[],publicUrl?:string,access?:ConnectionAccessOptions):string {
 return layout('OAuth 연결 관리','<h1>OAuth 연결 관리</h1>'+connectionAccessNotice(access?.notice)+grantSection(rows,false,publicUrl,access),'wide');
}
export function managedKeysPage(rows:Key[],publicUrl:string,admin=false,created?:{name:string;raw:string;service:string},selectedService='brc'):string {
 const isolated=process.env.BRC_ARC_ISOLATED==='1';
 if(isolated){rows=rows.filter(k=>k.service==='brc');selectedService='brc';}
 const endpoint=(s:string)=>publicUrl.replace(/\/$/,'')+(s==='arc'?'/arc/mcp':'/mcp');
 const banner=created?'<div class="panel" role="status"><h2>API 키 생성: '+esc(created.name)+'</h2><p>지금 복사하세요. 다시 표시되지 않습니다.</p><label for="new-key">API 키</label><input id="new-key" class="mono" readonly autocomplete="off" spellcheck="false" value="'+esc(created.raw)+'"><button type="button" class="secondary" data-copy="new-key">API 키 복사</button><p>MCP 주소: <code>'+esc(endpoint(created.service))+'</code></p><p><code>Authorization: Bearer &lt;API_KEY&gt;</code></p></div>':'';
 const create=admin?'':'<div class="panel"><form method="post" action="/auth/apikeys"><label>이름<input name="name" maxlength="80" required></label><label>대상 서비스<select name="service"><option value="brc"'+(selectedService==='brc'?' selected':'')+'>BRC</option>'+(isolated?'':'<option value="arc"'+(selectedService==='arc'?' selected':'')+'>ARC</option>')+'</select></label><label>유효 기간<select name="days"><option value="30">30일</option><option value="90">90일</option><option value="365">365일</option><option value="0">무기한(교체 권장)</option></select></label><button type="submit" class="primary">키 생성</button></form></div>';
 const headers=['이름','서비스',...(admin?['사용자']:[]),'키 식별자','생성','최근 사용','만료','상태','관리'];
 const deletePath=admin?'/admin/apikeys/delete':'/auth/apikeys/delete';
 return layout(admin?'전체 API 키 관리':'API keys','<h1>'+(admin?'전체 API 키 관리':'API 키 관리')+'</h1>'+banner+(admin?'':'<p>OAuth 없이 MCP에 연결합니다. 키는 비밀번호처럼 보호하세요.</p><p>BRC: <code>'+esc(endpoint('brc'))+'</code>'+(isolated?'':'<br>ARC: <code>'+esc(endpoint('arc'))+'</code>')+'<br><code>Authorization: Bearer &lt;API_KEY&gt;</code></p>')+create+'<section class="section credential-table">'+(rows.some(k=>k.revoked)?'<div class="section-head"><a class="btn secondary danger" href="'+deletePath+'?all=yes">폐기 기록 전체 삭제</a></div>':'')+table(headers,rows.map(k=>{
   const state=k.revoked?'폐기':k.expires_at!==null&&k.expires_at<=Date.now()?'만료':'활성';
   return '<tr><td>'+esc(k.name)+'</td><td>'+esc(k.service.toUpperCase())+'</td>'+(admin?'<td>'+esc(k.username)+'</td>':'')+'<td><code>'+esc(k.prefix)+'…</code></td><td>'+esc(when(k.created_at))+'</td><td>'+esc(when(k.last_used))+'</td><td>'+esc(k.expires_at===null?'무기한(교체 권장)':when(k.expires_at))+'</td><td>'+badge(state,state==='활성')+'</td><td>'+(!k.revoked?action(admin?'/admin/apikeys/revoke':'/auth/apikeys/revoke',hidden('prefix',k.prefix)+hidden('service',k.service)+(admin?hidden('user_id',k.user_id):''),'폐기'):'<a class="btn secondary danger" href="'+deletePath+'?'+esc(new URLSearchParams({...(admin?{user_id:k.user_id}:{}),service:k.service,prefix:k.prefix}).toString())+'">기록 삭제</a>')+'</td></tr>';
 }))+'</section>','wide');
}
