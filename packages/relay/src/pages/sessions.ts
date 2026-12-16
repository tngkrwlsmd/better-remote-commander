import { formatKst } from './time.js';
import {esc} from './html.js';
import {IDLE_OPTIONS,type Sessions} from '../auth/sessions.js';
const stamp=formatKst;
const hidden=(name:string,value:string)=>'<input type="hidden" name="'+esc(name)+'" value="'+esc(value)+'">';
function browserName(ua:string){
 const os=/Windows/i.test(ua)?'Windows':/Android/i.test(ua)?'Android':/iPhone|iPad/i.test(ua)?'iOS':/Macintosh/i.test(ua)?'macOS':/Linux/i.test(ua)?'Linux':'알 수 없는 기기';
 const browser=/Edg\//i.test(ua)?'Edge':/Firefox\//i.test(ua)?'Firefox':/Chrome\//i.test(ua)?'Chrome':/Safari\//i.test(ua)?'Safari':'기타 브라우저';
 return os+' · '+browser;
}
export function sessionsPanel(rows:ReturnType<Sessions['list']>,policy:{idle:number},csrf:string,notice='',error=false):string{
 const form=(action:string,id:string,button:string)=>'<form method="post" action="/auth/security/sessions">'+hidden('csrf',csrf)+hidden('action',action)+(id?hidden('id',id):'')+'<button class="secondary danger" type="submit">'+esc(button)+'</button></form>';
 const list=rows.map(r=>'<div class="panel"><div class="section-head"><div><h3>'+esc(browserName(r.browser))+'</h3><p>'+esc(r.ip||'IP 확인 불가')+'</p></div>'+(r.current?'<span class="pill ok">현재 세션</span>':'')+'</div><p>로그인: '+esc(stamp(r.createdAt))+'<br>최근 활동: '+esc(stamp(r.lastAt))+'<br>만료 예정: '+esc(r.expiresAt===null?'무제한':stamp(r.expiresAt))+'</p>'+form('revoke',r.id,r.current?'현재 세션 종료':'세션 종료')+'</div>').join('');
 const idleLabel=(v:number)=>v===0?'무제한':v+'분';
 const select='<select id="idle" name="idle">'+IDLE_OPTIONS.map(v=>'<option value="'+v+'"'+(v===policy.idle?' selected':'')+'>'+idleLabel(v)+'</option>').join('')+'</select>';
 return '<section id="login-sessions" aria-labelledby="login-sessions-heading"><h2 id="login-sessions-heading">로그인 세션 관리</h2><p>브라우저 로그인만 관리합니다. MCP 연결과 등록 기기는 유지됩니다. 시간은 한국 시간입니다.</p>'+(notice?'<p role="'+(error?'alert':'status')+'" class="'+(error?'err':'ok')+'">'+esc(notice)+'</p>':'')+'<div class="panel"><h3>세션 유지 시간</h3><p>미사용 '+idleLabel(policy.idle)+' · 동시 로그인 최대 10개</p><details><summary>유지 시간 변경</summary><form method="post" action="/auth/security/sessions">'+hidden('csrf',csrf)+hidden('action','policy')+'<label for="idle">미사용 만료 시간</label>'+select+'<p>변경한 정책은 기존 세션에도 적용됩니다. 세션이 10개를 초과하면 가장 오래된 로그인부터 종료됩니다.</p><div class="row"><button class="primary">저장</button></div></form></details></div><h3>로그인 중인 세션 ('+rows.length+'개)</h3>'+list+'<div class="panel"><h3>여러 세션 종료</h3><div class="row">'+form('others','','다른 모든 세션 종료')+form('all','','모든 세션 종료')+'</div></div></section>';
}
