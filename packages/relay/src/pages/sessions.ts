import { formatKst } from './time.js';
import {esc,layout} from './html.js';
import type {Sessions} from '../auth/sessions.js';
const stamp=formatKst;
const hidden=(name:string,value:string)=>'<input type="hidden" name="'+esc(name)+'" value="'+esc(value)+'">';
function browserName(ua:string){
 const os=/Windows/i.test(ua)?'Windows':/Android/i.test(ua)?'Android':/iPhone|iPad/i.test(ua)?'iOS':/Macintosh/i.test(ua)?'macOS':/Linux/i.test(ua)?'Linux':'알 수 없는 기기';
 const browser=/Edg\//i.test(ua)?'Edge':/Firefox\//i.test(ua)?'Firefox':/Chrome\//i.test(ua)?'Chrome':/Safari\//i.test(ua)?'Safari':'기타 브라우저';
 return os+' · '+browser;
}
export function sessionsPage(rows:ReturnType<Sessions['list']>,policy:{idle:number;max:number},csrf:string,mfa:boolean,notice='',error=false):string{
 const form=(action:string,id:string,button:string)=>'<form method="post" action="/auth/security/sessions">'+hidden('csrf',csrf)+hidden('action',action)+(id?hidden('id',id):'')+'<button class="secondary danger" type="submit">'+esc(button)+'</button></form>';
 const list=rows.map(r=>'<div class="panel"><div class="section-head"><div><h2>'+esc(browserName(r.browser))+'</h2><p>'+esc(r.ip||'IP 확인 불가')+'</p></div>'+(r.current?'<span class="pill ok">현재 세션</span>':'')+'</div><p>로그인: '+esc(stamp(r.createdAt))+'<br>최근 활동: '+esc(stamp(r.lastAt))+'<br>만료 예정: '+esc(stamp(r.expiresAt))+'</p>'+form('revoke',r.id,r.current?'현재 세션 종료':'세션 종료')+'</div>').join('');
 const select=(name:string,values:number[],current:number,unit:string)=>'<select id="'+name+'" name="'+name+'">'+values.map(v=>'<option value="'+v+'"'+(v===current?' selected':'')+'>'+v+unit+'</option>').join('')+'</select>';
 return layout('로그인 세션 관리','<h1>로그인 세션 관리</h1><p>브라우저 로그인만 관리합니다. MCP 연결과 등록 기기는 유지됩니다. 시간은 한국 시간입니다.</p>'+(notice?'<p role="'+(error?'alert':'status')+'" class="'+(error?'err':'ok')+'">'+esc(notice)+'</p>':'')+'<div class="panel"><h2>세션 유지 시간</h2><p>미사용 '+policy.idle+'분 · 최대 '+policy.max+'시간 · 동시 로그인 최대 10개</p><details><summary>유지 시간 변경</summary><form method="post" action="/auth/security/sessions">'+hidden('csrf',csrf)+hidden('action','policy')+'<label for="idle">미사용 만료 시간</label>'+select('idle',[15,30,60],policy.idle,'분')+'<label for="max">최대 로그인 유지 시간</label>'+select('max',[4,8,12,24],policy.max,'시간')+'<label for="session-password">현재 비밀번호</label><input id="session-password" name="password" type="password" autocomplete="current-password" required>'+(mfa?'<label for="session-factor">새 인증번호 또는 복구 코드</label><input id="session-factor" name="factor" autocomplete="one-time-code" maxlength="32" required>':'')+'<p>변경한 정책은 기존 세션에도 적용됩니다. 세션이 10개를 초과하면 가장 오래된 로그인부터 종료됩니다.</p><div class="row"><button class="primary">저장</button></div></form></details></div><h2>로그인 중인 세션 ('+rows.length+'개)</h2>'+list+'<div class="panel"><h2>여러 세션 종료</h2><div class="row">'+form('others','','다른 모든 세션 종료')+form('all','','모든 세션 종료')+'</div></div><a class="btn secondary" href="/brc">사용자 작업 공간</a>','narrow','ko');
}
