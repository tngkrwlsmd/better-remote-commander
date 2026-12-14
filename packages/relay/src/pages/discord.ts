import { formatKst } from './time.js';
import {esc,layout} from './html.js';
import {groups, type DiscordAlerts} from '../auth/discord.js';
type View=ReturnType<DiscordAlerts['view']>;
const stamp=(v:View)=>v.lastAt?formatKst(v.lastAt)+' (한국 시간)':'';
const delivery=(v:View)=>!v.lastAt?'실제 메시지 수신 여부는 아직 확인되지 않았습니다. 테스트 알림을 보내 수신 여부를 확인하세요.':v.lastStatus==='success'?'최근 알림 전송 성공 · '+stamp(v):v.lastStatus==='limited'?'최근 알림 전송이 상대 서비스의 요청 제한으로 보류되었습니다. · '+stamp(v):'최근 알림 전송 실패 · '+stamp(v);
export function notificationPanel(v:View):string{
 const title=!v.configured?'수신 주소 미등록':v.enabled?'알림 연동 및 자동 전송 사용 중':'수신 주소 저장됨 · 자동 전송 꺼짐';
 const detail=!v.configured?'알림 수신 주소를 등록하면 선택한 보안 이벤트를 외부로 전달합니다.':!v.enabled?'주소는 저장되어 있습니다. 자동 알림을 켜야 보안 이벤트가 전달됩니다.':!v.lastAt?'자동 알림이 켜져 있습니다. 실제 수신은 테스트 전송으로 확인하세요.':delivery(v);
 return '<div class="panel" role="status" aria-live="polite"><h2>외부 보안 알림</h2><p class="'+(v.enabled?'ok':'muted')+'">'+esc(title)+'</p><p>'+esc(detail)+'</p><div class="row"><a class="btn secondary" href="/auth/security/notifications">알림 설정 열기</a></div></div>';
}
export function notificationPage(v:View,csrf:string,mfa:boolean,notice=''):string{
 const hidden='<input type="hidden" name="csrf" value="'+esc(csrf)+'">';
 const auth=(id:string)=>'<label for="'+id+'-pw">현재 관리자 비밀번호</label><input id="'+id+'-pw" name="password" type="password" autocomplete="current-password" required>'+(mfa?'<label for="'+id+'-factor">새 인증번호 또는 복구 코드</label><input id="'+id+'-factor" name="factor" autocomplete="one-time-code" maxlength="32" required>':'');
 const checks=groups.map(([id,label,n])=>'<label style="display:flex;align-items:center;gap:9px;padding:9px 11px;border:1px solid var(--border,#334);border-radius:8px"><input type="checkbox" name="events" value="'+id+'"'+(v.selected.includes(id)?' checked':'')+'> <span>'+esc(label)+(n>1?' (5분 내 '+n+'건 이상)':'')+'</span></label>').join('');
 const badge=!v.configured?'미등록':v.enabled?'연동 완료 · 자동 알림 사용 중':'주소 저장됨 · 자동 알림 꺼짐';
 const color=!v.configured?'#aab6bf':v.enabled?'#62d9c6':'#e7b86a';
 const summary=!v.configured?'수신 주소가 아직 등록되지 않았습니다.':!v.enabled?'수신 주소는 저장되어 있지만 자동 알림이 꺼져 있습니다.':'수신 주소 등록이 완료되었고 자동 보안 알림이 켜져 있습니다.';
 const confirmation=v.configured?delivery(v):'주소를 저장한 뒤 테스트 알림을 보내 실제 수신 여부를 확인하세요.';
 const status='<section class="panel" role="status" aria-live="polite" ><div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><h2 style="margin:0">'+(v.configured?'알림 수신 주소 등록 완료':'알림 수신 주소 등록 필요')+'</h2><span style="border:1px solid '+color+';border-radius:999px;padding:7px 13px;color:'+color+';font-weight:700">'+badge+'</span></div><p style="font-size:1.04rem;margin:12px 0 6px"><strong>'+summary+'</strong></p><p style="margin:0">'+confirmation+'</p></section>';
 const targetPanel=v.configured
  ?'<div class="panel"><h2>알림 대상</h2><p>받고 싶은 보안 알림만 선택한 뒤 저장하세요. <strong>수신 주소와 자동 알림 사용 상태는 변경되지 않습니다.</strong></p><p class="muted">현재 '+v.selected.length+'개 항목이 선택되어 있습니다. 모두 해제하면 알림 전송을 일시적으로 받지 않습니다.</p><form method="post" action="/auth/security/notifications">'+hidden+'<input type="hidden" name="action" value="targets"><fieldset style="border:1px solid var(--border,#334);border-radius:10px;padding:14px;margin:14px 0"><legend>받을 보안 알림</legend><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:8px">'+checks+'</div></fieldset><div class="row"><button class="primary" type="submit">알림 대상만 저장</button></div></form></div>'
  :'<div class="panel"><h2>알림 대상</h2><p>먼저 수신 주소를 등록하면 받고 싶은 보안 알림을 여기서 선택할 수 있습니다.</p></div>';
 const savePanel='<div class="panel"><h2>수신 주소 및 자동 알림</h2><form method="post" action="/auth/security/notifications">'+hidden+'<input type="hidden" name="action" value="save"><label for="notification-url">알림 수신 주소</label><input id="notification-url" name="webhook" type="password" autocomplete="off" maxlength="512" '+(v.configured?'placeholder="새 주소를 입력하면 변경됩니다. 기존 주소를 유지하려면 비워 두세요"':'placeholder="알림을 받을 서비스에서 발급한 HTTPS 주소" required')+'><p class="muted">등록한 주소는 암호화하여 저장하며 화면에는 다시 표시하지 않습니다.</p><label style="display:flex;align-items:center;gap:9px;margin-top:14px"><input type="checkbox" name="enabled" value="yes"'+(v.enabled?' checked':'')+'> <strong>자동 보안 알림 사용</strong></label><p class="muted">같은 유형의 알림은 5분 간격으로 제한됩니다. 알림에는 비밀번호, 인증 코드, 복구 코드 및 IP 주소를 포함하지 않습니다.</p>'+auth('save')+'<div class="row"><button class="primary" type="submit">수신 설정 저장</button></div></form></div>';
 const verifyPanel=v.configured?'<div class="panel"><h2>수신 확인</h2><p>테스트 알림을 보내 등록한 수신처에 실제 메시지가 도착하는지 확인하세요.</p><form method="post" action="/auth/security/notifications">'+hidden+'<input type="hidden" name="action" value="test"><button class="primary" type="submit">테스트 알림 보내기</button></form></div><div class="panel"><details><summary>수신 주소 삭제</summary><p class="err">삭제하면 외부 보안 알림이 중단됩니다.</p><form method="post" action="/auth/security/notifications">'+hidden+'<input type="hidden" name="action" value="delete">'+auth('delete')+'<div class="row"><button class="danger" type="submit">수신 주소 삭제</button></div></form></details></div>':'';
 return layout('보안 알림 설정','<h1>보안 알림 설정</h1>'+(notice?'<div class="panel" role="status"><p style="margin:0">'+esc(notice)+'</p></div>':'')+status+targetPanel+savePanel+verifyPanel+'<a class="btn secondary" href="/auth/security">보안으로 돌아가기</a>','wide','ko');
}
