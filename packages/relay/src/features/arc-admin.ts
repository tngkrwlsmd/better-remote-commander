import type { Express,Request,Response,RequestHandler } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { LoginLimiter } from '../auth/rate-limit.js';
import { layout,esc } from '../pages/html.js';
import { arcInventory,when,table,pill } from '../pages/console.js';

type ArcOptions = {
 app:Express;db:DatabaseSync;requireLogin:RequestHandler;requireAdmin:RequestHandler;requireCsrf:RequestHandler;rateLimit:RequestHandler;
 crossSite:(req:Request)=>boolean;csrf:(req:Request)=>string;
 mfaEnabled:()=>boolean;reauth:(password:string,factor:string)=>boolean;audit:(kind:string,ip:string,ok:boolean)=>void;
};
import { createUnregisterSchema,pendingRemoval,requestRemoval,forceRemoval } from './device-unregister.js';
const PATH='/admin/arc';
const str=(v:unknown)=>typeof v==='string'?v:'';
const e=esc;
function arcPage(db:DatabaseSync,csrf:string,mfa:boolean,notice='',error=false):string {
 const inventory=arcInventory(db);
 const hidden=(action:string,id='')=>'<input type="hidden" name="csrf" value="'+e(csrf)+'"><input type="hidden" name="action" value="'+e(action)+'">'+(id?'<input type="hidden" name="device_id" value="'+e(id)+'">':'');
 const auth=()=>'<label>관리자 비밀번호<input type="password" name="password" autocomplete="current-password" required></label>'+(mfa?'<label>새 OTP 또는 복구 코드<input type="password" name="factor" autocomplete="one-time-code" required></label>':'');
 const form=(action:string,id:string,fields:string,button:string,danger=false)=>'<form method="post" action="'+PATH+'">'+hidden(action,id)+fields+auth()+'<div class="row"><button type="submit" class="'+(danger?'secondary danger':'primary')+'">'+e(button)+'</button></div></form>';
 const confirm='<label><input type="checkbox" name="confirm" value="yes" required> 등록 정보 삭제 확인</label>';
 const rows=inventory.map(d=>{
  const pending=!!pendingRemoval(db,'arc',d.device_id);
  const controls=pending?'<p>등록 해제 대기 · 앱의 정리 완료 응답을 기다립니다.</p><details><summary>강제 해제 (앱 정보 미확인)</summary>'+form('reverse-force-delete',d.device_id,confirm,'강제 해제',true)+'</details>':
   '<details><summary>'+ (d.enabled?'비활성화':'활성화') +'</summary>'+form(d.enabled?'reverse-disable':'reverse-enable',d.device_id,'',d.enabled?'비활성화':'활성화',!!d.enabled)+'</details>'+
   '<details><summary>등록 삭제</summary><p>기기의 파일과 설정은 삭제하지 않습니다.</p>'+form('reverse-delete',d.device_id,confirm,'등록 삭제',true)+'</details>';
  return '<tr><td>'+e(d.name)+'</td><td>'+e(d.username)+'</td><td>'+ (d.online===null?'<span class="pill muted">미확인</span>':pill(d.online,'온라인','오프라인'))+'</td><td>'+(pending?'<span class="pill muted">등록 해제 대기</span>':pill(!!d.enabled,'활성','비활성'))+'</td><td>'+e(when(d.lastSeen))+'</td><td><button type="button" class="secondary" data-dialog="arc-'+e(d.device_id)+'">관리</button><dialog id="arc-'+e(d.device_id)+'"><h2>'+e(d.name)+'</h2>'+controls+'<form method="dialog"><button class="secondary">닫기</button></form></dialog></td></tr>';
 });
 const online=inventory.filter(d=>d.online===true).length,offline=inventory.filter(d=>d.online===false).length;
 return layout('ARC 기기 관리','<h1>ARC 기기 관리</h1>'+(notice?'<p class="'+(error?'err':'ok')+'" role="status">'+e(notice)+'</p>':'')+'<div class="grid admin-stats section"><div class="panel stat">등록 기기<strong>'+inventory.length+'</strong></div><div class="panel stat">온라인<strong>'+online+'</strong></div><div class="panel stat">오프라인<strong>'+offline+'</strong></div><div class="panel stat">연결 미확인<strong>'+(inventory.length-online-offline)+'</strong></div></div><div class="section"><h2>전체 등록 기기</h2><p class="muted">연결 상태는 확인된 ARC Relay 연결 정보입니다. 등록 상태는 접근 허용 여부입니다.</p>'+'<div class="arc-inventory">'+table(['기기 이름','소유 계정','연결 상태','등록 상태','최근 연결 확인','관리'],rows)+'</div></div>','wide');
}
function parseAction(body:Record<string,unknown>):{kind:string;id:string}|null{
 const kind=str(body.action),id=str(body.device_id);
 if(!/^[A-Za-z0-9_-]{1,80}$/.test(id))return null;
 if(kind==='reverse-enable'||kind==='reverse-disable'||(['reverse-delete','reverse-force-delete'].includes(kind)&&body.confirm==='yes'))return {kind,id};
 return null;
}
export function registerArcAdminRoutes(o:ArcOptions):void {
 createUnregisterSchema(o.db);
 const failures=new LoginLimiter(5,5*60_000);
 const render=(req:Request,res:Response,notice='',status=200)=>{
  try{return res.status(status).type('html').send(arcPage(o.db,o.csrf(req),o.mfaEnabled(),notice,status>=400));}
  catch{return res.status(503).type('html').send(layout('ARC 기기 관리','<p class="err">등록 정보를 불러올 수 없습니다.</p><a href="/admin">돌아가기</a>'));}
 };
 o.app.get(PATH,o.requireLogin,o.requireAdmin,(req,res)=>render(req,res,req.query.updated==='1'?'변경 사항을 저장했습니다.':''));
 o.app.post(PATH,o.requireLogin,o.requireAdmin,o.requireCsrf,o.rateLimit,async(req,res)=>{
  if(o.crossSite(req)){o.audit('arc_admin_origin_rejected',req.ip??'',false);return render(req,res,'요청 출처를 확인할 수 없습니다.',403);}
  const action=parseAction(req.body??{});
  if(!action)return render(req,res,'요청 내용을 확인하세요.',400);
  const rateKey='arc-admin:'+ (req.ip??'unknown');
  if(failures.locked(rateKey)||failures.locked('global'))return render(req,res,'인증 시도 횟수를 초과했습니다.',429);
  let verified=false;
  try{verified=o.reauth(str(req.body?.password),str(req.body?.factor).trim());}catch{}
  if(!verified){
   failures.fail(rateKey);failures.fail('global');o.audit('arc_admin_auth_failed',req.ip??'',false);
   return render(req,res,'비밀번호 또는 새 인증번호를 확인하세요.',403);
  }
  failures.ok(rateKey);failures.ok('global');
  try{
   const {kind,id}=action;
   const d=o.db.prepare('SELECT user_id FROM arc_reverse_devices WHERE device_id=?').get(id) as {user_id:string}|undefined;
   if(!d)throw Error('device_missing');
   if(kind==='reverse-delete'){if(!requestRemoval(o.db,'arc',id,d.user_id))throw Error('device_missing');}
   else if(kind==='reverse-force-delete'){if(!forceRemoval(o.db,'arc',id,d.user_id))throw Error('device_missing');}
   else{
    if(pendingRemoval(o.db,'arc',id))throw Error('unregister_pending');
    o.db.prepare('UPDATE arc_reverse_devices SET enabled=? WHERE device_id=?').run(kind==='reverse-enable'?1:0,id);
   }
  }catch{
   o.audit('arc_admin_change_failed',req.ip??'',false);
   return render(req,res,'변경하지 못했습니다. 장치 정보, 권한 또는 중복 등록을 확인하세요.',400);
  }
  o.audit('arc_admin_'+action.kind.replace(/-/g,'_'),req.ip??'',true);
  return res.redirect(303,PATH+'?updated=1');
 });
}
