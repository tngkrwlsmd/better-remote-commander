import type { Express,Request,Response,RequestHandler } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { layout,esc } from '../pages/html.js';
import { arcInventory,when,table,pill } from '../pages/console.js';

type ArcOptions = {
 app:Express;db:DatabaseSync;requireLogin:RequestHandler;requireAdmin:RequestHandler;requireCsrf:RequestHandler;rateLimit:RequestHandler;
 crossSite:(req:Request)=>boolean;csrf:(req:Request)=>string;
 audit:(kind:string,ip:string,ok:boolean)=>void;
};
import { createUnregisterSchema,pendingRemoval,deleteRegistration } from './device-unregister.js';
const PATH='/admin/arc';
const str=(v:unknown)=>typeof v==='string'?v:'';
const e=esc;
function arcPage(db:DatabaseSync,notice='',error=false):string {
 const inventory=arcInventory(db);
 const rows=inventory.map(d=>{
  const pending=!!pendingRemoval(db,'arc',d.device_id);
  return '<tr><td>'+e(d.name)+'</td><td>'+e(d.username)+'</td><td>'+ (d.online===null?'<span class="pill muted">미확인</span>':pill(d.online,'온라인','오프라인'))+'</td><td>'+(pending?'<span class="pill muted">등록 해제 대기</span>':pill(!!d.enabled,'활성','비활성'))+'</td><td>'+e(when(d.lastSeen))+'</td><td><a class="btn secondary danger" href="'+PATH+'/delete?device_id='+e(encodeURIComponent(d.device_id))+'">등록 해제</a></td></tr>';
 });
 const online=inventory.filter(d=>d.online===true).length,offline=inventory.filter(d=>d.online===false).length;
 return layout('ARC 기기 관리','<h1>ARC 기기 관리</h1>'+(notice?'<p class="'+(error?'err':'ok')+'" role="status">'+e(notice)+'</p>':'')+'<div class="grid admin-stats section"><div class="panel stat">등록 기기<strong>'+inventory.length+'</strong></div><div class="panel stat">온라인<strong>'+online+'</strong></div><div class="panel stat">오프라인<strong>'+offline+'</strong></div><div class="panel stat">연결 미확인<strong>'+(inventory.length-online-offline)+'</strong></div></div><div class="section"><h2>전체 등록 기기</h2><p class="muted">연결 상태는 확인된 ARC Relay 연결 정보입니다. 등록 상태는 접근 허용 여부입니다.</p>'+'<div class="arc-inventory">'+table(['기기 이름','소유 계정','연결 상태','등록 상태','최근 연결 확인','관리'],rows)+'</div></div>','wide');
}
const DELETE_PATH=PATH+'/delete';
const validId=(id:string)=>/^[A-Za-z0-9_-]{1,80}$/.test(id);
function deletePage(db:DatabaseSync,id:string,csrf:string):string|null {
 const d=arcInventory(db).find(d=>d.device_id===id);
 if(!d)return null;
 return layout('ARC 기기 관리','<h1>ARC 기기 등록 해제</h1><div class="panel"><h2>'+e(d.name)+'</h2><p>이 기기의 정말 등록 해제하시겠습니까?</p><p>소유 계정: '+e(d.username)+'</p><p>서버의 연결 권한이 폐기됩니다. 기기의 파일과 설정은 삭제하지 않습니다. 다시 연결하려면 기기를 새로 등록해야 합니다.</p><form method="post" action="'+DELETE_PATH+'"><input type="hidden" name="csrf" value="'+e(csrf)+'"><input type="hidden" name="device_id" value="'+e(id)+'"><label><input type="checkbox" name="confirm" value="yes" required> 변경 내용을 확인했습니다.</label><div class="row"><button type="submit" class="danger">기기 등록 해제</button><a class="btn secondary" href="'+PATH+'">취소</a></div></form></div>','narrow');
}
export function registerArcAdminRoutes(o:ArcOptions):void {
 createUnregisterSchema(o.db);
 const render=(res:Response,notice='',status=200)=>{
  try{return res.status(status).type('html').send(arcPage(o.db,notice,status>=400));}
  catch{return res.status(503).type('html').send(layout('ARC 기기 관리','<p class="err">등록 정보를 불러올 수 없습니다.</p><a href="/admin">돌아가기</a>'));}
 };
 o.app.get(PATH,o.requireLogin,o.requireAdmin,(req,res)=>render(res,req.query.updated==='1'?'기기 등록을 해제했습니다.':''));
 o.app.get(DELETE_PATH,o.requireLogin,o.requireAdmin,(req,res)=>{
  const id=str(req.query.device_id);
  if(!validId(id))return render(res,'기기 정보를 확인하세요.',400);
  const html=deletePage(o.db,id,o.csrf(req));
  return html?res.set('Cache-Control','no-store').type('html').send(html):render(res,'등록된 기기를 찾을 수 없습니다.',404);
 });
 o.app.post(DELETE_PATH,o.requireLogin,o.requireAdmin,o.requireCsrf,o.rateLimit,(req,res)=>{
  if(o.crossSite(req)){o.audit('arc_admin_origin_rejected',req.ip??'',false);return render(res,'요청 출처를 확인할 수 없습니다.',403);}
  const id=str(req.body?.device_id);
  if(!validId(id)||req.body?.confirm!=='yes')return render(res,'등록 해제 확인이 필요합니다.',400);
  try{
   const d=o.db.prepare('SELECT user_id FROM arc_reverse_devices WHERE device_id=?').get(id) as {user_id:string}|undefined;
   if(!d)return render(res,'등록된 기기를 찾을 수 없습니다.',404);
   if(!deleteRegistration(o.db,'arc',id,d.user_id))return render(res,'등록된 기기를 찾을 수 없습니다.',404);
  }catch{
   o.audit('arc_admin_change_failed',req.ip??'',false);
   return render(res,'등록 정보를 삭제하지 못했습니다.',409);
  }
  o.audit('arc_admin_reverse_delete',req.ip??'',true);
  return res.redirect(303,PATH+'?updated=1');
 });
}
