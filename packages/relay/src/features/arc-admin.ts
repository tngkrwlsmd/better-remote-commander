import type { Express,Request,Response,RequestHandler } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { LoginLimiter } from '../auth/rate-limit.js';
import { layout,esc } from '../pages/html.js';

type Device = {device_id:string;user_id:string;username:string;name:string;host:string;port:number;enabled:number};
type Grant = {device_id:string;resource_path:string;is_default:number};
type User = {id:string;username:string};
type ArcOptions = {
 app:Express;db:DatabaseSync;dbPath:string;requireLogin:RequestHandler;requireAdmin:RequestHandler;requireCsrf:RequestHandler;rateLimit:RequestHandler;
 crossSite:(req:Request)=>boolean;csrf:(req:Request)=>string;
 mfaEnabled:()=>boolean;reauth:(password:string,factor:string)=>boolean;audit:(kind:string,ip:string,ok:boolean)=>void;
};
const PATH='/admin/arc';
const resources=['/arc/mcp','/arc-emulator/mcp'];
const labels:Record<string,string>={'/arc/mcp':'ARC','/arc-emulator/mcp':'에뮬레이터 호환'};
const str=(v:unknown)=>typeof v==='string'?v:'';
const readDevices=(db:DatabaseSync)=>db.prepare('SELECT d.device_id,d.user_id,u.username,d.name,d.host,d.port,d.enabled FROM arc_devices d JOIN users u ON u.id=d.user_id ORDER BY u.username,d.name').all() as unknown as Device[];
const readGrants=(db:DatabaseSync)=>db.prepare('SELECT device_id,resource_path,is_default FROM arc_device_grants ORDER BY resource_path').all() as unknown as Grant[];
const status=(d:Device)=>d.enabled?'<span class="pill ok">활성</span>':'<span class="pill err">비활성</span>';
const e=esc;
export function arcAdminSummary(db:DatabaseSync):string {
 try {
  const devices=readDevices(db);
  return '<div class="section"><div class="section-head"><div><h2>안드로이드 장치</h2><p>등록 '+devices.length+'대 · 활성 '+devices.filter(d=>d.enabled).length+'대</p></div><a class="btn secondary" href="'+PATH+'">ARC 장치 관리</a></div><div class="device-grid">'+(devices.map(d=>'<div class="device"><strong>'+e(d.name)+'</strong> '+status(d)+'<p class="muted">'+e(d.username)+' · '+e(d.host)+':'+e(d.port)+'</p></div>').join('')||'<div class="empty">등록된 장치가 없습니다.</div>')+'</div></div>';
 }catch{return '<div class="panel"><h2>안드로이드 장치</h2><p class="err">등록 정보를 불러올 수 없습니다.</p></div>';}
}
function options(selected=''):string{
 return resources.map(r=>'<option value="'+e(r)+'"'+(r===selected?' selected':'')+'>'+e(labels[r])+' ('+e(r)+')</option>').join('');
}
function arcPage(db:DatabaseSync,csrf:string,mfa:boolean,notice='',error=false):string {
 const devices=readDevices(db),grants=readGrants(db);
 const users=db.prepare('SELECT id,username FROM users ORDER BY username').all() as unknown as User[];
 const hidden=(action:string,id='')=>'<input type="hidden" name="csrf" value="'+e(csrf)+'"><input type="hidden" name="action" value="'+e(action)+'">'+(id?'<input type="hidden" name="device_id" value="'+e(id)+'">':'');
 const auth=()=>'<label>관리자 비밀번호<input type="password" name="password" autocomplete="current-password" required></label>'+(mfa?'<label>새 OTP 또는 복구 코드<input type="password" name="factor" autocomplete="one-time-code" required></label>':'');
 const form=(action:string,id:string,fields:string,button:string,danger=false)=>'<form method="post" action="'+PATH+'">'+hidden(action,id)+fields+auth()+'<div class="row"><button type="submit" class="'+(danger?'secondary danger':'primary')+'">'+e(button)+'</button></div></form>';
 const input=(name:string,label:string,value='',extra='')=>'<label>'+e(label)+'<input name="'+name+'" value="'+e(value)+'" '+extra+'></label>';
 const endpoint=(d?:Device)=>input('name','장치 이름',d?.name??'','maxlength="128" required')+input('host','Tailscale IPv4',d?.host??'','placeholder="100.x.x.x" required')+input('port','포트',d?String(d.port):'','type="number" min="1" max="65535" required');
 const token='<label>장치 인증 토큰<input type="password" name="token" maxlength="1024" autocomplete="new-password" required></label>';
 const defaultBox='<label><input type="checkbox" name="default" value="yes"> 기본 연결 장치로 지정</label>';
 const resourceSelect='<label>접근 경로<select name="resource">'+options()+'</select></label>';
 const cards=devices.map(d=>{
  const assigned=grants.filter(g=>g.device_id===d.device_id);
  const permissions=assigned.length?assigned.map(g=>'<li><code>'+e(g.resource_path)+'</code> '+(g.is_default?'<span class="pill ok">기본</span>':'')+'</li>').join(''):'<li>허용된 경로 없음</li>';
  return '<div class="panel"><div class="section-head"><div><h2>'+e(d.name)+'</h2><p>'+e(d.username)+' · '+e(d.host)+':'+e(d.port)+'</p></div>'+status(d)+'</div><p class="muted">장치 ID <code>'+e(d.device_id)+'</code></p><ul>'+permissions+'</ul>'+
   '<details><summary>장치 정보 수정</summary>'+form('update',d.device_id,endpoint(d),'저장')+'</details>'+
   '<details><summary>접근 경로 및 기본 장치 설정</summary><p>권한 부여 시 해당 사용자의 기존 유효 OAuth 토큰도 새 장치에 접근할 수 있습니다.</p>'+form('grant',d.device_id,resourceSelect+defaultBox,'권한 부여')+(assigned.length?form('revoke',d.device_id,'<label>해제할 경로<select name="resource">'+assigned.map(g=>'<option value="'+e(g.resource_path)+'">'+e(g.resource_path)+'</option>').join('')+'</select></label>','권한 해제',true):'')+'</details>'+
   '<details><summary>인증 토큰 교체</summary>'+form('rotate-token',d.device_id,token,'토큰 교체')+'</details>'+
   '<details><summary>'+ (d.enabled?'장치 비활성화':'장치 활성화')+'</summary>'+form(d.enabled?'disable':'enable',d.device_id,'',d.enabled?'비활성화':'활성화',!!d.enabled)+'</details>'+
   '<details><summary>장치 삭제</summary><p>등록 정보와 접근 권한이 제거됩니다. 실제 안드로이드 기기의 파일이나 설정은 삭제하지 않습니다.</p>'+form('delete',d.device_id,'<label><input type="checkbox" name="confirm" value="yes" required> 등록 정보 삭제 확인</label>','등록 삭제',true)+'</details></div>';
 }).join('');
 const registerFields='<label>소유 사용자<select name="user_id" required>'+users.map(u=>'<option value="'+e(u.id)+'">'+e(u.username)+'</option>').join('')+'</select></label>'+endpoint()+token+resourceSelect+defaultBox+'<p class="muted">소유자와 Tailscale 연결 주소가 올바른지 확인하세요.</p>';
 return layout('ARC 장치 관리','<div class="section-head"><div><h1>ARC 장치 관리</h1><p>모든 안드로이드 장치의 등록 정보와 접근 권한을 관리합니다.</p></div><a class="btn secondary" href="/admin">전체 기기</a></div>'+(notice?'<p class="'+(error?'err':'ok')+'" role="status">'+e(notice)+'</p>':'')+'<div class="panel"><details><summary>새 안드로이드 장치 등록</summary>'+form('register','',registerFields,'장치 등록')+'</details></div><div class="section"><h2>등록 장치 '+devices.length+'대</h2><p class="muted">활성 상태는 접근 허용 여부이며 실제 연결 상태를 뜻하지 않습니다.</p>'+(cards||'<div class="empty">등록된 장치가 없습니다.</div>')+'</div>','wide');
}
function parseAction(body:Record<string,unknown>):{args:string[];token:string}|null{
 const action=str(body.action),id=str(body.device_id),token=str(body.token);
 const flag=body.default==='yes'?['--default']:[];
 switch(action){
 case 'register':return {args:[action,str(body.user_id),str(body.name).trim(),str(body.host).trim(),str(body.port),str(body.resource),...flag],token};
 case 'update':return {args:[action,id,str(body.name).trim(),str(body.host).trim(),str(body.port)],token:''};
 case 'grant':return {args:[action,id,str(body.resource),...flag],token:''};
 case 'revoke':return {args:[action,id,str(body.resource)],token:''};
 case 'rotate-token':return {args:[action,id],token};
 case 'enable':case 'disable':return {args:[action,id],token:''};
 case 'delete':return body.confirm==='yes'?{args:[action,id],token:''}:null;
 default:return null;
 }
}
export function registerArcAdminRoutes(o:ArcOptions):void {
 const failures=new LoginLimiter(5,5*60_000);
 const render=(req:Request,res:Response,notice='',status=200)=>{
  try{return res.status(status).type('html').send(arcPage(o.db,o.csrf(req),o.mfaEnabled(),notice,status>=400));}
  catch{return res.status(503).type('html').send(layout('ARC 장치 관리','<p class="err">등록 정보를 불러올 수 없습니다.</p><a href="/admin">돌아가기</a>'));}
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
   const modPath=new URL('../arc-registry/manage.mjs',import.meta.url).href;
   const keyPath=new URL('../arc-registry/resolver.mjs',import.meta.url).href;
   const {manage}=await import(modPath) as {manage:(path:string,key:Buffer,args:string[],readToken:()=>string)=>unknown};
   const {loadKey}=await import(keyPath) as {loadKey:(path:string)=>Buffer};
   manage(o.dbPath,loadKey('/arc-key/key'),action.args,()=>action.token);
  }catch{
   o.audit('arc_admin_change_failed',req.ip??'',false);
   return render(req,res,'변경하지 못했습니다. 장치 정보, 권한 또는 중복 등록을 확인하세요.',400);
  }
  o.audit('arc_admin_'+action.args[0].replace(/-/g,'_'),req.ip??'',true);
  return res.redirect(303,PATH+'?updated=1');
 });
}
