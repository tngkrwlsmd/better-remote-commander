import type { Express,Request,Response,RequestHandler } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { createHash,randomBytes } from 'node:crypto';
import type { SqliteStore } from '../store/sqlite.js';
import { layout,esc } from '../pages/html.js';
import { when } from '../pages/console.js';
import { createArcUserSyncSchema,enqueueArcUserSync } from './arc-user-sync.js';

const hash=(s:string)=>createHash('sha256').update(s).digest('hex');
const MAX_USERS=20,MAX_INVITES=10;
const COOKIE='__Host-brc-invite';
const cookieOptions={httpOnly:true,secure:true,sameSite:'lax' as const,path:'/'};
const enabled=()=>process.env.BRC_INVITES_ENABLED==='1';
const validCode=(v:unknown):v is string=>typeof v==='string'&&/^[A-Za-z0-9_-]{32}$/.test(v);
const count=(s:SqliteStore,t:'users'|'signup_invites')=>(s.db.prepare('SELECT COUNT(*) AS n FROM '+t).get() as {n:number}).n;
const activeSchema="CREATE TABLE IF NOT EXISTS signup_invites(code_hash TEXT PRIMARY KEY,created_at INTEGER NOT NULL) STRICT";
const historySchema="CREATE TABLE IF NOT EXISTS signup_invite_history(id TEXT PRIMARY KEY,code_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,signup_count INTEGER NOT NULL DEFAULT 0 CHECK(signup_count>=0),revoked_at INTEGER) STRICT";

export function createInviteSchema(db:DatabaseSync,now=Date.now()):void{
 db.exec('BEGIN IMMEDIATE');
 try{
  const legacy=db.prepare('PRAGMA table_info(signup_invites)').all().some(r=>r.name==='expires_at');
  if(legacy){
   db.exec("CREATE TABLE IF NOT EXISTS signup_invite_history(id TEXT PRIMARY KEY,code_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER,revoked_at INTEGER) STRICT; INSERT OR IGNORE INTO signup_invite_history(id,code_hash,created_at,expires_at) SELECT lower(hex(randomblob(16))),code_hash,created_at,expires_at FROM signup_invites");
   db.exec('ALTER TABLE signup_invites RENAME TO signup_invites_legacy; ALTER TABLE signup_invite_history RENAME TO signup_invite_history_legacy');
   db.exec(activeSchema+';'+historySchema);
   // Previously closed invitations must not be reactivated.
   db.prepare('INSERT INTO signup_invites SELECT a.code_hash,a.created_at FROM signup_invites_legacy a JOIN signup_invite_history_legacy h ON h.code_hash=a.code_hash WHERE a.expires_at>? AND h.expires_at>? AND h.used_at IS NULL AND h.revoked_at IS NULL').run(now,now);
   db.exec('INSERT INTO signup_invite_history(id,code_hash,created_at,signup_count,revoked_at) SELECT id,code_hash,created_at,CASE WHEN used_at IS NULL THEN 0 ELSE 1 END,revoked_at FROM signup_invite_history_legacy; DROP TABLE signup_invites_legacy; DROP TABLE signup_invite_history_legacy');
  }else db.exec(activeSchema+';'+historySchema);
  db.exec('COMMIT');
 }catch(e){db.exec('ROLLBACK');throw e;}
}
function inviteActive(store:SqliteStore,code:unknown):boolean{
 return validCode(code)&&!!store.db.prepare('SELECT 1 FROM signup_invites WHERE code_hash=?').get(hash(code));
}
export function hasSignupInvite(store:SqliteStore,req:Request):boolean{
 return enabled()&&inviteActive(store,req.cookies?.[COOKIE]);
}
type Options={app:Express;store:SqliteStore;publicOrigin:string;operatorOnly:RequestHandler;requireCsrf:RequestHandler;rateLimit:RequestHandler;linkRateLimit:RequestHandler;issueRateLimit:RequestHandler;cancelRateLimit:RequestHandler;deleteRateLimit:RequestHandler;currentUser:(r:Request)=>string|undefined;audit:(event:string,ip:string,ok:boolean)=>void};

export function registerInviteSignup(o:Options):void{
 const {app,store}=o;
 createInviteSchema(store.db);
 createArcUserSyncSchema(store.db);
 const available:RequestHandler=(_q,r,n)=>enabled()?n():r.sendStatus(404);
 type Invite={id:string;created_at:number;signup_count:number;revoked_at:number|null;active:number};
 const adminPage=(res:Response,code?:string,status=200,notice='')=>{
  const records=store.db.prepare('SELECT h.id,h.created_at,h.signup_count,h.revoked_at,EXISTS(SELECT 1 FROM signup_invites a WHERE a.code_hash=h.code_hash) active FROM signup_invite_history h ORDER BY h.created_at DESC,h.id DESC').all() as unknown as Invite[];
  const state=(v:Invite)=>v.active?'활성':v.revoked_at!==null?'취소됨':'종료됨';
  const stat=(name:string,value:string|number)=>'<div class="panel stat"><span class="muted">'+name+'</span><strong>'+value+'</strong></div>';
  const rows=records.map(v=>'<tr><td>'+esc(v.id.slice(0,12))+'</td><td><span class="pill '+(v.active?'ok':'muted')+'">'+state(v)+'</span></td><td>'+esc(when(v.created_at))+'</td><td>'+v.signup_count+'명</td><td>'+(v.active?'<a class="btn secondary danger" href="/admin/invite/cancel?id='+esc(v.id)+'">초대 취소</a>':v.revoked_at!==null?'<a class="btn secondary danger" href="/admin/invite/delete?id='+esc(v.id)+'">기록 삭제</a>':'—')+'</td></tr>').join('');
  const issued=code?'<div class="panel section" role="status"><h2>초대 링크 발급 완료</h2><p>취소하기 전까지 여러 사람이 사용할 수 있습니다. 링크는 발급 시에만 표시됩니다.</p><label for="invite-url">초대 링크</label><input id="invite-url" readonly value="'+esc(o.publicOrigin+'/auth/login#invite='+code)+'" autocomplete="off" spellcheck="false"><div class="row"><button type="button" class="primary" data-copy="invite-url">링크 복사</button></div></div>':'';
  return res.status(status).set('Cache-Control','no-store').type('html').send(layout('가입 초대','<h1>가입 초대</h1><div class="grid admin-stats section">'+stat('전체 계정',count(store,'users')+' / '+MAX_USERS)+stat('활성 초대',records.filter(v=>v.active).length+' / '+MAX_INVITES)+stat('기록 내 가입 인원',records.reduce((n,v)=>n+v.signup_count,0))+'</div>'+
   (notice?'<p role="status" class="'+(status>=400?'err':'ok')+'">'+esc(notice)+'</p>':'')+issued+
   '<div class="panel section"><h2>초대 링크 발급</h2><p>링크를 전달하면 상대방이 로그인 페이지에서 회원가입할 수 있습니다.</p><form method="post" class="invite-form" action="/admin/invite"><div class="row"><button class="primary" type="submit">초대 링크 발급</button></div></form></div>'+
   '<div class="section"><div class="section-head"><h2>발급 내역</h2>'+(records.some(v=>!v.active&&v.revoked_at!==null)?'<a class="btn secondary danger" href="/admin/invite/delete?all=yes">취소 기록 전체 삭제</a>':'')+'</div><div class="panel table-wrap admin-table"><table><thead><tr><th>발급 ID</th><th>상태</th><th>발급 일시</th><th>가입 인원</th><th>관리</th></tr></thead><tbody>'+(rows||'<tr><td colspan="5">발급된 초대가 없습니다.</td></tr>')+'</tbody></table></div></div>','wide'));
 };
 app.get('/admin/invite',available,o.operatorOnly,(_req,res)=>adminPage(res));
 const activeById=(id:unknown)=>typeof id==='string'&&/^[0-9a-f]{32}$/.test(id)?store.db.prepare('SELECT h.id,h.code_hash FROM signup_invite_history h JOIN signup_invites a ON a.code_hash=h.code_hash WHERE h.id=? AND h.revoked_at IS NULL').get(id) as {id:string;code_hash:string}|undefined:undefined;
 app.get('/admin/invite/cancel',available,o.operatorOnly,(req,res)=>{
  const row=activeById(req.query.id);
  if(!row)return adminPage(res,undefined,404,'활성 초대를 찾을 수 없습니다.');
  return res.set('Cache-Control','no-store').type('html').send(layout('초대 취소','<h1>초대 취소</h1><div class="panel"><h2>발급 ID: '+esc(row.id.slice(0,12))+'</h2><p>이 초대 링크를 정말 취소하시겠습니까? 이후 이 링크로 가입할 수 없습니다. 이미 가입한 계정은 유지됩니다.</p><form method="post" action="/admin/invite/cancel"><input type="hidden" name="id" value="'+esc(row.id)+'"><div class="row"><button class="secondary danger" type="submit" name="confirm" value="yes">초대 취소</button><a class="btn secondary" href="/admin/invite">돌아가기</a></div></form></div>','narrow'));
 });
 app.post('/admin/invite/cancel',available,o.operatorOnly,o.requireCsrf,o.cancelRateLimit,(req,res)=>{
  if(req.body?.confirm!=='yes')return res.sendStatus(400);
  const id=req.body?.id,now=Date.now();
  store.db.exec('BEGIN IMMEDIATE');
  try{
   const row=activeById(id);
   if(!row||!store.db.prepare('DELETE FROM signup_invites WHERE code_hash=?').run(row.code_hash).changes){store.db.exec('ROLLBACK');return adminPage(res,undefined,409,'이미 종료된 초대입니다.');}
   store.db.prepare('UPDATE signup_invite_history SET revoked_at=? WHERE id=?').run(now,row.id);
   store.db.exec('COMMIT');
  }catch{store.db.exec('ROLLBACK');return res.sendStatus(503);}
  o.audit('signup_invite_revoked',req.ip??'',true);return adminPage(res,undefined,200,'초대를 취소했습니다.');
 });
 // Keep active invitations, user accounts and security audit records untouched.
 const closed="revoked_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM signup_invites a WHERE a.code_hash=signup_invite_history.code_hash)";
 const historySelection=(input:{id?:unknown;all?:unknown})=>{
  if(input.all==='yes'&&input.id===undefined)return {where:closed,args:[] as string[],all:true};
  if(input.all===undefined&&typeof input.id==='string'&&/^[0-9a-f]{32}$/.test(input.id))return {where:closed+' AND id=?',args:[input.id],all:false};
  return null;
 };
 app.get('/admin/invite/delete',available,o.operatorOnly,(req,res)=>{
  const selection=historySelection(req.query);
  if(!selection)return adminPage(res,undefined,400,'삭제할 기록을 확인하세요.');
  const n=Number(store.db.prepare('SELECT COUNT(*) n FROM signup_invite_history WHERE '+selection.where).get(...selection.args)?.n??0);
  if(!n)return adminPage(res,undefined,404,'삭제할 취소 기록이 없습니다.');
  const field=selection.all?'<input type="hidden" name="all" value="yes">':'<input type="hidden" name="id" value="'+esc(selection.args[0])+'">';
  return res.type('html').send(layout('초대 기록 삭제','<h1>초대 기록 삭제</h1><div class="panel"><p>취소된 초대 기록 '+n+'개를 삭제하시겠습니까? 활성 초대, 가입 계정 및 보안 감사 기록은 유지됩니다.</p><form method="post" action="/admin/invite/delete">'+field+'<div class="row"><button class="secondary danger" type="submit" name="confirm" value="yes">기록 삭제</button><a class="btn secondary" href="/admin/invite">돌아가기</a></div></form></div>','narrow'));
 });
 app.post('/admin/invite/delete',available,o.operatorOnly,o.requireCsrf,o.deleteRateLimit,(req,res)=>{
  const selection=historySelection(req.body??{});
  if(!selection||req.body?.confirm!=='yes')return adminPage(res,undefined,400,'삭제 확인이 필요합니다.');
  const n=Number(store.db.prepare('DELETE FROM signup_invite_history WHERE '+selection.where).run(...selection.args).changes);
  if(!n)return adminPage(res,undefined,404,'삭제할 취소 기록이 없습니다.');
  o.audit('signup_invite_history_deleted',req.ip??'',true);
  return adminPage(res,undefined,200,'취소된 초대 기록 '+n+'개를 삭제했습니다.');
 });
 app.post('/admin/invite',available,o.operatorOnly,o.requireCsrf,o.issueRateLimit,(_req,res)=>{
  const now=Date.now();store.db.exec('BEGIN IMMEDIATE');
  let code:string;
  try{
   if(count(store,'users')>=MAX_USERS||count(store,'signup_invites')>=MAX_INVITES){store.db.exec('ROLLBACK');return adminPage(res,undefined,409,'계정 또는 활성 초대 한도에 도달했습니다.');}
   code=randomBytes(24).toString('base64url');
   store.db.prepare('INSERT INTO signup_invites VALUES(?,?)').run(hash(code),now);
   store.db.prepare('INSERT INTO signup_invite_history(id,code_hash,created_at) VALUES(?,?,?)').run(randomBytes(16).toString('hex'),hash(code),now);
   store.db.exec('COMMIT');
  }catch{store.db.exec('ROLLBACK');return res.sendStatus(503);}
  o.audit('signup_invite_issued',_req.ip??'',true);return adminPage(res,code);
 });
 const trustedOrigin=(req:Request)=>req.get('origin')===o.publicOrigin&&!['cross-site','same-site'].includes(req.get('sec-fetch-site')??'');
 // The fragment is never sent in the URL. The login page exchanges it via a same-origin POST.
 app.post('/auth/invite',available,o.linkRateLimit,(req,res)=>{
  if(!trustedOrigin(req))return res.sendStatus(403);
  if(o.currentUser(req))return res.sendStatus(409);
  if(!inviteActive(store,req.body?.token)){res.clearCookie(COOKIE,cookieOptions);return res.sendStatus(400);}
  res.cookie(COOKIE,req.body.token,cookieOptions);return res.sendStatus(204);
 });
 // Retain the specific local ARC approval route or default BRC dashboard.
 const signupReturn=(value:unknown)=>typeof value==='string'&&/^\/arc\/manage\?connect=[A-Za-z0-9_-]{32}$/.test(value)?value:'/brc';
 const render=(req:Request,res:Response,status=200,notice='',returnTo='/brc')=>{
  const accepted=hasSignupInvite(store,req);
  return res.status(status).type('html').send(layout('회원가입','<h1>회원가입</h1>'+
   (notice?'<p class="err">'+esc(notice)+'</p>':'')+
   (accepted?'<form method="post" action="/signup"><input type="hidden" name="returnTo" value="'+esc(returnTo)+'"><label>사용자 이름<input name="username" minlength="3" maxlength="64" autocomplete="username" required></label><label>비밀번호<input name="password" type="password" minlength="12" maxlength="128" autocomplete="new-password" required></label><div class="row auth-actions"><button class="primary">회원가입</button><a class="btn secondary" href="/auth/login?returnTo='+esc(encodeURIComponent(returnTo))+'">로그인</a></div></form>':'<p>관리자에게 받은 초대 링크를 열어 주세요.</p><a class="btn secondary" href="/auth/login">로그인</a>'),'auth'));
 };
 app.get('/signup',available,(req,res)=>render(req,res,200,'',signupReturn(req.query.returnTo)));
 app.post('/signup',available,o.rateLimit,(req,res)=>{
  if(!trustedOrigin(req))return res.sendStatus(403);
  if(o.currentUser(req))return res.status(409).type('html').send(layout('회원가입','<p>로그아웃 후 가입하세요.</p>','auth'));
  const returnTo=signupReturn(req.body?.returnTo);
  const code=req.cookies?.[COOKIE];
  const username=typeof req.body?.username==='string'?req.body.username.trim().toLowerCase():'';
  const password=typeof req.body?.password==='string'?req.body.password:'';
  if(!validCode(code)||!(/^[a-z0-9_.-]{3,64}$/).test(username)||password.length<12||password.length>128)return render(req,res,400,'가입 정보를 확인하세요.',returnTo);
  store.db.exec('BEGIN IMMEDIATE');
  try {
   if(!inviteActive(store,code)||count(store,'users')>=MAX_USERS||store.db.prepare('SELECT id FROM users WHERE lower(username)=?').get(username)){store.db.exec('ROLLBACK');return render(req,res,400,'사용할 수 없는 초대 링크 또는 사용자 이름입니다.',returnTo);}
   const created=store.createUser(username,password);
   enqueueArcUserSync(store.db,created);
   if(store.db.prepare('UPDATE signup_invite_history SET signup_count=signup_count+1 WHERE code_hash=? AND revoked_at IS NULL').run(hash(code)).changes!==1)throw Error('invite_history_missing');
   store.db.exec('COMMIT');
  }catch{store.db.exec('ROLLBACK');return render(req,res,503,'가입할 수 없습니다.',returnTo);}
  res.clearCookie(COOKIE,cookieOptions);
  o.audit('user_signup',req.ip??'',true);return res.redirect(303,'/auth/login?returnTo='+ (returnTo==='/brc'?'/brc':encodeURIComponent(returnTo)));
 });
}
