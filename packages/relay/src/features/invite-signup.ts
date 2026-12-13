import type { Express,Request,Response,RequestHandler } from 'express';
import { createHash,randomBytes } from 'node:crypto';
import type { SqliteStore } from '../store/sqlite.js';
import { layout,esc } from '../pages/html.js';
import { when } from '../pages/console.js';

const hash=(s:string)=>createHash('sha256').update(s).digest('hex');
const TTL=24*60*60_000;
const MAX_USERS=20;
const count=(s:SqliteStore,t:'users'|'signup_invites')=>(s.db.prepare('SELECT COUNT(*) AS n FROM '+t).get() as {n:number}).n;
type Options={app:Express;store:SqliteStore;publicOrigin:string;operatorOnly:RequestHandler;requireCsrf:RequestHandler;rateLimit:RequestHandler;operatorRateLimit:RequestHandler;reauth:(password:string,factor:string)=>boolean;mfaEnabled:()=>boolean;currentUser:(r:Request)=>string|undefined;audit:(event:string,ip:string,ok:boolean)=>void};

export function registerInviteSignup(o:Options):void{
 const {app,store}=o;
 store.db.exec("CREATE TABLE IF NOT EXISTS signup_invites(code_hash TEXT PRIMARY KEY,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL) STRICT");
 // Only non-secret metadata is displayed; raw codes still exist only at issue time.
 store.db.exec("CREATE TABLE IF NOT EXISTS signup_invite_history(id TEXT PRIMARY KEY,code_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER,revoked_at INTEGER) STRICT; INSERT OR IGNORE INTO signup_invite_history(id,code_hash,created_at,expires_at) SELECT lower(hex(randomblob(16))),code_hash,created_at,expires_at FROM signup_invites");
 const enabled=()=>process.env.BRC_INVITES_ENABLED==='1';
 const available:RequestHandler=(_q,r,n)=>enabled()?n():r.sendStatus(404);
 type Invite={id:string;created_at:number;expires_at:number;used_at:number|null;revoked_at:number|null};
 const adminPage=(res:Response,code?:string,status=200,notice='')=>{
  const now=Date.now();
  const records=store.db.prepare('SELECT id,created_at,expires_at,used_at,revoked_at FROM signup_invite_history ORDER BY created_at DESC').all() as unknown as Invite[];
  const state=(v:Invite)=>v.used_at?'사용 완료':v.revoked_at?'취소됨':v.expires_at<=now?'만료':'사용 가능';
  const stat=(name:string,value:string|number)=>'<div class="panel stat"><span class="muted">'+name+'</span><strong>'+value+'</strong></div>';
  const auth='<label for="invite-password">운영자 비밀번호</label><input id="invite-password" type="password" name="password" autocomplete="current-password" required>'+
   (o.mfaEnabled()?'<label for="invite-factor">인증번호 또는 복구 코드</label><input id="invite-factor" name="factor" autocomplete="one-time-code" required>':'');
  const rows=records.map(v=>'<tr><td>'+esc(v.id.slice(0,12))+'</td><td><span class="pill '+(state(v)==='사용 가능'?'ok':'muted')+'">'+state(v)+'</span></td><td>'+esc(when(v.created_at))+'</td><td>'+esc(when(v.expires_at))+'</td><td>'+(state(v)==='사용 가능'?'<details><summary>초대 취소</summary><form method="post" action="/admin/invite/cancel"><input type="hidden" name="id" value="'+esc(v.id)+'"><label>운영자 비밀번호<input type="password" name="password" autocomplete="current-password" required></label>'+(o.mfaEnabled()?'<label>인증번호<input name="factor" autocomplete="one-time-code" required></label>':'')+'<div class="row"><button class="secondary danger" type="submit">취소 확인</button></div></form></details>':'—')+'</td></tr>').join('');
  const issued=code?'<div class="panel section" role="status"><h2>초대 코드 발급 완료</h2><p>한 번만 사용할 수 있으며 24시간 후 만료됩니다. 코드는 다시 표시되지 않습니다.</p><label for="invite-code">초대 코드</label><input id="invite-code" class="mono" readonly value="'+esc(code)+'" autocomplete="off" spellcheck="false"><div class="row"><button type="button" class="primary" data-copy="invite-code">코드 복사</button></div><label for="signup-url">회원가입 주소</label><input id="signup-url" readonly value="'+esc(o.publicOrigin+'/signup')+'"><div class="row"><button type="button" class="secondary" data-copy="signup-url">주소 복사</button></div></div>':'';
  return res.status(status).type('html').send(layout('가입 초대','<h1>가입 초대</h1><div class="grid admin-stats section">'+stat('전체 계정',count(store,'users')+' / '+MAX_USERS)+stat('사용 가능',records.filter(v=>state(v)==='사용 가능').length)+stat('사용 완료',records.filter(v=>state(v)==='사용 완료').length)+stat('만료·취소',records.filter(v=>['만료','취소됨'].includes(state(v))).length)+'</div>'+
   (notice?'<p role="status" class="'+(status>=400?'err':'ok')+'">'+esc(notice)+'</p>':'')+issued+
   '<div class="panel section"><h2>초대 코드 발급</h2><p>유효 기간 24시간 · 일회용 · 미사용 초대 최대 10개</p><form class="invite-form" method="post" action="/admin/invite">'+auth+'<div class="row"><button class="primary" type="submit">초대 코드 발급</button></div></form></div>'+
   '<div class="section"><h2>발급 내역</h2><div class="panel table-wrap admin-table"><table><thead><tr><th>발급 ID</th><th>상태</th><th>발급 일시</th><th>만료 일시</th><th>관리</th></tr></thead><tbody>'+(rows||'<tr><td colspan="5">발급된 초대가 없습니다.</td></tr>')+'</tbody></table></div></div>','wide'));
 };
 app.get('/admin/invite',available,o.operatorOnly,(_req,res)=>adminPage(res));
 app.post('/admin/invite/cancel',available,o.operatorOnly,o.requireCsrf,o.operatorRateLimit,(req,res)=>{
  if(!o.reauth(String(req.body?.password??''),String(req.body?.factor??'').trim()))return res.sendStatus(403);
  const id=String(req.body?.id??''),now=Date.now();
  if(!/^[0-9a-f]{32}$/.test(id))return res.sendStatus(400);
  store.db.exec('BEGIN IMMEDIATE');
  try{
   const row=store.db.prepare('SELECT code_hash FROM signup_invite_history WHERE id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?').get(id,now) as {code_hash:string}|undefined;
   if(!row||!store.db.prepare('DELETE FROM signup_invites WHERE code_hash=? AND expires_at>?').run(row.code_hash,now).changes){store.db.exec('ROLLBACK');return adminPage(res,undefined,409,'이미 사용되었거나 만료된 초대입니다.');}
   store.db.prepare('UPDATE signup_invite_history SET revoked_at=? WHERE id=?').run(now,id);
   store.db.exec('COMMIT');
  }catch{store.db.exec('ROLLBACK');return res.sendStatus(503);}
  o.audit('signup_invite_revoked',req.ip??'',true);return adminPage(res,undefined,200,'초대를 취소했습니다.');
 });
 app.post('/admin/invite',available,o.operatorOnly,o.requireCsrf,o.operatorRateLimit,(req,res)=>{
  if(!o.reauth(String(req.body?.password??''),String(req.body?.factor??'')))return res.sendStatus(403);
  const now=Date.now();store.db.exec('BEGIN IMMEDIATE');
  let code:string;
  try{
   store.db.prepare('DELETE FROM signup_invites WHERE expires_at<=?').run(now);
   if(count(store,'users')>=MAX_USERS||count(store,'signup_invites')>=10){store.db.exec('ROLLBACK');return res.sendStatus(409);}
   code=randomBytes(24).toString('base64url');
   store.db.prepare('INSERT INTO signup_invites VALUES(?,?,?)').run(hash(code),now,now+TTL);
   store.db.prepare('INSERT INTO signup_invite_history(id,code_hash,created_at,expires_at) VALUES(?,?,?,?)').run(randomBytes(16).toString('hex'),hash(code),now,now+TTL);
   store.db.exec('COMMIT');
  }catch{store.db.exec('ROLLBACK');return res.sendStatus(503);}
  o.audit('signup_invite_issued',req.ip??'',true);return adminPage(res,code);
 });
 // Only retain the specific local ARC approval route or the default BRC dashboard.
 const signupReturn=(value:unknown)=>typeof value==='string'&&/^\/arc\/manage\?connect=[A-Za-z0-9_-]{32}$/.test(value)?value:'/brc';
 const render=(res:Response,status=200,notice='',returnTo='/brc')=>res.status(status).type('html').send(layout('회원가입',
  '<h1>회원가입</h1><p>운영자가 발급한 초대 코드가 필요합니다.</p>'+
  (notice?'<p class="err">'+esc(notice)+'</p>':'')+
  '<form method="post" action="/signup"><input type="hidden" name="returnTo" value="'+esc(returnTo)+'"><label>초대 코드<input name="code" type="password" maxlength="32" required></label><label>사용자 이름<input name="username" minlength="3" maxlength="64" autocomplete="username" required></label><label>비밀번호<input name="password" type="password" minlength="12" maxlength="128" autocomplete="new-password" required></label><div class="row auth-actions"><button class="primary">회원가입</button><a class="btn secondary" href="/auth/login?returnTo='+esc(encodeURIComponent(returnTo))+'">로그인</a></div></form>','auth'));
 app.get('/signup',available,(req,res)=>render(res,200,'',signupReturn(req.query.returnTo)));
 app.post('/signup',available,o.rateLimit,(req,res)=>{
  if(req.get('origin')!==o.publicOrigin||['cross-site','same-site'].includes(req.get('sec-fetch-site')??''))return res.sendStatus(403);
  if(o.currentUser(req))return res.status(409).type('html').send(layout('회원가입','<p>로그아웃 후 가입하세요.</p>','auth'));
  const returnTo=signupReturn(req.body?.returnTo);
  const code=typeof req.body?.code==='string'?req.body.code:'';
  const username=typeof req.body?.username==='string'?req.body.username.trim().toLowerCase():'';
  const password=typeof req.body?.password==='string'?req.body.password:'';
  if(!/^[A-Za-z0-9_-]{32}$/.test(code)||!(/^[a-z0-9_.-]{3,64}$/).test(username)||password.length<12||password.length>128)return render(res,400,'가입 정보를 확인하세요.',returnTo);
  store.db.exec('BEGIN IMMEDIATE');
  try {
   const row=store.db.prepare('SELECT expires_at FROM signup_invites WHERE code_hash=?').get(hash(code)) as {expires_at:number}|undefined;
   if(!row||row.expires_at<=Date.now()||count(store,'users')>=MAX_USERS||store.db.prepare('SELECT id FROM users WHERE lower(username)=?').get(username)){store.db.exec('ROLLBACK');return render(res,400,'사용할 수 없는 초대 코드 또는 사용자 이름입니다.',returnTo);}
   store.createUser(username,password);
   store.db.prepare('UPDATE signup_invite_history SET used_at=? WHERE code_hash=?').run(Date.now(),hash(code));
   store.db.prepare('DELETE FROM signup_invites WHERE code_hash=?').run(hash(code));
   store.db.exec('COMMIT');
  }catch{store.db.exec('ROLLBACK');return render(res,503,'가입할 수 없습니다.',returnTo);}
  o.audit('user_signup',req.ip??'',true);return res.redirect(303,'/auth/login?returnTo='+ (returnTo==='/brc'?'/brc':encodeURIComponent(returnTo)));
 });
}
