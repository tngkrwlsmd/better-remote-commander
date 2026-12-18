import express,{type Request,type Response,type NextFunction,type RequestHandler} from 'express';
import cookieParser from 'cookie-parser';
import { SqliteStore,verifyPassword } from './store/sqlite.js';
import { Sessions } from './auth/sessions.js';
import { SecurityState } from './auth/security.js';
import { LoginLimiter } from './auth/rate-limit.js';
import { RequestBudget } from 'brc-shared/request-budget';
import { createArcOAuthRouter } from './auth/arc-oauth.js';
import { registerArcOwnerRoutes } from './features/arc-owner.js';
import { esc,type PageKind } from './pages/html.js';
import { CSS } from './pages/theme.js';

const LOGIN='/arc/auth/login',MANAGE='/arc/manage',CONSENT='/arc/auth/consent',KEYS='/arc/auth/apikeys',LOGOUT='/arc/auth/logout';
const JS="document.addEventListener('click',async e=>{const b=e.target.closest('[data-copy]');if(!b)return;const n=document.getElementById(b.dataset.copy);if(!n)return;try{await navigator.clipboard.writeText(n.value??n.textContent);b.textContent='복사됨';}catch{b.textContent='복사 실패';}});";
const arcLayout=(title:string,body:string,kind:PageKind='auth',_lang:'en'|'ko'='ko')=>`<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · ARC</title><style>${CSS}</style></head><body><main id="main" class="auth"><div class="auth-card" style="max-width:${kind==='wide'?'960':'560'}px"><div class="brand">Android Remote Control (ARC)</div>${body}</div></main><script src="/arc/assets/ui.js" defer></script></body></html>`;
const form=(path:string,body:string)=>'<form method="post" action="'+path+'">'+body+'</form>';
const hidden=(name:string,v:string)=>'<input type="hidden" name="'+esc(name)+'" value="'+esc(v)+'">';
const credentials=(factor:boolean)=>'<label>사용자 이름<input name="username" autocomplete="username" required></label><label>비밀번호<input name="password" type="password" autocomplete="current-password" required></label>'+(factor?'<label>인증번호 또는 복구 코드<input name="factor" autocomplete="one-time-code" maxlength="32"></label>':'');
const error=(text:string)=>'<p class="err" role="alert">'+esc(text)+'</p>';
const menu='<div class="row"><a href="'+MANAGE+'">기기 관리</a><a href="'+KEYS+'">API 키</a><a href="'+LOGOUT+'">로그아웃</a></div>';

/** Independent ARC browser and OAuth authority. Only ARC paths are registered.
 * Store must be prepared offline, never point at the BRC runtime database. */
export function createArcWebAuthority(store:SqliteStore,publicOrigin:string,secret:string){
 if(secret.length<32)throw Error('ARC session secret requires at least 32 characters');
 const db=store.db;
 const security=new SecurityState(db,secret);
 const sessions=new Sessions(secret,true,id=>security.epoch(id),db,{name:'arc_session',path:'/arc'});
 const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
 app.use(cookieParser());
 app.use((_req,res,next)=>{
  res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'",'Referrer-Policy':'same-origin','Strict-Transport-Security':'max-age=31536000','Permissions-Policy':'camera=(), microphone=(), geolocation=()'});next();
 });
 const currentUser=(req:Request)=>{const id=sessions.userId(req);return id&&store.getUser(id)?id:undefined;};
 const sameOrigin=(req:Request)=>req.get('sec-fetch-site')!=='cross-site'&&req.get('sec-fetch-site')!=='same-site'&&(req.get('origin')===publicOrigin||(!req.get('origin')&&req.get('sec-fetch-site')==='same-origin'));
 const crossSite=(req:Request)=>!sameOrigin(req);
 const safeReturn=(v:unknown)=>{
  if(typeof v!=='string'||v.length>2048||!v.startsWith('/arc/')||v.includes('\\')||/[\x00-\x1f\x7f]/.test(v))return MANAGE;
  try{const u=new URL(v,publicOrigin);return u.origin===publicOrigin&&[MANAGE,CONSENT,KEYS,LOGOUT].includes(u.pathname)?u.pathname+u.search:MANAGE;}catch{return MANAGE;}
 };
 const loginUrl=(ret:unknown)=>LOGIN+'?returnTo='+encodeURIComponent(safeReturn(ret));
 const requireLogin:RequestHandler=(req,res,next)=>currentUser(req)?next():res.redirect(loginUrl(req.originalUrl));
 const requireCsrf:RequestHandler=(req,res,next)=>!crossSite(req)&&sessions.verifyCsrf(req,req.body?.csrf)?next():res.sendStatus(403);
 const limit=(perIp:number,total:number):RequestHandler=>{const b=new RequestBudget(perIp,total);return(req,res,next)=>b.allow(req.socket.remoteAddress??'unknown')?next():res.status(429).set('Retry-After','60').json({error:'too_many_requests'});};
 const addFields:RequestHandler=(req,res,next)=>{
  const token=currentUser(req)?sessions.csrfToken(req):'';if(!token)return next();
  const send=res.send.bind(res);
  res.send=((body:unknown)=>{
   if(typeof body==='string')body=body.replace(/<form method="post"[^>]*>/g,(tag:string,offset:number,all:string)=>{const end=all.indexOf('</form>',offset);return all.slice(offset,end===-1?undefined:end).includes('name="csrf"')?tag:tag+hidden('csrf',token);});
   return send(body as never);
  }) as typeof res.send;next();
 };
 const login=(res:Response,ret:string,status=200,message='')=>res.status(status).type('html').send(arcLayout('로그인','<h1>ARC 로그인</h1>'+ (message?error(message):'')+form(LOGIN,hidden('returnTo',ret)+credentials(security.anyEnabled())+'<button class="primary">로그인</button>')));
 const consent=(res:Response,pending:string,client:string,uri:string)=>res.type('html').send(arcLayout('연결 승인','<h1>연결 승인</h1><p>'+esc(client)+'에서 Android 기기 원격 제어를 요청했습니다.</p><p>콜백 주소: <code>'+esc(uri)+'</code></p><p>허용된 기기와 접근 정책에 따라 동작합니다. 신규 클라이언트는 운영자 권한 부여가 필요합니다.</p>'+form(CONSENT,hidden('pending',pending)+hidden('csrf',sessions.csrfToken(res.req))+'<div class="row"><button name="decision" value="deny">거부</button><button name="decision" value="allow" class="primary">승인</button></div>')));
 let oauth:ReturnType<typeof createArcOAuthRouter>;
 oauth=createArcOAuthRouter({store,currentUserId:res=>currentUser(res.req)??null,renderLogin:(res,ret)=>res.redirect(loginUrl(ret)),renderConsent:(res,pending,client)=>consent(res,pending,client.client_name??client.client_id,oauth.provider.pending.get(pending)?.params.redirectUri??'')},publicOrigin);
 app.use('/arc/register',limit(10,100));app.use('/arc/authorize',limit(60,600));app.use('/arc/token',limit(60,600));app.use('/arc/revoke',limit(30,300));
 app.use(oauth.router);
 app.use(express.urlencoded({extended:false,limit:'16kb'}));
 app.use([MANAGE,KEYS,LOGOUT],addFields);
 app.get('/arc/assets/ui.js',(_req,res)=>res.type('application/javascript').send(JS));
 app.get(LOGIN,(req,res)=>login(res,safeReturn(req.query.returnTo)));
 const accountFailures=new LoginLimiter(),ipFailures=new LoginLimiter(10);
 app.post(LOGIN,limit(20,240),(req,res)=>{
  const ret=safeReturn(req.body?.returnTo);
  if(crossSite(req))return login(res,ret,403,'요청 출처를 확인할 수 없습니다.');
  const username=typeof req.body?.username==='string'?req.body.username.slice(0,128):'',password=typeof req.body?.password==='string'?req.body.password:'',ip=req.socket.remoteAddress??'unknown';
  const key=ip+'|'+username.toLowerCase();
  if(accountFailures.locked(key)||ipFailures.locked(ip))return login(res,ret,429,'잠시 후 다시 시도하세요.');
  const user=store.getUserByName(username);
  let valid=!!user&&!!store.getUser(user.id)&&password.length<=1024&&verifyPassword(password,user.password_hash);
  if(valid&&user&&security.enabled(user.id)){try{valid=security.verify(user.id,String(req.body?.factor??'').trim());}catch{valid=false;}}
  if(!user||!valid){accountFailures.fail(key);ipFailures.fail(ip);security.record('login_failed',ip,false,user?.id??null);return login(res,ret,401,'로그인 정보 또는 인증번호가 올바르지 않습니다.');}
  accountFailures.ok(key);ipFailures.ok(ip);sessions.issue(res,user.id);security.record('login_success',ip,true,user.id);return res.redirect(ret);
 });
 app.get(CONSENT,requireLogin,(req,res)=>{
  const pending=String(req.query.pending??''),p=oauth.provider.pending.get(pending);
  if(!p)return res.sendStatus(400);
  return consent(res,pending,p.client.client_name??p.client.client_id,p.params.redirectUri);
 });
 app.post(CONSENT,requireLogin,requireCsrf,(req,res)=>{
  const id=String(req.body?.pending??'');
  if(!['allow','deny'].includes(req.body?.decision))return res.sendStatus(400);
  try{const dest=req.body.decision==='allow'?oauth.provider.issueCode(id,currentUser(req)!):oauth.provider.denyCode(id);return dest?res.redirect(dest):res.sendStatus(400);}
  catch{return res.sendStatus(400);}
 });
 app.get(LOGOUT,requireLogin,(_req,res)=>res.type('html').send(arcLayout('로그아웃','<h1>로그아웃</h1>'+form(LOGOUT,'<button>로그아웃</button>'))));
 app.post(LOGOUT,requireLogin,requireCsrf,(req,res)=>{sessions.logout(req,res);res.redirect(LOGIN);});
 app.use([MANAGE,KEYS],(req,res,next)=>{if(currentUser(req)&&(req.method==='GET'||(!crossSite(req)&&sessions.verifyCsrf(req,req.body?.csrf))))sessions.touch(req,req.method==='GET'?res:undefined);next();});
 registerArcOwnerRoutes({app,db,currentUser,requireLogin,requireCsrf,rateLimit:limit(30,120),crossSite,publicUrl:publicOrigin,independent:true,renderLayout:(title,body,kind,lang)=>arcLayout(title,body+menu,kind,lang)});
 const keys=(req:Request,res:Response,raw?:string)=>{
  const list=store.managedApiKeys(currentUser(req)!).filter(k=>k.service==='arc');
  const cards=list.map(k=>'<div class="panel"><strong>'+esc(k.name)+'</strong><p>'+esc(k.prefix)+' · '+(k.revoked?'폐기됨':k.expires_at&&k.expires_at<=Date.now()?'만료':'활성')+'</p>'+(!k.revoked?form(KEYS,hidden('action','revoke')+hidden('prefix',k.prefix)+'<button class="danger">폐기</button>'):'')+'</div>').join('');
  return res.type('html').send(arcLayout('ARC API 키','<h1>ARC API 키</h1>'+(raw?'<p>이 키는 한 번만 표시됩니다.</p><input id="new-key" readonly value="'+esc(raw)+'"><button data-copy="new-key">복사</button>':'')+form(KEYS,hidden('action','create')+'<label>키 이름<input name="name" maxlength="80" required></label><label>유효 기간<select name="days"><option value="30">30일</option><option value="90" selected>90일</option><option value="365">365일</option><option value="0">만료 없음</option></select></label><button class="primary">발급</button>')+cards+menu));
 };
 app.get(KEYS,requireLogin,(req,res)=>keys(req,res));
 app.post(KEYS,requireLogin,requireCsrf,limit(10,30),(req,res)=>{
  const user=currentUser(req)!;
  if(req.body?.action==='revoke'&&typeof req.body.prefix==='string'){store.revokeApiKey(user,req.body.prefix,'arc');return res.redirect(303,KEYS);}
  const name=typeof req.body?.name==='string'?req.body.name.trim():'';
  const days=String(req.body?.days??'90');
  if(req.body?.action!=='create'||!name||name.length>80||!['30','90','365','0'].includes(days))return res.sendStatus(400);
  if(store.managedApiKeys(user).filter(k=>k.service==='arc'&&!k.revoked&&(!k.expires_at||k.expires_at>Date.now())).length>=20)return res.sendStatus(409);
  return keys(req,res,store.createApiKey(user,name,'arc',days==='0'?null:Date.now()+Number(days)*86400000).raw);
 });
 app.use((_req,res)=>res.status(404).json({error:'not_found'}));
 app.use((err:unknown,_req:Request,res:Response,_next:NextFunction)=>{if(res.headersSent)return;const status=(err as {status?:number})?.status;res.status(status===413?413:status===400?400:503).json({error:'request_unavailable'});});
 return {app,security,sessions};
}
