import express,{type Request,type Response,type NextFunction,type RequestHandler} from 'express';
import cookieParser from 'cookie-parser';
import { randomBytes } from 'node:crypto';
import { SqliteStore,verifyPassword } from './store/sqlite.js';
import { Sessions,IDLE_OPTIONS } from './auth/sessions.js';
import { SecurityState,eventFilter,base32 } from './auth/security.js';
import { LoginLimiter } from './auth/rate-limit.js';
import { RequestBudget } from 'brc-shared/request-budget';
import { createArcOAuthRouter } from './auth/arc-oauth.js';
import { registerArcOwnerRoutes } from './features/arc-owner.js';
import { arcWorkspace,arcLayout,arcLoginPage,arcConsentPage,arcLogoutPage,arcPersonalSecurityPage,arcEnrollPage,arcRecoveryPage,arcSessionsPanel,arcConnectionsPage,arcApiKeysPage,arcMessagePage,hidden } from './pages/arc.js';

const LOGIN='/arc/auth/login',MANAGE='/arc/manage',CONSENT='/arc/auth/consent',KEYS='/arc/auth/apikeys',KEYS_DELETE='/arc/auth/apikeys/delete',CONNECTIONS='/arc/auth/connections',PERSONAL='/arc/auth/security/personal',SESSIONS='/arc/auth/sessions',LOGOUT='/arc/auth/logout';
const PAGE_PATHS=[MANAGE,KEYS,CONNECTIONS,PERSONAL,SESSIONS,LOGOUT];
const UI_JS=`(() => {
 document.addEventListener('click',async e=>{
  const b=e.target instanceof Element?e.target.closest('[data-copy]'):null;if(!b)return;
  const n=document.getElementById(b.dataset.copy);if(!n)return;
  const value=n instanceof HTMLInputElement||n instanceof HTMLTextAreaElement?n.value:n.textContent;
  try{await navigator.clipboard.writeText(value??'');b.textContent='복사됨';}
  catch{if(n instanceof HTMLInputElement){n.focus();n.select();}b.textContent='복사 실패 · 직접 선택하세요';}
 });
 document.addEventListener('submit',e=>{
  const f=e.target;
  if(f instanceof HTMLFormElement&&f.dataset.confirm&&!window.confirm(f.dataset.confirm))e.preventDefault();
 });
})();`;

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
 const record=(kind:string,req:Request,ok:boolean,userId?:string)=>{try{security.record(kind,req.socket.remoteAddress??'unknown',ok,userId??null);}catch{/* audit write must not break the request */}};
 app.use((req,_res,next)=>{
  const id=currentUser(req);if(!id)return next();
  const user=store.getUser(id);if(!user)return next();
  arcWorkspace.run({username:user.username,path:req.path},next);
 });
 const sameOrigin=(req:Request)=>req.get('sec-fetch-site')!=='cross-site'&&req.get('sec-fetch-site')!=='same-site'&&(req.get('origin')===publicOrigin||(!req.get('origin')&&req.get('sec-fetch-site')==='same-origin'));
 const crossSite=(req:Request)=>!sameOrigin(req);
 const safeReturn=(v:unknown)=>{
  if(typeof v!=='string'||v.length>2048||!v.startsWith('/arc/')||v.includes('\\')||/[\x00-\x1f\x7f]/.test(v))return MANAGE;
  try{const u=new URL(v,publicOrigin);return u.origin===publicOrigin&&[MANAGE,CONSENT,KEYS,KEYS_DELETE,CONNECTIONS,PERSONAL,SESSIONS,LOGOUT].includes(u.pathname)?u.pathname+u.search:MANAGE;}catch{return MANAGE;}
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
 const login=(res:Response,ret:string,status=200,message='')=>res.status(status).type('html').send(arcLoginPage(ret,security.anyEnabled(),message));
 const consent=(res:Response,pending:string,client:string,uri:string,scopes:string[])=>res.type('html').send(arcConsentPage(pending,sessions.csrfToken(res.req),client,uri,scopes));
 let oauth:ReturnType<typeof createArcOAuthRouter>;
 oauth=createArcOAuthRouter({store,currentUserId:res=>currentUser(res.req)??null,renderLogin:(res,ret)=>res.redirect(loginUrl(ret)),renderConsent:(res,pending,client,scopes)=>{const p=oauth.provider.pending.get(pending);return consent(res,pending,client.client_name??client.client_id,p?.params.redirectUri??'',scopes);}},publicOrigin);
 app.use('/arc/register',limit(10,100));app.use('/arc/authorize',limit(60,600));app.use('/arc/token',limit(60,600));app.use('/arc/revoke',limit(30,300));
 app.use(oauth.router);
 app.use(express.urlencoded({extended:false,limit:'16kb'}));
 app.use(PAGE_PATHS,addFields);
 app.use(PAGE_PATHS,(req,res,next)=>{if(currentUser(req)&&(req.method==='GET'||(!crossSite(req)&&sessions.verifyCsrf(req,req.body?.csrf))))sessions.touch(req,req.method==='GET'?res:undefined);next();});
 app.get('/arc/assets/ui.js',(_req,res)=>res.type('application/javascript').send(UI_JS));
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
  return consent(res,pending,p.client.client_name??p.client.client_id,p.params.redirectUri,p.params.scopes??['mcp:tools']);
 });
 app.post(CONSENT,requireLogin,requireCsrf,(req,res)=>{
  const id=String(req.body?.pending??'');
  if(!['allow','deny'].includes(req.body?.decision))return res.sendStatus(400);
  try{const dest=req.body.decision==='allow'?oauth.provider.issueCode(id,currentUser(req)!):oauth.provider.denyCode(id);return dest?res.redirect(dest):res.sendStatus(400);}
  catch{return res.sendStatus(400);}
 });
 app.get(LOGOUT,requireLogin,(_req,res)=>res.type('html').send(arcLogoutPage()));
 app.post(LOGOUT,requireLogin,requireCsrf,(req,res)=>{const userId=currentUser(req)!;sessions.logout(req,res);record('session_logout',req,true,userId);res.redirect(LOGIN);});

 /* ---------- OAuth connections ---------- */
 const arcResource=publicOrigin.replace(/\/$/,'')+'/arc/mcp';
 app.get(CONNECTIONS,requireLogin,(req,res)=>res.set('Cache-Control','no-store').type('html').send(arcConnectionsPage(store.oauthGrants(currentUser(req)!),publicOrigin,sessions.csrfToken(req))));
 app.post(CONNECTIONS+'/disconnect',requireLogin,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=currentUser(req)!;
  const clientId=typeof req.body?.client_id==='string'?req.body.client_id:'',resource=typeof req.body?.resource==='string'?req.body.resource:'';
  if(!clientId||resource!==arcResource||!store.oauthGrants(userId).some(g=>g.client_id===clientId&&g.resource===resource))return res.sendStatus(404);
  store.revokeOAuthGrant(userId,clientId,resource);
  record('oauth_connection_revoked',req,true,userId);
  return res.redirect(303,CONNECTIONS);
 });

 /* ---------- ARC API keys ---------- */
 const renderKeys=(req:Request,res:Response,created?:{name:string;raw:string})=>res.set('Cache-Control','no-store').type('html').send(arcApiKeysPage(store.managedApiKeys(currentUser(req)!),publicOrigin,sessions.csrfToken(req),created));
 app.get(KEYS,requireLogin,(req,res)=>renderKeys(req,res));
 app.post(KEYS,requireLogin,requireCsrf,limit(10,30),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=currentUser(req)!;
  if(req.body?.action==='revoke'&&typeof req.body.prefix==='string'){
   store.revokeApiKey(userId,req.body.prefix,'arc');record('api_key_revoked',req,true,userId);return res.redirect(303,KEYS);
  }
  const name=typeof req.body?.name==='string'?req.body.name.trim():'';
  const days=String(req.body?.days??'90');
  if(req.body?.action!=='create'||!name||name.length>80||!['30','90','365','0'].includes(days))return res.sendStatus(400);
  if(store.managedApiKeys(userId).filter(k=>k.service==='arc'&&!k.revoked&&(!k.expires_at||k.expires_at>Date.now())).length>=20)return res.sendStatus(409);
  const created=store.createApiKey(userId,name,'arc',days==='0'?null:Date.now()+Number(days)*86400000);
  record('api_key_created',req,true,userId);
  return renderKeys(req,res,{name,raw:created.raw});
 });
 type KeySelection={where:string;args:(string|number)[];all:boolean;prefix:string};
 const keySelection=(req:Request,userId:string,source:'query'|'body'):KeySelection|null=>{
  const input=(source==='query'?req.query:req.body) as Record<string,unknown>|undefined;
  if(!input)return null;
  if(input.all==='yes'&&input.prefix===undefined&&input.service===undefined)return {where:'revoked=1 AND user_id=? AND service=?',args:[userId,'arc'],all:true,prefix:''};
  if(input.all===undefined&&typeof input.prefix==='string'&&input.prefix.length<=80&&(input.service===undefined||input.service==='arc')){
   if(!input.prefix)return null;
   return {where:'revoked=1 AND user_id=? AND service=? AND prefix=?',args:[userId,'arc',input.prefix],all:false,prefix:input.prefix};
  }
  return null;
 };
 app.get(KEYS_DELETE,requireLogin,(req,res)=>{
  const userId=currentUser(req)!;
  const selection=keySelection(req,userId,'query');
  if(!selection)return res.status(400).type('html').send(arcMessagePage('API 키 기록 삭제','삭제할 기록을 확인하세요.',KEYS));
  const n=Number((db.prepare('SELECT COUNT(*) AS n FROM api_keys WHERE '+selection.where).get(...selection.args) as {n:number}).n);
  if(!n)return res.status(404).type('html').send(arcMessagePage('API 키 기록 삭제','삭제할 폐기 기록이 없습니다.',KEYS));
  const fields=selection.all?hidden('all','yes'):hidden('service','arc')+hidden('prefix',selection.prefix);
  return res.type('html').send(arcLayout('API 키 기록 삭제','<h1>API 키 기록 삭제</h1><div class="panel"><p>폐기된 API 키 기록 '+n+'개를 삭제하시겠습니까? 활성 키 및 보안 감사 기록은 유지됩니다.</p><form method="post" action="'+KEYS_DELETE+'">'+hidden('csrf',sessions.csrfToken(req))+fields+'<div class="row"><button class="secondary danger" type="submit" name="confirm" value="yes">기록 삭제</button><a class="btn secondary" href="'+KEYS+'">돌아가기</a></div></form></div>','narrow'));
 });
 app.post(KEYS_DELETE,requireLogin,requireCsrf,limit(30,120),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=currentUser(req)!;
  const selection=keySelection(req,userId,'body');
  if(!selection||req.body?.confirm!=='yes')return res.status(400).type('html').send(arcMessagePage('API 키 기록 삭제','삭제 확인이 필요합니다.',KEYS));
  const n=Number(db.prepare('DELETE FROM api_keys WHERE '+selection.where).run(...selection.args).changes);
  if(!n)return res.status(404).type('html').send(arcMessagePage('API 키 기록 삭제','삭제할 폐기 기록이 없습니다.',KEYS));
  record('api_key_history_deleted',req,true,userId);
  return res.type('html').send(arcMessagePage('API 키 기록 삭제','폐기된 API 키 기록 '+n+'개를 삭제했습니다.',KEYS));
 });

 /* ---------- Personal security (MFA, sessions, events) ---------- */
 const enrollments=new Map<string,{secret:Buffer;csrf:string;expires:number}>();
 const setupFailures=new LoginLimiter(5,5*60_000);
 const renderOwnSecurity=(req:Request,res:Response,notice='',status=200,sessionNotice='')=>{
  const userId=currentUser(req)!;
  const f=eventFilter(req.query);
  return res.status(status).set('Cache-Control','no-store').type('html').send(arcPersonalSecurityPage({
   enabled:security.enabled(userId),remaining:security.recoveryRemaining(userId),failures:security.failures(userId),events:security.recent(f,userId),csrf:sessions.csrfToken(req),notice,filter:f,
   sessionHtml:arcSessionsPanel(sessions.list(req),sessions.policy(userId),sessions.csrfToken(req),sessionNotice,status>=400)
  }));
 };
 app.get(PERSONAL,requireLogin,(req,res)=>renderOwnSecurity(req,res));
 app.post(PERSONAL+'/enroll',requireLogin,requireCsrf,limit(30,180),(req,res)=>{
  const userId=currentUser(req)!;
  if(crossSite(req))return renderOwnSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);
  if(security.enabled(userId))return renderOwnSecurity(req,res,'이미 이중 인증이 활성화되어 있습니다.',409);
  const origin=new URL(publicOrigin);
  if(origin.protocol!=='https:'&&!['localhost','127.0.0.1','[::1]'].includes(origin.hostname))return renderOwnSecurity(req,res,'HTTPS 연결이 필요합니다.',400);
  const key=userId+'|'+(req.socket.remoteAddress??'unknown');
  if(setupFailures.locked(key))return renderOwnSecurity(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
  const user=store.getUser(userId);
  if(!user||!verifyPassword(String(req.body?.password??''),user.password_hash)){setupFailures.fail(key);record('mfa_setup_password_failed',req,false,userId);return renderOwnSecurity(req,res,'비밀번호가 올바르지 않습니다.',403);}
  const secret=randomBytes(20),csrf=sessions.csrfToken(req);
  enrollments.set(userId,{secret,csrf,expires:Date.now()+600_000});
  return res.type('html').send(arcEnrollPage(base32(secret),csrf,'',user.username));
 });
 app.post(PERSONAL+'/confirm',requireLogin,requireCsrf,limit(30,180),(req,res)=>{
  const userId=currentUser(req)!;
  if(crossSite(req))return renderOwnSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);
  const pending=enrollments.get(userId),csrf=sessions.csrfToken(req),key=userId+'|'+(req.socket.remoteAddress??'unknown');
  if(security.enabled(userId)||!pending||pending.expires<=Date.now()||pending.csrf!==csrf)return renderOwnSecurity(req,res,'설정이 만료되었거나 이미 완료되었습니다. 다시 시작하세요.',400);
  if(setupFailures.locked(key))return renderOwnSecurity(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
  const codes=security.enable(userId,pending.secret,String(req.body?.factor??'').trim());
  if(!codes){setupFailures.fail(key);record('mfa_setup_code_failed',req,false,userId);return res.status(400).type('html').send(arcEnrollPage(base32(pending.secret),csrf,'인증번호가 올바르지 않습니다.',store.getUser(userId)?.username??''));}
  enrollments.delete(userId);setupFailures.ok(key);sessions.issue(res,userId);record('mfa_enabled',req,true,userId);
  return res.type('html').send(arcRecoveryPage(codes,false));
 });
 app.post(PERSONAL+'/mfa-change',requireLogin,requireCsrf,limit(30,180),(req,res)=>{
  const userId=currentUser(req)!;
  if(crossSite(req))return renderOwnSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);
  const action=req.body?.action;
  if(!security.enabled(userId)||!['disable','regenerate'].includes(action)||(action==='disable'&&req.body?.confirm_disable!=='yes'))return renderOwnSecurity(req,res,'요청한 인증 변경을 확인할 수 없습니다.',400);
  const key=userId+'|'+(req.socket.remoteAddress??'unknown');
  if(setupFailures.locked(key))return renderOwnSecurity(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
  const user=store.getUser(userId);
  let result:string[]|true|null=null;
  if(user&&verifyPassword(String(req.body?.password??''),user.password_hash)){
   try{result=security.changeMfa(userId,String(req.body?.factor??'').trim(),action as 'disable'|'regenerate');}catch{return renderOwnSecurity(req,res,'인증 설정을 변경하지 못했습니다.',500);}
  }
  if(!result){setupFailures.fail(key);record('mfa_change_failed',req,false,userId);return renderOwnSecurity(req,res,'비밀번호 또는 새 인증번호 / 복구 코드를 확인하세요.',403);}
  setupFailures.ok(key);enrollments.delete(userId);sessions.issue(res,userId);record(action==='disable'?'mfa_disabled':'mfa_recovery_regenerated',req,true,userId);
  if(result===true)return res.redirect(303,PERSONAL);
  return res.type('html').send(arcRecoveryPage(result,true));
 });
 app.get(SESSIONS,requireLogin,(_req,res)=>res.redirect(302,PERSONAL+'#login-sessions'));
 app.post(SESSIONS,requireLogin,requireCsrf,limit(30,120),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=currentUser(req)!,action=req.body?.action;
  if(action==='policy'){
   const value=req.body?.idle;
   if(typeof value!=='string'||!IDLE_OPTIONS.some(v=>String(v)===value)||!sessions.setPolicy(userId,Number(value)))return renderOwnSecurity(req,res,'',400,'유지 시간을 확인하세요.');
   sessions.touch(req,res);record('session_policy_changed',req,true,userId);
   return renderOwnSecurity(req,res,'',200,'세션 유지 시간을 저장했습니다.');
  }
  const current=sessions.status(req);
  if(action==='revoke'){
   if(typeof req.body?.id!=='string'||!sessions.revoke(req,req.body.id))return renderOwnSecurity(req,res,'',404,'세션을 찾을 수 없습니다.');
   record('session_revoked',req,true,userId);
   if(current?.id===req.body.id){sessions.clear(res);return res.redirect(LOGIN);}
  }else if(action==='others'){sessions.revokeOthers(req);record('session_others_revoked',req,true,userId);}
  else if(action==='all'){sessions.revokeAll(req);sessions.clear(res);record('session_all_revoked',req,true,userId);return res.redirect(LOGIN);}
  else return renderOwnSecurity(req,res,'',400,'잘못된 요청입니다.');
  return renderOwnSecurity(req,res,'',200,'선택한 세션을 종료했습니다.');
 });

 registerArcOwnerRoutes({app,db,currentUser,requireLogin,requireCsrf,rateLimit:limit(30,120),crossSite,publicUrl:publicOrigin,independent:true,renderLayout:(title,body,kind,lang)=>arcLayout(title,body,kind,lang)});
 app.use((_req,res)=>res.status(404).json({error:'not_found'}));
 app.use((err:unknown,_req:Request,res:Response,_next:NextFunction)=>{if(res.headersSent)return;const status=(err as {status?:number})?.status;res.status(status===413?413:status===400?400:503).json({error:'request_unavailable'});});
 return {app,security,sessions};
}
