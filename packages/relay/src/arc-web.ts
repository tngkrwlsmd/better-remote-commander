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
import { accountState,changeAccount,finishRemovedAccounts } from './features/account-lifecycle.js';
import { pendingRemoval,deleteRegistration } from './features/device-unregister.js';
import { parseAuthorizeRequest,approveCallback } from './auth/client-recovery.js';
import { clientServiceAccess,clientServices,setClientServiceAccess,clientAccessDevices,clientIsSolelyOwned,hasExplicitClientAccess } from './auth/client-service-access.js';
import { connectionAccessKey,CONNECTION_ACCESS_SAVED,CONNECTION_ACCESS_SHARED_MESSAGE,type ConnectionAccessOptions,type ConnectionAccessView } from './pages/connection-access.js';
import { arcInventory } from './pages/console.js';
import { arcWorkspace,arcLayout,arcLoginPage,arcConsentPage,arcLogoutPage,arcPersonalSecurityPage,arcEnrollPage,arcRecoveryPage,arcSessionsPanel,arcConnectionsPage,arcApiKeysPage,arcMessagePage,arcAdminDashboardPage,arcAdminAccountsPage,arcAdminConfirmPage,arcAdminDevicesPage,arcAdminClientsPage,arcAdminApiKeysPage,arcAdminSecurityPage,arcAdminAccessPage,hidden } from './pages/arc.js';

const LOGIN='/arc/auth/login',MANAGE='/arc/manage',CONSENT='/arc/auth/consent',KEYS='/arc/auth/apikeys',KEYS_DELETE='/arc/auth/apikeys/delete',CONNECTIONS='/arc/auth/connections',PERSONAL='/arc/auth/security/personal',SESSIONS='/arc/auth/sessions',LOGOUT='/arc/auth/logout';
const ADMIN='/arc/admin',ADMIN_ACCOUNTS=ADMIN+'/accounts',ADMIN_ACCOUNT_CONFIRM=ADMIN_ACCOUNTS+'/confirm',ADMIN_DEVICES=ADMIN+'/devices',ADMIN_DEVICE_DELETE=ADMIN_DEVICES+'/delete',ADMIN_CLIENTS=ADMIN+'/clients',ADMIN_KEYS=ADMIN+'/apikeys',ADMIN_KEYS_DELETE=ADMIN_KEYS+'/delete',ADMIN_SECURITY=ADMIN+'/security',ADMIN_ACCESS=ADMIN_SECURITY+'/access';
const PAGE_PATHS=[MANAGE,KEYS,CONNECTIONS,PERSONAL,SESSIONS,LOGOUT,ADMIN];
const UI_JS=`(() => {
 document.addEventListener('click',e=>{
  const pick=e.target instanceof Element?e.target.closest('[data-device-selection]'):null;if(!pick)return;
  const form=pick.closest('form');if(!form)return;
  const on=pick.dataset.deviceSelection==='all';
  for(const box of form.querySelectorAll('input[name="device_ids"]'))if(box instanceof HTMLInputElement)box.checked=on;
 });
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
export function createArcWebAuthority(store:SqliteStore,publicOrigin:string,secret:string,privateOrigin?:string){
 if(secret.length<32)throw Error('ARC session secret requires at least 32 characters');
 const db=store.db;
 // ARC's users table has no role column: the operator is the configured ARC admin account (default "admin").
 const adminUsername=(process.env.ARC_ADMIN_USER??'').trim()||'admin';
 let brcAdminOrigin=publicOrigin;
 const configuredBrcAdmin=process.env.ARC_BRC_ADMIN_ORIGIN?.trim();
 if(configuredBrcAdmin){try{const u=new URL(configuredBrcAdmin);if(u.protocol==='https:'||u.protocol==='http:')brcAdminOrigin=u.origin;}catch{/* invalid override is ignored */}}
 if(privateOrigin){
  const u=new URL(privateOrigin);
  if(u.protocol!=='https:'||u.origin!==privateOrigin||u.origin===new URL(publicOrigin).origin)throw Error('Invalid ARC private admin origin');
 }
 const security=new SecurityState(db,secret);
 const sessions=new Sessions(secret,true,id=>security.epoch(id),db,{name:'arc_session',path:'/arc'});
 const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
 // Only the separate listener can mark a request. Neither Host nor proxy headers grant access.
 const privateRequests=new WeakSet<Request>();
 const privateApp=privateOrigin?express():undefined;
 privateApp?.disable('x-powered-by');
 privateApp?.use((req:Request,res:Response,next:NextFunction)=>{
  if(!/^\/arc\/admin(?:\/|$)/i.test(req.path)&&![LOGIN,LOGOUT,'/arc/assets/ui.js'].includes(req.path))return res.sendStatus(404);
  privateRequests.add(req);
  next();
 });
 privateApp?.use(app);
 app.use(ADMIN,(req,res,next)=>privateOrigin&&!privateRequests.has(req)?res.sendStatus(403):next());
 app.use(cookieParser());
 app.use((_req,res,next)=>{
  res.set({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'",'Referrer-Policy':'same-origin','Strict-Transport-Security':'max-age=31536000','Permissions-Policy':'camera=(), microphone=(), geolocation=()'});next();
 });
 const currentUser=(req:Request)=>{const id=sessions.userId(req);return id&&store.getUser(id)?id:undefined;};
 const record=(kind:string,req:Request,ok:boolean,userId?:string)=>{try{security.record(kind,req.socket.remoteAddress??'unknown',ok,userId??null);}catch{/* audit write must not break the request */}};
 app.use((req,_res,next)=>{
  const id=currentUser(req);if(!id)return next();
  const user=store.getUser(id);if(!user)return next();
  arcWorkspace.run({username:user.username,path:req.path,operator:user.username===adminUsername,publicOrigin,brcAdminOrigin,privateOrigin},next);
 });
 const sameOrigin=(req:Request)=>req.get('sec-fetch-site')!=='cross-site'&&req.get('sec-fetch-site')!=='same-site'&&(req.get('origin')===(privateRequests.has(req)?privateOrigin:publicOrigin)||(!req.get('origin')&&req.get('sec-fetch-site')==='same-origin'));
 const crossSite=(req:Request)=>!sameOrigin(req);
 const safeReturn=(v:unknown)=>{
  if(typeof v!=='string'||v.length>2048||!v.startsWith('/arc/')||v.includes('\\')||/[\x00-\x1f\x7f]/.test(v))return MANAGE;
  try{const u=new URL(v,publicOrigin);const adminPath=u.pathname===ADMIN||u.pathname.startsWith(ADMIN+'/');return u.origin===publicOrigin&&(adminPath||[MANAGE,CONSENT,KEYS,KEYS_DELETE,CONNECTIONS,PERSONAL,SESSIONS,LOGOUT].includes(u.pathname))?u.pathname+u.search:MANAGE;}catch{return MANAGE;}
 };
 const loginReturn=(req:Request,v:unknown)=>{const path=safeReturn(v);const admin=/^\/arc\/admin(?:[/?]|$)/i.test(path);return privateRequests.has(req)?(admin?path:ADMIN):(privateOrigin&&admin?MANAGE:path);};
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
 oauth=createArcOAuthRouter({store,currentUserId:res=>currentUser(res.req)??null,renderLogin:(res,ret)=>res.redirect(loginUrl(ret)),renderConsent:(res,pending,client,scopes,redirectUri)=>consent(res,pending,client.client_name??client.client_id,redirectUri,scopes),onSecurityEvent:(kind,userId)=>{try{security.record(kind,'arc',false,userId??null);}catch{/* audit write must not hide the rejection */}}},publicOrigin);
 app.use('/arc/register',limit(10,100));app.use('/arc/authorize',limit(60,600));app.use('/arc/token',limit(60,600));app.use('/arc/revoke',limit(30,300));
 app.use(oauth.router);
 app.use(express.urlencoded({extended:false,limit:'16kb'}));
 app.use(PAGE_PATHS,addFields);
 app.use(PAGE_PATHS,(req,res,next)=>{if(currentUser(req)&&(req.method==='GET'||(!crossSite(req)&&sessions.verifyCsrf(req,req.body?.csrf))))sessions.touch(req,req.method==='GET'?res:undefined);next();});
 app.get('/arc/assets/ui.js',(_req,res)=>res.type('application/javascript').send(UI_JS));
 app.get(LOGIN,(req,res)=>login(res,loginReturn(req,req.query.returnTo)));
 const accountFailures=new LoginLimiter(),ipFailures=new LoginLimiter(10);
 app.post(LOGIN,limit(20,240),(req,res)=>{
  const ret=loginReturn(req,req.body?.returnTo);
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
  if(!Array.isArray(p.client.redirect_uris)||!p.client.redirect_uris.includes(p.params.redirectUri))return res.sendStatus(400);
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
 const arcConnectionAccess=(res:Response,status:number,message:string)=>res.status(status).type('html').send(arcMessagePage('접근 권한 설정',message,CONNECTIONS));
 app.get(CONNECTIONS,requireLogin,(req,res)=>{
  const userId=currentUser(req)!;
  const grants=store.oauthGrants(userId);
  const devices=clientAccessDevices(db,userId,'arc');
  const views=new Map<string,ConnectionAccessView>();
  for(const g of grants.filter(g=>g.resource===arcResource)){
   const sole=clientIsSolelyOwned(db,g.client_id,userId);
   const state=g.disabled?'disabled':g.revoked?'revoked':sole?'editable':'shared';
   views.set(connectionAccessKey(g.client_id,g.resource),{clientId:g.client_id,resource:g.resource,state,policy:clientServiceAccess(db,g.client_id,'arc'),devices,legacy:!hasExplicitClientAccess(db,g.client_id,'arc')});
  }
  const access:ConnectionAccessOptions={action:CONNECTIONS+'/access',csrf:sessions.csrfToken(req),views,notice:req.query.saved==='1'?CONNECTION_ACCESS_SAVED:''};
  res.set('Cache-Control','no-store').type('html').send(arcConnectionsPage(grants,publicOrigin,sessions.csrfToken(req),access));
 });
 app.post(CONNECTIONS+'/access',requireLogin,requireCsrf,limit(20,100),(req,res)=>{
  const userId=currentUser(req)!;
  if(crossSite(req)){record('oauth_access_origin_rejected',req,false,userId);return arcConnectionAccess(res,403,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.');}
  const clientId=typeof req.body?.client_id==='string'?req.body.client_id:'';
  const mode=req.body?.mode;
  if(req.body?.service!==undefined&&req.body.service!=='arc')return arcConnectionAccess(res,400,'클라이언트 또는 접근 수준을 확인하세요.');
  if(typeof mode!=='string'||!['read','full'].includes(mode))return arcConnectionAccess(res,400,'클라이언트 또는 접근 수준을 확인하세요.');
  const grant=store.oauthGrants(userId).find(g=>g.client_id===clientId&&g.resource===arcResource);
  if(!grant)return arcConnectionAccess(res,403,'본인이 연결한 OAuth 클라이언트만 변경할 수 있습니다.');
  if(grant.revoked||grant.disabled)return arcConnectionAccess(res,400,'연결이 해제되었거나 비활성화된 클라이언트입니다.');
  if(!clientIsSolelyOwned(db,clientId,userId))return arcConnectionAccess(res,403,CONNECTION_ACCESS_SHARED_MESSAGE);
  const raw:unknown=req.body?.device_ids;
  if(raw!==undefined&&typeof raw!=='string'&&(!Array.isArray(raw)||raw.some(x=>typeof x!=='string')))return arcConnectionAccess(res,400,'기기 선택을 확인하세요.');
  const ids:string[]=raw===undefined?[]:Array.isArray(raw)?raw as string[]:[raw as string];
  const owned=new Set(clientAccessDevices(db,userId,'arc').map(d=>d.id));
  if(ids.length>100||ids.some(x=>!x.startsWith('arc:')||!owned.has(x)))return arcConnectionAccess(res,400,'기기 선택을 확인하세요.');
  try{setClientServiceAccess(db,clientId,'arc',mode as 'read'|'full',ids);}catch{return arcConnectionAccess(res,400,'기기 선택을 확인하세요.');}
  record('oauth_access_policy_changed',req,true,userId);
  return res.redirect(303,CONNECTIONS+'?saved=1');
 });
 app.post(CONNECTIONS+'/disconnect',requireLogin,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=currentUser(req)!;
  const clientId=typeof req.body?.client_id==='string'?req.body.client_id:'',resource=typeof req.body?.resource==='string'?req.body.resource:'';
  if(!clientId||resource!==arcResource||!store.oauthGrants(userId).some(g=>g.client_id===clientId&&g.resource===resource))return res.sendStatus(404);
  store.revokeOAuthGrant(userId,clientId,resource);
  record('oauth_connection_revoked',req,true,userId);
  return res.redirect(303,CONNECTIONS);
 });
 // Only the user's own revoked ARC grant records can be deleted; active grants and disabled clients stay.
 app.post(CONNECTIONS+'/delete',requireLogin,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=currentUser(req)!;
  const body=(req.body??{}) as Record<string,unknown>;
  if(body.all==='yes'){
   if(['client_id','resource','user_id'].some(k=>body[k]!==undefined))return res.sendStatus(400);
   if(!store.deleteRevokedOAuthGrants(userId,arcResource))return res.sendStatus(404);
  }else{
   const clientId=typeof body.client_id==='string'?body.client_id:'',resource=typeof body.resource==='string'?body.resource:'';
   if(body.all!==undefined||body.user_id!==undefined||!clientId||clientId.length>256||resource!==arcResource)return res.sendStatus(400);
   if(!store.deleteRevokedOAuthGrant(userId,clientId,resource))return res.sendStatus(404);
  }
  record('oauth_grant_record_deleted',req,true,userId);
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

 /* ---------- ARC admin console (operator only) ---------- */
 const operatorOnly:RequestHandler=(req,res,next)=>{
  if(privateOrigin&&!privateRequests.has(req))return res.sendStatus(403);
  const id=currentUser(req);
  if(!id)return res.redirect(loginUrl(req.originalUrl));
  const user=store.getUser(id);
  if(!user||user.username!==adminUsername)return res.status(403).type('html').send(arcMessagePage('접근 거부','관리자 로그인이 필요합니다.',privateOrigin?publicOrigin+MANAGE:MANAGE));
  return next();
 };
 const adminId=()=>String((db.prepare('SELECT id FROM users WHERE username=?').get(adminUsername) as {id:string}|undefined)?.id??'');
 const adminUserRow=()=>db.prepare('SELECT id,username,password_hash,created_at FROM users WHERE username=?').get(adminUsername) as {id:string;username:string;password_hash:string;created_at:number}|undefined;
 const adminAccessFailures=new LoginLimiter(5,5*60_000),adminApproveFailures=new LoginLimiter(5,5*60_000);
 app.use(ADMIN,requireLogin,operatorOnly);

 app.get(ADMIN,requireLogin,operatorOnly,(_req,res)=>{
  const n=(sql:string)=>{const row=db.prepare(sql).get() as {n:number}|undefined;return Number(row?.n??0);};
  const inventory=arcInventory(db);
  const online=inventory.filter(d=>d.online===true).length,offline=inventory.filter(d=>d.online===false).length;
  res.set('Cache-Control','no-store').type('html').send(arcAdminDashboardPage({users:n('SELECT COUNT(*) AS n FROM users'),clients:n('SELECT COUNT(*) AS n FROM oauth_clients'),keys:n("SELECT COUNT(*) AS n FROM api_keys WHERE service='arc'"),devices:inventory.length,online,offline,unknown:inventory.length-online-offline,enabled:inventory.filter(d=>!!d.enabled).length,failures:security.failures(),events:security.recent(eventFilter({period:'24h'})).slice(0,5)}));
 });

 /* accounts */
 app.get(ADMIN_ACCOUNTS,requireLogin,operatorOnly,(_req,res)=>{
  const rows=db.prepare('SELECT id,username,created_at FROM users ORDER BY username').all() as unknown as {id:string;username:string;created_at:number}[];
  res.set('Cache-Control','no-store').type('html').send(arcAdminAccountsPage(rows.map(u=>({id:u.id,username:u.username,created_at:u.created_at,operator:u.username===adminUsername,state:accountState(db,u.id)}))));
 });
 const accountConfirm=(req:Request,res:Response,source:'query'|'body')=>{
  const input=(source==='query'?req.query:req.body) as Record<string,unknown>|undefined;
  const id=typeof input?.id==='string'?input.id:'',action=typeof input?.action==='string'?input.action:'';
  const u=id?(db.prepare('SELECT id,username FROM users WHERE id=?').get(id) as {id:string;username:string}|undefined):undefined;
  if(!u)return res.sendStatus(404);
  if(id===adminId())return res.sendStatus(403);
  const state=accountState(db,id);
  if(state==='removing'||!['disable','enable','remove'].includes(action)||(action==='enable'&&state!=='disabled')||(action==='disable'&&state!=='active'))return res.sendStatus(409);
  const title=action==='remove'?'계정 제거':action==='disable'?'계정 비활성화':'계정 재활성화';
  const detail=action==='remove'?'로그인과 모든 접근 권한을 폐기합니다. 등록 기기는 클라이언트의 정리 완료까지 보존하며 모든 기기 정리 후 계정 데이터를 제거합니다. 오프라인 기기가 있으면 제거가 지연됩니다.':action==='disable'?'로그인·기기 연결을 차단하고 기존 세션과 접근 자격 증명을 폐기합니다. 계정과 등록 데이터는 보존합니다.':'로그인과 등록 기기 사용을 다시 허용합니다. 폐기된 접근 자격 증명은 새로 발급해야 합니다.';
  const render=(notice='',status=200)=>res.status(status).set('Cache-Control','no-store').type('html').send(arcAdminConfirmPage(title,u.username,detail,ADMIN_ACCOUNT_CONFIRM,id,action,sessions.csrfToken(req),ADMIN_ACCOUNTS,notice));
  if(req.method==='GET')return render();
  if(crossSite(req))return res.sendStatus(403);
  if(req.body?.confirm!=='yes')return render('최종 확인이 필요합니다.',400);
  if(!changeAccount(db,id,adminId(),action as 'disable'|'enable'|'remove'))return res.sendStatus(409);
  record('account_'+action,req,true,adminId());
  try{finishRemovedAccounts(db,adminId());}catch{/* reconciliation retries later */}
  return res.redirect(303,ADMIN_ACCOUNTS);
 };
 app.get(ADMIN_ACCOUNT_CONFIRM,requireLogin,operatorOnly,(req,res)=>accountConfirm(req,res,'query'));
 app.post(ADMIN_ACCOUNT_CONFIRM,requireLogin,operatorOnly,requireCsrf,limit(30,120),(req,res)=>accountConfirm(req,res,'body'));

 /* devices */
 app.get(ADMIN_DEVICES,requireLogin,operatorOnly,(req,res)=>{
  const rows=arcInventory(db).map(d=>({...d,pending:!!pendingRemoval(db,'arc',d.device_id)}));
  res.set('Cache-Control','no-store').type('html').send(arcAdminDevicesPage(rows,req.query.updated==='1'?'기기 등록을 해제했습니다.':''));
 });
 const validDeviceId=(id:string)=>/^[A-Za-z0-9_-]{1,80}$/.test(id);
 app.get(ADMIN_DEVICE_DELETE,requireLogin,operatorOnly,(req,res)=>{
  const id=typeof req.query.device_id==='string'?req.query.device_id:'';
  if(!validDeviceId(id))return res.status(400).type('html').send(arcMessagePage('ARC 기기 관리','기기 정보를 확인하세요.',ADMIN_DEVICES));
  const d=arcInventory(db).find(d=>d.device_id===id);
  if(!d)return res.status(404).type('html').send(arcMessagePage('ARC 기기 관리','등록된 기기를 찾을 수 없습니다.',ADMIN_DEVICES));
  res.set('Cache-Control','no-store').type('html').send(arcAdminConfirmPage('ARC 기기 등록 해제',d.name,'소유 계정: '+d.username+'. 서버의 연결 권한이 폐기됩니다. 기기의 파일과 설정은 삭제하지 않습니다. 다시 연결하려면 기기를 새로 등록해야 합니다.',ADMIN_DEVICE_DELETE,id,'remove',sessions.csrfToken(req),ADMIN_DEVICES));
 });
 app.post(ADMIN_DEVICE_DELETE,requireLogin,operatorOnly,requireCsrf,limit(30,120),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const id=typeof req.body?.device_id==='string'?req.body.device_id:'';
  if(!validDeviceId(id)||req.body?.confirm!=='yes')return res.status(400).type('html').send(arcMessagePage('ARC 기기 등록 해제','등록 해제 확인이 필요합니다.',ADMIN_DEVICES));
  const d=db.prepare('SELECT user_id FROM arc_reverse_devices WHERE device_id=?').get(id) as {user_id:string}|undefined;
  if(!d)return res.status(404).type('html').send(arcMessagePage('ARC 기기 등록 해제','등록된 기기를 찾을 수 없습니다.',ADMIN_DEVICES));
  try{if(!deleteRegistration(db,'arc',id,d.user_id))return res.sendStatus(404);}catch{record('arc_admin_change_failed',req,false,adminId());return res.status(409).type('html').send(arcMessagePage('ARC 기기 등록 해제','등록 정보를 삭제하지 못했습니다.',ADMIN_DEVICES));}
  record('arc_admin_reverse_delete',req,true,adminId());
  try{finishRemovedAccounts(db,adminId());}catch{/* reconciliation retries later */}
  return res.redirect(303,ADMIN_DEVICES+'?updated=1');
 });

 /* OAuth clients */
 const clientViews=()=>store.listClients().map(c=>{
  let m:{client_name?:string;redirect_uris?:string[]}={};try{m=JSON.parse(c.metadata) as {client_name?:string;redirect_uris?:string[]};}catch{/* ignore invalid metadata */}
  return {client_id:c.client_id,name:m.client_name??c.client_id,redirect_uris:Array.isArray(m.redirect_uris)?m.redirect_uris:[],hasSecret:!!c.client_secret,created_at:c.created_at,disabled:store.oauthClientDisabled(c.client_id)};
 });
 const arcGrantViews=()=>store.oauthGrants().filter(g=>g.resource===arcResource);
 const renderAdminClients=(req:Request,res:Response,status=200,feedback?:{ok:boolean;message:string},recovery?:{authorizeUrl:string;clientId:string;redirectUri:string})=>res.status(status).set('Cache-Control','no-store').type('html').send(arcAdminClientsPage(clientViews(),arcGrantViews(),sessions.csrfToken(req),recovery,feedback));
 const arcAuthorizeOptions={authorizePath:'/arc/authorize',resources:['/arc/mcp']};
 app.get(ADMIN_CLIENTS,requireLogin,operatorOnly,(req,res)=>{
  const pasted=typeof req.query.authorize==='string'?req.query.authorize:'';
  if(!pasted)return renderAdminClients(req,res);
  try{const d=parseAuthorizeRequest(pasted,publicOrigin,arcAuthorizeOptions);return renderAdminClients(req,res,200,undefined,{authorizeUrl:d.authorizeUrl!,clientId:d.clientId,redirectUri:d.redirectUri});}
  catch(error){return renderAdminClients(req,res,200,{ok:false,message:error instanceof Error?error.message:'Invalid authorization request'});}
 });
 app.post(ADMIN_CLIENTS+'/import',requireLogin,operatorOnly,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const fail=(status:number,message:string)=>renderAdminClients(req,res,status,{ok:false,message});
  const key='approve:'+adminId();
  if(adminApproveFailures.locked(key))return fail(429,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.');
  if(req.body?.trust!=='yes')return fail(400,'콜백 주소를 확인하고 직접 승인해야 합니다.');
  const user=adminUserRow();
  if(!user||!verifyPassword(String(req.body?.password??''),user.password_hash)){adminApproveFailures.fail(key);record('oauth_client_import_auth_failed',req,false,adminId());return fail(403,'관리자 비밀번호가 올바르지 않습니다.');}
  adminApproveFailures.ok(key);
  try{
   const input=parseAuthorizeRequest(String(req.body?.authorization_url??'').trim(),publicOrigin,arcAuthorizeOptions);
   approveCallback(store,input,String(req.body?.client_name??''));
   record('oauth_client_imported',req,true,adminId());
   return res.redirect(303,input.authorizeUrl!);
  }catch(error){return fail(400,error instanceof Error?error.message:'Could not approve callback');}
 });
 app.post(ADMIN_CLIENTS+'/delete',requireLogin,operatorOnly,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const clientId=typeof req.body?.client_id==='string'?req.body.client_id:'';
  if(!clientId)return res.sendStatus(400);
  store.deleteClient(clientId);
  record('oauth_client_deleted',req,true,adminId());
  return res.redirect(303,ADMIN_CLIENTS);
 });
 app.post(ADMIN_CLIENTS+'/status',requireLogin,operatorOnly,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const clientId=typeof req.body?.client_id==='string'?req.body.client_id:'',status=String(req.body?.status??'');
  if(!store.getClient(clientId)||!['disable','enable'].includes(status))return res.sendStatus(400);
  store.setOAuthClientDisabled(clientId,status==='disable');
  record('oauth_client_'+status,req,true,adminId());
  return res.redirect(303,ADMIN_CLIENTS);
 });
 app.post(ADMIN_CLIENTS+'/disconnect',requireLogin,operatorOnly,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=typeof req.body?.user_id==='string'?req.body.user_id:'',clientId=typeof req.body?.client_id==='string'?req.body.client_id:'',resource=typeof req.body?.resource==='string'?req.body.resource:'';
  if(!userId||!clientId||resource!==arcResource||!store.oauthGrants(userId).some(g=>g.client_id===clientId&&g.resource===resource))return res.sendStatus(404);
  store.revokeOAuthGrant(userId,clientId,resource);
  record('oauth_connection_revoked',req,true,adminId());
  return res.redirect(303,ADMIN_CLIENTS);
 });
 app.post(ADMIN_CLIENTS+'/grants/delete',requireLogin,operatorOnly,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const body=(req.body??{}) as Record<string,unknown>;
  if(body.all==='yes'){
   if(['user_id','client_id','resource'].some(k=>body[k]!==undefined))return res.sendStatus(400);
   if(!store.deleteRevokedOAuthGrants(undefined,arcResource))return res.sendStatus(404);
  }else{
   const userId=typeof body.user_id==='string'?body.user_id:'',clientId=typeof body.client_id==='string'?body.client_id:'',resource=typeof body.resource==='string'?body.resource:'';
   if(body.all!==undefined||!userId||!clientId||clientId.length>256||resource!==arcResource)return res.sendStatus(400);
   if(!store.deleteRevokedOAuthGrant(userId,clientId,resource))return res.sendStatus(404);
  }
  record('oauth_grant_record_deleted',req,true,adminId());
  return res.redirect(303,ADMIN_CLIENTS);
 });

 /* all API keys */
 const adminKeys=()=>store.managedApiKeys().filter(k=>k.service==='arc').map(k=>({...k,service:'arc'}));
 app.get(ADMIN_KEYS,requireLogin,operatorOnly,(req,res)=>res.set('Cache-Control','no-store').type('html').send(arcAdminApiKeysPage(adminKeys(),sessions.csrfToken(req))));
 app.post(ADMIN_KEYS+'/revoke',requireLogin,operatorOnly,requireCsrf,limit(20,100),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const userId=typeof req.body?.user_id==='string'?req.body.user_id:'',prefix=typeof req.body?.prefix==='string'?req.body.prefix:'';
  if(!userId||!prefix||req.body?.service!=='arc'||!adminKeys().some(k=>k.user_id===userId&&k.prefix===prefix))return res.sendStatus(404);
  store.revokeApiKey(userId,prefix,'arc');
  record('api_key_revoked',req,true,adminId());
  return res.redirect(303,ADMIN_KEYS);
 });
 type AdminKeySelection={where:string;args:string[];all:boolean};
 const adminKeySelection=(input:Record<string,unknown>|undefined):AdminKeySelection|null=>{
  if(!input)return null;
  if(input.all==='yes'&&input.user_id===undefined&&input.service===undefined&&input.prefix===undefined)return {where:"revoked=1 AND service='arc'",args:[],all:true};
  if(input.all===undefined&&typeof input.user_id==='string'&&input.user_id&&typeof input.prefix==='string'&&input.prefix&&input.prefix.length<=80&&input.service==='arc')return {where:"revoked=1 AND user_id=? AND service='arc' AND prefix=?",args:[input.user_id,input.prefix],all:false};
  return null;
 };
 app.get(ADMIN_KEYS_DELETE,requireLogin,operatorOnly,(req,res)=>{
  const selection=adminKeySelection(req.query as Record<string,unknown>);
  if(!selection)return res.status(400).type('html').send(arcMessagePage('API 키 기록 삭제','삭제할 기록을 확인하세요.',ADMIN_KEYS));
  const n=Number((db.prepare('SELECT COUNT(*) AS n FROM api_keys WHERE '+selection.where).get(...selection.args) as {n:number}).n);
  if(!n)return res.status(404).type('html').send(arcMessagePage('API 키 기록 삭제','삭제할 폐기 기록이 없습니다.',ADMIN_KEYS));
  const fields=selection.all?hidden('all','yes'):hidden('user_id',selection.args[0])+hidden('service','arc')+hidden('prefix',selection.args[1]);
  return res.type('html').send(arcLayout('API 키 기록 삭제','<h1>API 키 기록 삭제</h1><div class="panel"><p>폐기된 API 키 기록 '+n+'개를 삭제하시겠습니까? 활성 키 및 보안 감사 기록은 유지됩니다.</p><form method="post" action="'+ADMIN_KEYS_DELETE+'">'+hidden('csrf',sessions.csrfToken(req))+fields+'<div class="row"><button class="secondary danger" type="submit" name="confirm" value="yes">기록 삭제</button><a class="btn secondary" href="'+ADMIN_KEYS+'">돌아가기</a></div></form></div>','narrow'));
 });
 app.post(ADMIN_KEYS_DELETE,requireLogin,operatorOnly,requireCsrf,limit(30,120),(req,res)=>{
  if(crossSite(req))return res.sendStatus(403);
  const selection=adminKeySelection(req.body as Record<string,unknown>|undefined);
  if(!selection||req.body?.confirm!=='yes')return res.status(400).type('html').send(arcMessagePage('API 키 기록 삭제','삭제 확인이 필요합니다.',ADMIN_KEYS));
  const n=Number(db.prepare('DELETE FROM api_keys WHERE '+selection.where).run(...selection.args).changes);
  if(!n)return res.status(404).type('html').send(arcMessagePage('API 키 기록 삭제','삭제할 폐기 기록이 없습니다.',ADMIN_KEYS));
  record('api_key_history_deleted',req,true,adminId());
  return res.redirect(303,ADMIN_KEYS);
 });

 /* security */
 const renderAdminSecurity=(req:Request,res:Response,notice='',status=200)=>{
  const filter=eventFilter(req.query);
  res.status(status).set('Cache-Control','no-store').type('html').send(arcAdminSecurityPage({enabled:security.enabled(adminId()),failures:security.failures(),events:security.recent(filter),filter,csrf:sessions.csrfToken(req),notice,clients:clientViews().length,adminUsername}));
 };
 app.get(ADMIN_SECURITY,requireLogin,operatorOnly,(req,res)=>renderAdminSecurity(req,res));
 app.post(ADMIN_SECURITY+'/events/review',requireLogin,operatorOnly,requireCsrf,limit(60,240),(req,res)=>{
  if(crossSite(req))return res.status(403).type('html').send(arcMessagePage('서버 보안 관리','요청 출처를 확인할 수 없습니다.',ADMIN_SECURITY));
  const id=Number(req.body?.event_id),review=req.body?.review;
  if(!security.reviewEvent(id,review))return res.status(400).type('html').send(arcMessagePage('서버 보안 관리','분류할 이벤트 또는 분류 값이 올바르지 않습니다.',ADMIN_SECURITY));
  record('security_event_reviewed',req,true,adminId());
  const ret=typeof req.body?.return_to==='string'?req.body.return_to:'';
  const target=(ret===ADMIN_SECURITY||ret.startsWith(ADMIN_SECURITY+'?'))&&!ret.includes('\\')&&!/[\x00-\x1f\x7f]/.test(ret)?ret:ADMIN_SECURITY;
  return res.redirect(303,target);
 });
 const accessDevices=()=>db.prepare('SELECT device_id,name FROM arc_reverse_devices ORDER BY name,device_id').all() as unknown as {device_id:string;name:string}[];
 const accessClients=()=>store.listClients().map(c=>{
  let name=c.client_id;try{name=(JSON.parse(c.metadata) as {client_name?:string}).client_name??name;}catch{/* keep id */}
  return {c,name};
 }).filter(({c})=>clientServices(db,c.client_id,publicOrigin).includes('arc')).map(({c,name})=>({id:c.client_id,name,policy:clientServiceAccess(db,c.client_id,'arc')}));
 const renderAdminAccess=(req:Request,res:Response,notice='',status=200)=>{
  const devices=accessDevices().map(d=>({id:'arc:'+d.device_id,name:d.name}));
  res.status(status).set('Cache-Control','no-store').type('html').send(arcAdminAccessPage({clients:accessClients(),devices,csrf:sessions.csrfToken(req),notice}));
 };
 app.get(ADMIN_ACCESS,requireLogin,operatorOnly,(req,res)=>renderAdminAccess(req,res));
 app.post(ADMIN_ACCESS,requireLogin,operatorOnly,requireCsrf,limit(20,60),(req,res)=>{
  if(crossSite(req)){record('security_origin_rejected',req,false,adminId());return renderAdminAccess(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);}
  const key='access:'+adminId()+'|'+(req.socket.remoteAddress??'unknown');
  if(adminAccessFailures.locked(key))return renderAdminAccess(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
  const user=adminUserRow();
  if(!user||!verifyPassword(String(req.body?.password??''),user.password_hash)){adminAccessFailures.fail(key);record('access_policy_password_failed',req,false,adminId());return renderAdminAccess(req,res,'관리자 비밀번호가 올바르지 않습니다.',403);}
  const id=typeof req.body?.client_id==='string'?req.body.client_id:'',mode=typeof req.body?.mode==='string'?req.body.mode:'';
  if(!id||!store.getClient(id)||!accessClients().some(c=>c.id===id)||!['read','full'].includes(mode))return renderAdminAccess(req,res,'클라이언트 또는 접근 수준을 확인하세요.',400);
  if(req.body?.device_scope!==undefined)return renderAdminAccess(req,res,'페이지를 새로고침한 후 다시 저장하세요.',400);
  const raw:unknown=req.body?.device_ids;
  if(raw!==undefined&&typeof raw!=='string'&&(!Array.isArray(raw)||raw.some(x=>typeof x!=='string')))return renderAdminAccess(req,res,'기기 선택을 확인하세요.',400);
  const ids:string[]=raw===undefined?[]:Array.isArray(raw)?raw as string[]:[raw as string];
  const owned=new Set(accessDevices().map(d=>'arc:'+d.device_id));
  if(ids.length>100||ids.some(x=>!owned.has(x)))return renderAdminAccess(req,res,'기기 선택을 확인하세요.',400);
  setClientServiceAccess(db,id,'arc',mode as 'read'|'full',ids);
  adminAccessFailures.ok(key);
  record('access_policy_changed',req,true,adminId());
  return renderAdminAccess(req,res,'접근 정책을 저장했습니다.');
 });

 registerArcOwnerRoutes({app,db,currentUser,requireLogin,requireCsrf,rateLimit:limit(30,120),crossSite,publicUrl:publicOrigin,independent:true,renderLayout:(title,body,kind,lang)=>arcLayout(title,body,kind,lang)});
 app.use((_req,res)=>res.status(404).json({error:'not_found'}));
 app.use((err:unknown,_req:Request,res:Response,_next:NextFunction)=>{if(res.headersSent)return;const status=(err as {status?:number})?.status;res.status(status===413?413:status===400?400:503).json({error:'request_unavailable'});});
 return {app,privateApp,security,sessions};
}
