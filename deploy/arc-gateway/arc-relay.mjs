import http from 'node:http';
import { createHash } from 'node:crypto';
import {openArcAccess} from './access-db.mjs';
import {arcAuthClient,validArcAuthQuery} from 'brc-shared/arc-auth-rpc';
import {RequestBudget} from 'brc-shared/request-budget';
import { pathToFileURL } from 'node:url';
import { dirname,join } from 'node:path';
import { readFileSync,realpathSync,existsSync,lstatSync } from 'node:fs';
import { parseClientAccess } from 'brc-shared/client-access';
import { createRequire } from 'node:module';
import { validateOAuthAccess } from 'brc-shared/oauth-access';
import { trackServerSockets,closeTrackedServer,waitForIdle } from 'brc-shared/lifecycle';
import { installMaintenanceControl } from 'brc-shared/maintenance';
import { createReverseHub } from './reverse-hub.mjs';
import { createArcMcp } from './mcp.mjs';
import { publishArcStatus } from './status-snapshot.mjs';
import { createArcAudit } from './audit.mjs';

// Loopback remains the safe default. Bridge deployments must explicitly opt in
// and publish the container port on host loopback only.
export function arcBindAddress(env=process.env) {
  const address=env.ARC_RELAY_BIND??'127.0.0.1';
  if(address!=='127.0.0.1'&&address!=='0.0.0.0')throw Error('Invalid ARC_RELAY_BIND');
  return address;
}
// The legacy shared issuer remains the default until a separately verified
// ARC authority is available. The protected resource stays /arc/mcp in both modes.
export function arcOAuthIssuer(publicBase, configured) {
  const base=new URL(publicBase).origin;
  if(configured===undefined)return base;
  if(typeof configured!=='string'||!configured)throw Error('Invalid ARC_OAUTH_ISSUER');
  const issuer=new URL(configured);
  if(issuer.protocol!=='https:'||issuer.origin!==base||issuer.username||issuer.password||issuer.search||issuer.hash||!['/','/arc'].includes(issuer.pathname))
    throw Error('Invalid ARC_OAUTH_ISSUER');
  const canonical=issuer.pathname==='/'?base:base+'/arc';
  if(configured!==canonical)throw Error('ARC_OAUTH_ISSUER must be canonical');
  return canonical;
}
const SCOPE = 'mcp:tools';
const sha = value => createHash('sha256').update(value).digest('hex');
function json(res,status,body,headers={}) {
  res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});
  res.end(JSON.stringify(body));
}
export async function verifyToken(dbPath,audience,auth,now=Date.now(),query,used=false) {
  const staticKey=typeof auth==='string'&&/^Bearer (arc_ak_[A-Za-z0-9_-]{43})$/i.exec(auth);
  if(staticKey){
    const key=query?await query('apiKey',sha(staticKey[1])):null;
    if(!key||typeof key.userId!=='string'||typeof key.clientId!=='string')return {status:401,error:'invalid_token'};
    return {status:200,userId:key.userId,clientId:key.clientId,policy:parseClientAccess(null)};
  }
  const match = typeof auth === 'string' && /^Bearer ((?:brc|arc)_at_[A-Za-z0-9_-]{32,256})$/i.exec(auth);
  if (!match) return {status:401,error:'invalid_token'};
  let record;
  if(query)record=await query(used?'oauthUsed':'access',sha(match[1]));
  else{
    const db=openArcAccess(dbPath);
    try{
      const row=db.prepare("SELECT t.user_id,t.client_id,t.scopes,t.resource,t.expires_at,t.revoked FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='access'").get(sha(match[1]));
      record=row?{row,policy:db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(row.client_id)}:null;
    }finally{db.close();}
  }
  const checked=validateOAuthAccess(record?.row,audience,now);
  if(!checked)return {status:401,error:'invalid_token'};
  if(!checked.scopes.includes(SCOPE))return {status:403,error:'insufficient_scope'};
  return {status:200,userId:checked.userId,clientId:checked.clientId,policy:parseClientAccess(record.policy)};

}

export function createArcRelay({dbPath,publicBase,oauthIssuer,catalog,WebSocketServer,reverseHub,clock=Date.now,maxConnections=128,mcpOptions={},audit,query,navigationEnabled,unregisterEnabled=false,web,privateWeb}){
 const base=new URL(publicBase).origin;
 const issuer=arcOAuthIssuer(publicBase,oauthIssuer);
 const hostNavigate=query&&navigationEnabled?async(b,name,args,authorization,invokeNative)=>{
   if(!navigationEnabled(b.deviceId))return null;
   const action=name==='android_press_home'?'home':name==='android_press_recents'?'recents':null;
   if(!action)return null;
   if(Object.keys(args).length!==0)return {isError:true,content:[{type:'text',text:'Invalid navigation arguments.'}]};
   const token=typeof authorization==='string'&&/^Bearer ((?:brc_at_|arc_at_|arc_ak_)[A-Za-z0-9_-]+)$/i.exec(authorization);
   if(!token)throw Error('device_request_failed');
   const hash=sha(token[1]);
   const probe=await query('mumuNavigate',hash,b.deviceId,'probe_'+action);
   if(probe===null)return null;
   if(probe?.ready!==true)return probe;
   const marker=(r,value)=>!r?.isError&&r?.content?.length===1&&r.content[0]?.text===value;
   const prep=await invokeNative('android_host_navigation_sync',{action,phase:'prepare'});
   if(!marker(prep,'ARC_HOST_NAV_READY'))return {isError:true,content:[{type:'text',text:'Local navigation permission or compatible ARC app required; host operation was not dispatched.'}]};
   const result=await query('mumuNavigate',hash,b.deviceId,action);
   if(result===null||result?.isError)return result??{isError:true,content:[{type:'text',text:'MuMu binding changed; host operation was not dispatched.'}]};
   const followed=await invokeNative('android_host_navigation_sync',{action,phase:'follow'});
   if(!marker(followed,'ARC_HOST_NAV_FOLLOWED'))return {isError:true,content:[{type:'text',text:'Host navigation occurred, but ARC target display synchronization is unconfirmed. Inspect before retrying.'}]};
   return result;
 }:undefined;
 const hub=reverseHub??createReverseHub({dbPath,WebSocketServer,publicBase:base,query,hostNavigate});
 const metadataPath='/.well-known/oauth-protected-resource/arc/mcp';
 const route={audience:base+'/arc/mcp',metadata:base+metadataPath};
 const mcp=createArcMcp({catalog,listDevices:hub.list,resolveDevice:hub.resolve,invoke:hub.invoke,verify:(audience,auth,now)=>verifyToken(dbPath,audience,auth,now,query),clock,audit,beforeInvoke:query?async auth=>{const checked=await verifyToken(dbPath,route.audience,auth,clock(),query,true);return checked.status===200?checked:null;}:undefined,...mcpOptions});
 const unregisterBudget=new RequestBudget(120,1200);
 let unregisterPending=0,webPending=0;
 let draining=false,closing;
 async function unregister(req,res,action){
  if(!query)return json(res,503,{error:'unregister_unavailable'});
  if(req.method!=='POST')return json(res,405,{error:'method_not_allowed'},{Allow:'POST'});
  if(!unregisterBudget.allow(req.socket.remoteAddress??'unknown'))return json(res,429,{error:'too_many_requests'},{'Retry-After':'60'});
  const credential=typeof req.headers.authorization==='string'?/^Bearer ([A-Za-z0-9_-]{1,128})$/.exec(req.headers.authorization)?.[1]:undefined;
  if(!credential)return json(res,401,{error:'invalid_credential'});
  if(typeof req.headers['content-type']!=='string'||req.headers['content-type'].split(';')[0].trim().toLowerCase()!=='application/json')return json(res,415,{error:'invalid_content_type'});
  if(Number(req.headers['content-length'])>2048)return json(res,413,{error:'request_too_large'},{Connection:'close'});
  let bytes=0;const parts=[];
  try{
   for await(const data of req){bytes+=data.length;if(bytes>2048)return json(res,413,{error:'request_too_large'});parts.push(data);}
   const body=JSON.parse(Buffer.concat(parts).toString('utf8'));
   if(!body||typeof body!=='object'||Array.isArray(body))return json(res,400,{error:'invalid_request'});
   const raw=JSON.stringify(body);
   if(!validArcAuthQuery({op:'unregister',args:[action,credential,raw]}))return json(res,401,{error:'invalid_credential'});
   if(draining)return json(res,503,{error:'relay_draining'});
   const result=await query('unregister',action,credential,raw);
   if(!result||![200,400,401,404,409,503].includes(result.status)||!result.body||typeof result.body!=='object'||Array.isArray(result.body))return json(res,503,{error:'unregister_unavailable'});
   return json(res,result.status,result.body);
  }catch(e){if(!res.headersSent)return json(res,e instanceof SyntaxError?400:503,{error:e instanceof SyntaxError?'invalid_request':'unregister_unavailable'});}
 }
 function serveWeb(handler,req,res){
  webPending++;let finished=false;
  const done=()=>{if(!finished){finished=true;webPending--;}};
  res.once('finish',done);res.once('close',done);
  try{handler(req,res);}catch{if(!res.headersSent)json(res,503,{error:'request_unavailable'});else res.destroy();}
 }
 const privateServer=privateWeb?http.createServer({maxHeaderSize:16384},(req,res)=>{
  if(draining)return json(res,503,{error:'relay_draining'});
  serveWeb(privateWeb,req,res);
 }):undefined;
 const server=http.createServer({maxHeaderSize:16384},(req,res)=>{
  let path;
  try{path=new URL(req.url??'/','http://127.0.0.1').pathname;}catch{return json(res,400,{error:'invalid_request'});}
  if(path==='/health'){
   if(req.method!=='GET')return json(res,405,{error:'method_not_allowed'},{Allow:'GET'});
   return json(res,200,{ok:true});
  }
  if(path==='/ready'){
   if(draining)return json(res,503,{ready:false});
   if(!query)return json(res,unregisterEnabled?503:200,{ready:!unregisterEnabled});
   void query(unregisterEnabled?'unregisterReady':'ping').then(ok=>json(res,ok===true&&!draining?200:503,{ready:ok===true&&!draining})).catch(()=>json(res,503,{ready:false}));return;
  }
  if(draining)return json(res,503,{error:'relay_draining',message:'Request was not dispatched; retry after maintenance'},{'Retry-After':'5',Connection:'close'});
  if(path===metadataPath||path==='/arc'||path==='/arc/'){
   if(req.method!=='GET'&&req.method!=='HEAD')return json(res,405,{error:'method_not_allowed'},{Allow:'GET, HEAD'});
   // node:http omits the body for HEAD while preserving the GET response headers.
   return json(res,200,{resource:route.audience,authorization_servers:[issuer],scopes_supported:[SCOPE],resource_name:'Android Remote Control (ARC)'});
  }
  const removal=/^\/arc\/device\/unregister\/(status|begin|ack)$/.exec(path);
  if(removal&&unregisterEnabled){
   unregisterPending++;
   void unregister(req,res,removal[1]).catch(()=>{if(!res.headersSent)json(res,503,{error:'unregister_unavailable'});else res.destroy();}).finally(()=>{unregisterPending--;});
   return;
  }
  if(web&&path!=='/arc/mcp'&&(path.startsWith('/arc/')||path==='/.well-known/oauth-authorization-server/arc')){
   return serveWeb(web,req,res);
  }
  if(path!=='/arc/mcp')return json(res,404,{error:'not_found'});
  void mcp(req,res,route).catch(()=>{if(!res.headersSent)json(res,500,{error:'relay_error'});else res.destroy();});
 });
 const listeners=[server,privateServer].filter(Boolean).map(listener=>{
  listener.headersTimeout=15000;
  listener.requestTimeout=120000;
  listener.maxConnections=maxConnections;
  listener.on('clientError',(_err,socket)=>socket.destroy());
  return [listener,trackServerSockets(listener)];
 });
 hub.attach(server);
 const pendingCount=()=> (hub.pendingCount?.()??0)+unregisterPending+webPending;
 return {server,privateServer,hub,
  async prepareDeploy(){if(closing)return {ready:false,pending:pendingCount(),activeJobs:0,unknownDevices:0};draining=true;hub.beginDrain?.();try{const offlineDevices=await hub.offlineCount?.()??0;const pending=pendingCount();return {ready:pending===0,pending,activeJobs:0,unknownDevices:0,offlineDevices};}catch{return {ready:false,pending:pendingCount(),activeJobs:0,unknownDevices:1,offlineDevices:0};}},
  resume(){if(!closing){draining=false;hub.resume?.();}},
  close(){
   if(closing)return closing;
   draining=true;hub.beginDrain?.();
   closing=(async()=>{
    const done=Promise.all(listeners.map(([listener,sockets])=>closeTrackedServer(listener,sockets)));
    await waitForIdle(pendingCount,1500);
    hub.close?.();
    await done;
   })();
   return closing;
  }
 };
}

if(process.argv[1]&&existsSync(process.argv[1])&&import.meta.url===pathToFileURL(realpathSync(process.argv[1])).href){
 const port=Number(process.env.ARC_RELAY_PORT??8889);
 const publicBase=process.env.ARC_PUBLIC_ORIGIN;
 if(!publicBase)throw Error('ARC_PUBLIC_ORIGIN required');
 process.umask(0o077);
 const socket=process.env.ARC_AUTH_SOCKET,dbPath=process.env.ARC_AUTH_DB,navigationSocket=process.env.ARC_NAVIGATION_SOCKET;
 if(Boolean(socket)===Boolean(dbPath))throw Error('Configure exactly one ARC authority');
 const privatePort=Number(process.env.ARC_PRIVATE_ADMIN_PORT);
 let query,web,privateWeb,authorityStore,receiptTimer,stopUserSync=()=>{};
 const navIds=new Set((process.env.ARC_NAVIGATION_DEVICE_IDS??'').split(',').filter(Boolean));
 if(navigationSocket&&(!dbPath||!navIds.size||navIds.size>16||[...navIds].some(id=>!(/^[A-Za-z0-9_-]{1,80}$/.test(id)))))throw Error('Explicit ARC navigation device IDs required');
 if(dbPath){
  const privateOrigin=process.env.ARC_PRIVATE_ADMIN_ORIGIN??process.env.ARC_BRC_ADMIN_ORIGIN;
  if(!privateOrigin||!Number.isInteger(privatePort)||privatePort<1||privatePort>65535||privatePort===port)throw Error('Independent ARC requires a separate private admin listener');
  const secretPath=process.env.ARC_SESSION_SECRET_FILE;
  if(!secretPath||!lstatSync(secretPath).isFile()||(lstatSync(secretPath).mode&0o077)!==0)throw Error('Private ARC session secret file required');
  if(!lstatSync(dbPath).isFile()||(lstatSync(dbPath).mode&0o077)!==0)throw Error('Private prepared ARC database required');
  const {DatabaseSync}=await import('node:sqlite');
  const check=new DatabaseSync(dbPath,{readOnly:true});
  try{
   if(!check.prepare('SELECT schema_version FROM arc_database_ready WHERE schema_version=1').get())throw Error('ARC migration incomplete');
   for(const table of ['devices','device_codes','connection_links']){
    if(check.prepare("SELECT 1 FROM sqlite_master WHERE name=? AND type='table'").get(table)&&check.prepare('SELECT 1 FROM '+table+' LIMIT 1').get())throw Error('BRC data in ARC database');
   }
   if(check.prepare("SELECT 1 FROM tokens WHERE resource IS NULL OR resource<>? LIMIT 1").get(publicBase+'/arc/mcp')||check.prepare("SELECT 1 FROM api_keys WHERE service<>'arc' LIMIT 1").get())throw Error('Non-ARC credentials in ARC database');
  }finally{check.close();}
  const {SqliteStore}=await import('../../packages/relay/dist/store/sqlite.js');
  const {createArcWebAuthority}=await import('../../packages/relay/dist/arc-web.js');
  const {createArcAuthority,createArcNavigation}=await import('brc-shared/arc-authority');
  const {finishRemovedAccounts}=await import('../../packages/relay/dist/features/account-lifecycle.js');
  authorityStore=new SqliteStore(dbPath);
  const arcAdminId=String(authorityStore.db.prepare('SELECT id FROM users WHERE username=?').get((process.env.ARC_ADMIN_USER??'').trim()||'admin')?.id??'');
  const reconcileAccounts=()=>{try{finishRemovedAccounts(authorityStore.db,arcAdminId);}catch{console.error('ARC account reconciliation failed');}};
  const {pruneRemovalReceipts}=await import('brc-shared/device-unregister');
  pruneRemovalReceipts(authorityStore.db);
  receiptTimer=setInterval(()=>{try{pruneRemovalReceipts(authorityStore.db);}catch{console.error('ARC receipt housekeeping failed');}reconcileAccounts();},600000);receiptTimer.unref();
  ({app:web,privateApp:privateWeb}=createArcWebAuthority(authorityStore,publicBase,readFileSync(secretPath,'utf8').trim(),privateOrigin));
  const bridge=navigationSocket?arcAuthClient(navigationSocket):undefined;
  const navigate=bridge?createArcNavigation(authorityStore.db,publicBase+'/arc/mcp',(owner,device,action)=>bridge('boundNavigate',owner,device,action)):undefined;
  const authority=createArcAuthority(authorityStore.db,publicBase+'/arc/mcp',navigate,reconcileAccounts);
  query=async(op,...args)=>authority({op,args});
  if(bridge){
   try{
    const {startArcUserSync}=await import('../../packages/relay/dist/features/arc-user-sync.js');
    stopUserSync=startArcUserSync(authorityStore.db,bridge,{intervalMs:Number(process.env.ARC_USER_SYNC_INTERVAL_MS??2000)}).stop;
   }catch{console.error('ARC user sync unavailable');}
  }
 }else query=arcAuthClient(socket);
 const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url),'utf8'));
 const {WebSocketServer}=createRequire(import.meta.url)('ws');
 process.umask(0o077);
 const audit=createArcAudit(process.env.ARC_AUDIT_DB??'/run/arc-status/arc-audit.sqlite');
 const relay=createArcRelay({publicBase,oauthIssuer:dbPath?publicBase+'/arc':process.env.ARC_OAUTH_ISSUER,unregisterEnabled:!!dbPath||process.env.ARC_UNREGISTER_ROUTE==='1',catalog,WebSocketServer,audit,query,web,privateWeb,navigationEnabled:socket?()=>existsSync(join(dirname(socket),"mumu-navigation.json")):navigationSocket?id=>navIds.has(id):undefined});
 const {server,hub}=relay;
 const stopStatus=publishArcStatus(undefined,hub);
 server.once('close',stopStatus);
 process.umask(0o077);
 let stopControl=()=>{};
 if(process.env.ARC_MAINTENANCE_SOCKET){stopControl=installMaintenanceControl(relay,(level,msg)=>console.log('ARC '+level+' '+msg),process.env.ARC_MAINTENANCE_SOCKET);}
 let stopping=false;
 async function stop(){
  if(stopping)return;stopping=true;console.log('ARC shutting down: draining requests');
  const timer=setTimeout(()=>{console.error('ARC shutdown deadline exceeded');process.exit(1);},8500);
  try{stopControl();stopStatus();stopUserSync();await relay.close();clearInterval(receiptTimer);authorityStore?.close();audit.close();clearTimeout(timer);console.log('ARC shutdown complete');process.exit(0);}
  catch{clearTimeout(timer);console.error('ARC shutdown failed');process.exit(1);}
 }
 process.on('SIGTERM',stop);process.on('SIGINT',stop);
 const bind=arcBindAddress();
 relay.privateServer?.listen(privatePort,bind,()=>console.log('ARC private operator listener ready'));
 server.listen(port,bind,()=>console.log('ARC Relay listening on '+bind+':'+port));
}
