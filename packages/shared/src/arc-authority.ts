import type { DatabaseSync } from 'node:sqlite';
import { accountState, clientServiceAccess } from './service-auth-state.js';
import { validArcAuthQuery, type ArcAuthQuery } from './arc-auth-rpc.js';
import { validateOAuthAccess,type AccessRecord } from './oauth-access.js';
import { allowedDevice,parseClientAccess } from './client-access.js';
import { handleDeviceUnregister } from './device-unregister.js';

/** Narrow ARC authorization queries. Database ownership belongs to the caller. */
export function createArcAuthority(db:DatabaseSync,audience:string,navigate?:(hash:string,device:string,action:string)=>Promise<unknown>,onUnregisterComplete?:()=>void) {
  return (q:ArcAuthQuery)=>{
    if(!validArcAuthQuery(q))throw Error('invalid ARC authorization query');
    switch(q.op){
      case 'ping':return true;
      case 'unregisterReady':return db.prepare("PRAGMA table_info(device_unregister)").all().some(c=>c.name==='receipt_service');
      case 'unregister':{
        const [action,credential,raw]=q.args;
        const body:unknown=JSON.parse(raw);
        if(!body||typeof body!=='object'||Array.isArray(body))return {status:400,body:{error:'invalid_request'}};
        const result=handleDeviceUnregister(db,action,credential,body as Record<string,unknown>,'arc');
        if(result.completed)onUnregisterComplete?.();
        return {status:result.status,body:result.body};
      }
      case 'mumuNavigate':return navigate?.(q.args[0],q.args[1],q.args[2])??null;
      case 'access':
      case 'oauthUsed': {
        const row=db.prepare("SELECT t.user_id,t.client_id,t.scopes,t.resource,t.expires_at,t.revoked FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='access' AND t.resource=?").get(q.args[0],audience);
        if(!row||accountState(db,String(row.user_id))!=='active')return null;
        if(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='oauth_disabled_clients'").get() && db.prepare('SELECT 1 FROM oauth_disabled_clients WHERE client_id=?').get(String(row.client_id)))return null;
        if(q.op==='oauthUsed'&&row.revoked===0&&typeof row.expires_at==='number'&&row.expires_at>Date.now()&&String(row.scopes).split(/\s+/).includes('mcp:tools')&&db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='oauth_grants'").get()){
          db.prepare('UPDATE oauth_grants SET last_used=MAX(COALESCE(last_used,0),?) WHERE user_id=? AND client_id=? AND resource=?').run(Date.now(),String(row.user_id),String(row.client_id),audience);
        }
        const policy=clientServiceAccess(db,String(row.client_id),'arc');
        return {row,policy:{mode:policy.mode,device_ids:policy.deviceIds===null?null:JSON.stringify(policy.deviceIds)}};
      }
      case 'apiKey': {
        if(!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_keys'").get())return null;
        const now=Date.now();
        const row=db.prepare("SELECT k.user_id,k.prefix FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=? AND k.service='arc' AND k.revoked=0 AND (k.expires_at IS NULL OR k.expires_at>?)").get(q.args[0],now);
        if(!row||accountState(db,String(row.user_id))!=='active')return null;
        db.prepare('UPDATE api_keys SET last_used=? WHERE key_hash=?').run(now,q.args[0]);
        return {userId:row.user_id,clientId:'apikey:'+row.prefix};
      }
      case 'deviceToken':
      case 'device':{
        const row=q.op==='deviceToken'?db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.token_hash=? AND d.enabled=1').get(q.args[0]):db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.user_id=? AND d.device_id=? AND d.enabled=1').get(...q.args);
        return row&&accountState(db,String(row.user_id))==='active'?row:null;
      }
      case 'devices':return accountState(db,q.args[0])==='active'?db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices WHERE user_id=? AND user_id IN (SELECT id FROM users) ORDER BY name,device_id LIMIT 2001').all(q.args[0]):[];
      case 'allDevices':return db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices WHERE user_id IN (SELECT id FROM users) LIMIT 2001').all().map(row=>accountState(db,String(row.user_id))==='active'?row:{...row,enabled:0});
    }
  };
}


// The split service validates ARC credentials and device policy before dispatching
// only the already-authorized owner, device ID and fixed action to the BRC host.
export function createArcNavigation(db:DatabaseSync,audience:string,dispatch:(owner:string,device:string,action:string)=>Promise<unknown>){
 const authority=createArcAuthority(db,audience);
 const denied=()=>({isError:true,content:[{type:'text',text:'MuMu navigation is not authorized.'}]});
 return async(hash:string,device:string,action:string)=>{
  if(!validArcAuthQuery({op:'mumuNavigate',args:[hash,device,action]}))return denied();
  const record=authority({op:'access',args:[hash]}) as {row:AccessRecord;policy:{mode:unknown;device_ids:unknown}}|null;
  const access=validateOAuthAccess(record?.row,audience);
  let owner:string;
  if(access){
   const policy=parseClientAccess(record!.policy);
   if(!access.scopes.includes('mcp:tools')||policy.mode!=='full'||!allowedDevice(policy,'arc',device))return denied();
   owner=access.userId;
  }else{
   const key=authority({op:'apiKey',args:[hash]}) as {userId:string}|null;
   if(!key||typeof key.userId!=='string')return denied();
   owner=key.userId;
  }
  if(!authority({op:'device',args:[owner,device]}))return denied();
  return dispatch(owner,device,action);
 };
}
