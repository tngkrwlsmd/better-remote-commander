import { clientServiceAccess } from '../auth/client-service-access.js';
import { readFileSync } from 'node:fs';
import { win32 } from 'node:path';
import type { DeviceHub } from '../device-hub.js';
import type { SqliteStore } from '../store/sqlite.js';
import { invokeTool } from '../mcp/invoke.js';
import { validateOAuthAccess, type AccessRecord } from 'brc-shared/oauth-access';
import { allowedDevice } from 'brc-shared/client-access';

type Binding = {arcDeviceId:string;hostDeviceId:string;scriptPath:string;arcOwnerId?:string;brcOwnerId?:string};
const id = (x:unknown):x is string => typeof x==='string' && /^[A-Za-z0-9_-]{1,80}$/.test(x);
const error = (text:string) => ({isError:true,content:[{type:'text',text}]});
function readBinding(path:string,device:string):Binding|undefined {
  let bytes:Buffer;
  try{bytes=readFileSync(path);}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return;throw e;}
  if(bytes.length>16384)throw Error('Invalid MuMu navigation binding');
  const entries:unknown=JSON.parse(bytes.toString('utf8'));
  if(!Array.isArray(entries)||entries.length>16)throw Error('Invalid MuMu navigation binding');
  const seen=new Set<string>();
  for(const x of entries){
    if(!x||!id(x.arcDeviceId)||!id(x.hostDeviceId)||seen.has(x.arcDeviceId)||
       ((x.arcOwnerId!==undefined||x.brcOwnerId!==undefined)&&(!id(x.arcOwnerId)||!id(x.brcOwnerId)))||
       typeof x.scriptPath!=='string'||x.scriptPath.length>240||
       !/^[A-Za-z]:\\[^<>:"|?*\r\n]+\.ps1$/i.test(x.scriptPath)||
       win32.normalize(x.scriptPath)!==x.scriptPath)throw Error('Invalid MuMu navigation binding');
    seen.add(x.arcDeviceId);
  }
  return entries.find(x=>x.arcDeviceId===device);
}

/** Owner-configured, exact device binding; never accept a client-supplied host, path or command. */
export function createMuMuNavigator(hub:DeviceHub,store:SqliteStore,audience:string,configPath:string){
  const navigate=createBoundMuMuNavigator(hub,store,configPath);
  return async (hash:string,arcId:string,action:string)=>{
    if(!readBinding(configPath,arcId))return null;
    if(!/^[a-f0-9]{64}$/.test(hash)||!id(arcId)||!['home','recents','probe_home','probe_recents'].includes(action))return error('Invalid MuMu navigation request.');
    const db=store.db;
    const row=db.prepare("SELECT t.user_id,t.client_id,t.resource,t.scopes,t.expires_at,t.revoked FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='access' AND t.resource=?").get(hash,audience);
    const checked=validateOAuthAccess(row as unknown as AccessRecord,audience);
    let userId:string,clientId:string;
    if(checked){
      if(!checked.scopes.includes('mcp:tools')||
         (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='oauth_disabled_clients'").get() &&
          db.prepare('SELECT 1 FROM oauth_disabled_clients WHERE client_id=?').get(checked.clientId)))return error('MuMu navigation is not authorized.');
      const policy=clientServiceAccess(db,checked.clientId,'arc');
      if(policy.mode!=='full'||!allowedDevice(policy,'arc',arcId))return error('MuMu navigation is not authorized.');
      userId=checked.userId;clientId=checked.clientId;
    }else{
      const key=db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_keys'").get() &&
        db.prepare("SELECT k.user_id,k.prefix FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=? AND k.service='arc' AND k.revoked=0 AND (k.expires_at IS NULL OR k.expires_at>?)").get(hash,Date.now());
      if(!key||typeof key.user_id!=='string'||typeof key.prefix!=='string')return error('MuMu navigation is not authorized.');
      userId=key.user_id;clientId='apikey:'+key.prefix;
    }
    if(!store.getUser(userId))return error('MuMu navigation is not authorized.');
    if(!db.prepare('SELECT 1 FROM arc_reverse_devices WHERE device_id=? AND user_id=? AND enabled=1').get(arcId,userId))return error('MuMu navigation is not authorized.');
    return navigate(userId,arcId,action,clientId);
  };
}

/** Host side of the split bridge. The private socket is the service boundary;
 * there is no ARC data, credential hash, path, host ID or command input. */
export function createBoundMuMuNavigator(hub:DeviceHub,store:SqliteStore,configPath:string,isolated=false){
  const busy=new Set<string>();
  return async (userId:string,arcId:string,action:string,clientId='arc-service')=>{
    const binding=readBinding(configPath,arcId);
    if(!binding)return null;
    if(!id(userId)||!id(arcId)||!['home','recents','probe_home','probe_recents'].includes(action))return error('MuMu navigation is not authorized.');
    const hostOwner=isolated?(binding.arcOwnerId===userId?binding.brcOwnerId:undefined):userId;
    if(!hostOwner||!store.getUser(hostOwner))return error('MuMu navigation is not authorized.');
    const host=hub.get(binding.hostDeviceId),registration=store.getDevice(binding.hostDeviceId);
    if(!host||host.ownerId!==hostOwner||!host.info.platform.startsWith('win32')||!registration||registration.user_id!==hostOwner||registration.paused)return error('Bound MuMu host is offline, paused or not authorized.');
    if(busy.has(binding.hostDeviceId))return error('Bound MuMu host navigation is busy.');
    if(action.startsWith('probe_'))return {ready:true};
    busy.add(binding.hostDeviceId);
    try{
      const outcome=await invokeTool(hub,store,{userId:hostOwner,clientId:'arc-navigation:'+clientId},'run_command',{
        deviceId:binding.hostDeviceId,program:'powershell.exe',
        argv:['-NoProfile','-NonInteractive','-File',binding.scriptPath,'-Action',action],
        cwd:win32.dirname(binding.scriptPath),timeout_ms:18000,maxOutputChars:1500
      },{timeoutMs:20000});
      if(outcome.ok&&!outcome.result.isError){
        const result=outcome.result.structuredContent;
        if(result?.exitCode===0&&result.commandExecuted===true&&result.timedOut!==true&&result.cancelled!==true&&typeof result.stdout==='string'&&result.stdout.trim()==='ARC_MUMU_NAV_OK '+action){
          return {content:[{type:'text',text:action==='home'?'Home screen verified via MuMu host navigation.':'Recent apps screen verified via MuMu host navigation.'}]};
        }
      }
      return error('MuMu host navigation failed or its outcome is unknown. Inspect the screen before retrying.');
    }finally{busy.delete(binding.hostDeviceId);}
  };
}
