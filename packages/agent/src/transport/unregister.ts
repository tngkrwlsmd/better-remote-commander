import type { DeviceCredentials } from './pairing.js';
import { loadCredentials,clearCredentials,homeDir,hasPendingRemoval } from './pairing.js';
import { createHash,randomUUID } from 'node:crypto';
import { mkdirSync,readFileSync,writeFileSync,renameSync,unlinkSync,lstatSync,existsSync } from 'node:fs';
import path from 'node:path';
import { normalizeRelayUrl } from './relay-url.js';

type State={relayUrl:string;deviceId:string;tokenHash:string;operationId?:string;receipt?:string};
type Result='none'|'active'|'complete'|'forced';
const file=()=>path.join(homeDir(),'unregister.json');
const hash=(x:string)=>createHash('sha256').update(x).digest('hex');
const validId=(x:unknown)=>typeof x==='string'&&/^[a-f0-9-]{36}$/.test(x);
const validReceipt=(x:unknown)=>typeof x==='string'&&/^unreg_[A-Za-z0-9_-]{43}$/.test(x);
function readState():State|null {
 try {
  const p=file(),st=lstatSync(p);if(!st.isFile()||st.isSymbolicLink()||st.size>8192)throw Error('Invalid removal state');
  const s=JSON.parse(readFileSync(p,'utf8')) as State;
  if(!s||typeof s.relayUrl!=='string'||normalizeRelayUrl(s.relayUrl)!==s.relayUrl||typeof s.deviceId!=='string'||!s.deviceId||s.deviceId.length>256||!(/^[a-f0-9]{64}$/.test(s.tokenHash))||((s.operationId!==undefined||s.receipt!==undefined)&&(!validId(s.operationId)||!validReceipt(s.receipt))))throw Error('Invalid removal state');
  return s;
 }catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return null;throw e;}
}
function writeState(s:State):void {
 mkdirSync(homeDir(),{recursive:true});
 const tmp=path.join(homeDir(),'.unregister-'+randomUUID()+'.tmp');
 try{writeFileSync(tmp,JSON.stringify(s),{mode:0o600,flag:'wx',flush:true});renameSync(tmp,file());}
 finally{try{unlinkSync(tmp);}catch{}}
}
const matches=(s:State,c:DeviceCredentials)=>s.relayUrl===c.relayUrl&&s.deviceId===c.deviceId&&s.tokenHash===hash(c.deviceToken);
async function post(base:string,action:string,credential:string,body:object):Promise<Record<string,unknown>> {
 const res=await fetch(base+'/device/unregister/'+action,{method:'POST',headers:{authorization:'Bearer '+credential,'content-type':'application/json'},body:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(15000)});
 if(!res.ok)throw Error('Registration removal request failed (HTTP '+res.status+')');
 const result=await res.json();
 if(!result||typeof result!=='object'||Array.isArray(result))throw Error('Invalid removal response');
 return result as Record<string,unknown>;
}
// Serialized in this process; persistent marker also blocks pairing in another process.
let tail:Promise<unknown>=Promise.resolve();
export function synchronizeSavedRemoval(begin=false,expected?:DeviceCredentials,beforeErase?:()=>Promise<void>):Promise<Result>{
 const run=tail.catch(()=>{}).then(()=>perform(begin,expected,beforeErase));tail=run;return run;
}
async function perform(begin:boolean,expected?:DeviceCredentials,beforeErase?:()=>Promise<void>):Promise<Result>{
 let state=readState(),saved=loadCredentials();
 if(expected&&saved&&(saved.deviceId!==expected.deviceId||saved.relayUrl!==expected.relayUrl||saved.deviceToken!==expected.deviceToken))throw Error('Saved registration changed');
 if(expected&&state&&!matches(state,expected))throw Error('Another registration removal is pending');
 if(!state&&!saved)return 'none';
 if(state&&saved&&!matches(state,saved))throw Error('Saved registration changed');
 if(begin&&!state&&saved){
  state={relayUrl:saved.relayUrl,deviceId:saved.deviceId,tokenHash:hash(saved.deviceToken)};
  writeState(state);
 }
 if(!state?.receipt){
  if(!saved)throw Error('Registration credential missing before server confirmation');
  const offered=await post(saved.relayUrl,state?'begin':'status',saved.deviceToken,{kind:'brc',device_id:saved.deviceId});
  if(offered.state==='active'&&!state)return 'active';
  if(offered.state!=='pending'||!validId(offered.operation_id)||!validReceipt(offered.receipt))throw Error('Invalid removal offer');
  // Re-read after network I/O so a completed concurrent operation is not resurrected.
  const latest=readState(),current=loadCredentials();
  if(!current&&!latest)return 'complete';
  if(current&&(current.deviceToken!==saved.deviceToken||current.deviceId!==saved.deviceId||current.relayUrl!==saved.relayUrl))throw Error('Saved registration changed');
  if(latest&&!matches(latest,saved))throw Error('Another removal is pending');
  if(latest?.receipt&&latest.operationId!==offered.operation_id)throw Error('Removal operation changed');
  state={relayUrl:saved.relayUrl,deviceId:saved.deviceId,tokenHash:hash(saved.deviceToken),operationId:offered.operation_id as string,receipt:offered.receipt as string};
  writeState(state);
 }
 if(!state?.receipt||!state.operationId)throw Error('Missing removal receipt');
 await beforeErase?.();
 saved=loadCredentials();
 if(saved&&!matches(state,saved))throw Error('Saved registration changed');
 // Save the receipt before removing the credential; never acknowledge if deletion fails.
 if(!saved&&existsSync(path.join(homeDir(),'device.json')))throw Error('Local credential file is unreadable or invalid');
 clearCredentials();
 if(existsSync(path.join(homeDir(),'device.json')))throw Error('Local registration still exists');
 const result=await post(state.relayUrl,'ack',state.receipt,{operation_id:state.operationId});
 if(result.operation_id!==state.operationId||!['complete','forced'].includes(String(result.state)))throw Error('Invalid removal completion');
 const current=readState();
 if(current?.operationId===state.operationId)unlinkSync(file());
 else if(current)throw Error('Removal operation changed');
 return result.state as Result;
}
export {hasPendingRemoval};
