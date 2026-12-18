import type { DatabaseSync } from 'node:sqlite';
import { createHash,createHmac,randomUUID } from 'node:crypto';

export type DeviceKind='brc'|'arc';
type Device={device_id:string;user_id:string;token_hash:string};
type Removal={id:string;kind:DeviceKind|null;device_id:string|null;user_id:string|null;token_hash:string|null;receipt_hash:string|null;requested_at:number;completed_at:number|null;forced:number;prior_paused:number|null;receipt_service:DeviceKind|null};
const table=(kind:DeviceKind)=>kind==='brc'?'devices':'arc_reverse_devices';
const exists=(db:DatabaseSync,t:string)=>!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(t);
const hash=(s:string)=>createHash('sha256').update(s).digest('hex');
const receipt=(token:string,id:string)=>'unreg_'+createHmac('sha256',token).update('device-unregister-v1:'+id).digest('base64url');
const idOk=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9-]{36}$/.test(v);
const kindOk=(v:unknown):v is DeviceKind=>v==='brc'||v==='arc';
const tokenKind=(token:string):DeviceKind|null=>/^brc_dev_[A-Za-z0-9_-]{43}$/.test(token)?'brc':/^arc_dev_[A-Za-z0-9_-]{43}$/.test(token)?'arc':null;
export function createUnregisterSchema(db:DatabaseSync):void{
 db.exec("CREATE TABLE IF NOT EXISTS device_unregister (id TEXT PRIMARY KEY,kind TEXT,device_id TEXT,user_id TEXT,token_hash TEXT,receipt_hash TEXT,requested_at INTEGER NOT NULL,completed_at INTEGER,forced INTEGER NOT NULL DEFAULT 0,prior_paused INTEGER,receipt_service TEXT CHECK(receipt_service IN ('brc','arc')),UNIQUE(kind,device_id)); CREATE INDEX IF NOT EXISTS device_unregister_completed ON device_unregister(completed_at);");
 if(!db.prepare("PRAGMA table_info(device_unregister)").all().some(c=>c.name==="prior_paused"))db.exec("ALTER TABLE device_unregister ADD COLUMN prior_paused INTEGER");
 if(!db.prepare("PRAGMA table_info(device_unregister)").all().some(c=>c.name==="receipt_service"))db.exec("ALTER TABLE device_unregister ADD COLUMN receipt_service TEXT CHECK(receipt_service IN ('brc','arc'))");
 db.prepare("UPDATE device_unregister SET receipt_service=kind WHERE receipt_service IS NULL AND kind IN ('brc','arc')").run();
}
export function pendingRemoval(db:DatabaseSync,kind:DeviceKind,id:string):Removal|undefined{
 if(!exists(db,'device_unregister'))return;
 return db.prepare('SELECT * FROM device_unregister WHERE kind=? AND device_id=? AND completed_at IS NULL').get(kind,id) as Removal|undefined;
}
function transaction<T>(db:DatabaseSync,fn:()=>T):T{
 db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}
}
export function beginRemoval(db:DatabaseSync,kind:DeviceKind,id:string,owner:string):Removal|null{
  const d=db.prepare('SELECT device_id,user_id,token_hash FROM '+table(kind)+' WHERE device_id=? AND user_id=?').get(id,owner) as Device|undefined;
  if(!d)return null;
  const previous=pendingRemoval(db,kind,id);
  if(previous)return previous;
  const op=randomUUID();
  const prior=kind==='brc'?Number(db.prepare('SELECT paused FROM devices WHERE device_id=? AND user_id=?').get(id,owner)?.paused):null;
  db.prepare('INSERT INTO device_unregister(id,kind,device_id,user_id,token_hash,requested_at,prior_paused,receipt_service) VALUES(?,?,?,?,?,?,?,?)').run(op,kind,id,owner,d.token_hash,Date.now(),prior,kind);
  db.prepare('UPDATE '+table(kind)+' SET '+(kind==='brc'?'paused=1':'enabled=0')+' WHERE device_id=? AND user_id=?').run(id,owner);
  return pendingRemoval(db,kind,id)!;
}
export function requestRemoval(db:DatabaseSync,kind:DeviceKind,id:string,owner:string):Removal|null{
 return transaction(db,()=>beginRemoval(db,kind,id,owner));
}
export function cancelBrcRemoval(db:DatabaseSync,id:string,owner:string):boolean{
 return transaction(db,()=>{
  const r=pendingRemoval(db,'brc',id);
  // Once a receipt is issued the client may already have erased credentials.
  if(!r||r.user_id!==owner||r.receipt_hash!==null||(r.prior_paused!==0&&r.prior_paused!==1))return false;
  const updated=db.prepare('UPDATE devices SET paused=? WHERE device_id=? AND user_id=? AND token_hash=?').run(r.prior_paused,id,owner,r.token_hash);
  if(Number(updated.changes)!==1)return false;
  db.prepare('DELETE FROM device_unregister WHERE id=? AND receipt_hash IS NULL AND completed_at IS NULL').run(r.id);
  return true;
 });
}
function finish(db:DatabaseSync,r:Removal,forced:boolean):void{
 const kind=r.kind!,id=r.device_id!,owner=r.user_id!;
 const d=db.prepare('SELECT token_hash FROM '+table(kind)+' WHERE device_id=? AND user_id=?').get(id,owner) as {token_hash:string}|undefined;
 // Never remove a different registration that replaced this operation.
 if(!d||d.token_hash!==r.token_hash)throw Error('registration_changed');
 if(kind==='brc'){
  if(exists(db,'device_plugins'))db.prepare('DELETE FROM device_plugins WHERE device_id=?').run(id);
  if(exists(db,'device_codes'))db.prepare('DELETE FROM device_codes WHERE device_id=? AND user_id=?').run(id,owner);
  if(exists(db,'plugin_requests'))db.prepare("UPDATE plugin_requests SET status='denied',decided_at=?,result='registration removed' WHERE device_id=? AND user_id=? AND status='pending'").run(Date.now(),id,owner);
 }
 // Preserve allowlist semantics: an empty list is not unrestricted access.
 if(exists(db,'security_client_access')){
  const rows=db.prepare('SELECT client_id,device_ids FROM security_client_access WHERE device_ids IS NOT NULL').all() as {client_id:string;device_ids:string}[];
  for(const row of rows){
   const ids:unknown=JSON.parse(row.device_ids);
   if(!Array.isArray(ids)||ids.some(x=>typeof x!=='string'))throw Error('invalid_access_policy');
   const key=kind==='arc'?'arc:'+id:id;
   if(ids.includes(key))db.prepare('UPDATE security_client_access SET device_ids=? WHERE client_id=?').run(JSON.stringify(ids.filter(x=>x!==key)),row.client_id);
  }
 }
 if(exists(db,'security_service_access')){
  for(const row of db.prepare('SELECT client_id,device_ids FROM security_service_access WHERE service=? AND device_ids IS NOT NULL').all(kind) as {client_id:string;device_ids:string}[]){
   const ids:unknown=JSON.parse(row.device_ids);
   if(!Array.isArray(ids)||ids.some(x=>typeof x!=='string'))throw Error('invalid_access_policy');
   const key=kind==='arc'?'arc:'+id:id;
   if(ids.includes(key))db.prepare('UPDATE security_service_access SET device_ids=? WHERE client_id=? AND service=?').run(JSON.stringify(ids.filter(x=>x!==key)),row.client_id,kind);
  }
 }
 db.prepare('DELETE FROM '+table(kind)+' WHERE device_id=? AND user_id=? AND token_hash=?').run(id,owner,r.token_hash);
 // Keep a minimal replay receipt, not the deleted registration or its credential.
 db.prepare('UPDATE device_unregister SET kind=NULL,device_id=NULL,user_id=NULL,token_hash=NULL,prior_paused=NULL,receipt_service=?,completed_at=?,forced=? WHERE id=?').run(kind,Date.now(),forced?1:0,r.id);
}
export function forceRemoval(db:DatabaseSync,kind:DeviceKind,id:string,owner:string):boolean{
 return transaction(db,()=>{
  const r=pendingRemoval(db,kind,id);
  if(!r||r.user_id!==owner)return false;
  finish(db,r,true);return true;
 });
}
// Administrator-confirmed server-side removal; does not erase client files or settings.
export function deleteRegistration(db:DatabaseSync,kind:DeviceKind,id:string,owner:string):boolean{
 return transaction(db,()=>{
  const r=beginRemoval(db,kind,id,owner);
  if(!r)return false;
  finish(db,r,true);return true;
 });
}
export function pruneRemovalReceipts(db:DatabaseSync,now=Date.now()):void{
 db.prepare('DELETE FROM device_unregister WHERE completed_at IS NOT NULL AND completed_at<?').run(now-30*86400000);
}
export type UnregisterReply = {status:number;body:Record<string,unknown>;pending?:{kind:DeviceKind;deviceId:string};completed?:boolean};
const reply=(status:number,body:Record<string,unknown>):UnregisterReply=>({status,body});
/** One transaction owner, shared by the old compatibility route and the service-specific route. */
export function handleDeviceUnregister(db:DatabaseSync,action:string,auth:string|undefined,body:Record<string,unknown>,service?:DeviceKind):UnregisterReply {
 if(!auth)return reply(401,{error:'invalid_credential'});
 try{
  if(action==='ack'){
   if(!/^unreg_[A-Za-z0-9_-]{43}$/.test(auth)||!idOk(body?.operation_id))return reply(400,{error:'invalid_receipt'});
   const operationId=body.operation_id;
   const result=transaction(db,()=>{
    const r=db.prepare('SELECT * FROM device_unregister WHERE id=? AND receipt_hash=?').get(operationId,hash(auth)) as Removal|undefined;
    if(!r)return reply(401,{error:'invalid_receipt'});
    if(service){
     const owner=r.receipt_service??r.kind;
     // Historical completed receipts intentionally lack a service identifier.
     // Only a matching proof can request compatibility; it cannot mutate data.
     if(owner===null&&r.completed_at!==null)return reply(404,{error:'not_found'});
     if(owner!==service)return reply(401,{error:'invalid_receipt'});
    }
    if(r.completed_at===null)finish(db,r,false);
    return {...reply(200,{state:r.forced?'forced':'complete',operation_id:operationId}),completed:true};
   });
   return result;
  }
  if(action!=='status'&&action!=='begin')return reply(404,{error:'unknown_action'});
  const kind=tokenKind(auth);
  if(!kind||(service&&kind!==service)||!kindOk(body?.kind)||body.kind!==kind||!exists(db,table(kind)))return reply(401,{error:'invalid_credential'});
  const id=body?.device_id;
  if((kind==='brc'||id!==undefined)&&(typeof id!=='string'||!id||id.length>256))return reply(400,{error:'invalid_device_id'});
  const d=db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM '+table(kind)+' d JOIN users u ON u.id=d.user_id WHERE d.token_hash=?').get(hash(auth)) as Device|undefined;
  if(!d||(id!==undefined&&d.device_id!==id))return reply(401,{error:'invalid_credential'});
  const r=action==='begin'?requestRemoval(db,kind,d.device_id,d.user_id):pendingRemoval(db,kind,d.device_id);
  if(!r)return reply(200,{state:'active'});
  if(r.token_hash!==d.token_hash)return reply(409,{error:'registration_changed'});
  const proof=receipt(auth,r.id);
  db.prepare('UPDATE device_unregister SET receipt_hash=?,receipt_service=? WHERE id=? AND completed_at IS NULL').run(hash(proof),kind,r.id);
  return {...reply(200,{state:'pending',operation_id:r.id,receipt:proof}),pending:{kind,deviceId:d.device_id}};
 }catch{return reply(503,{error:'unregister_unavailable'});}
}
