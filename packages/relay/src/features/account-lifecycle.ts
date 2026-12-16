import type { DatabaseSync } from 'node:sqlite';
import { beginRemoval } from './device-unregister.js';

export type AccountState='active'|'disabled'|'removing';
const has=(db:DatabaseSync,t:string)=>!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(t);
export function createAccountLifecycleSchema(db:DatabaseSync):void{
 db.exec("CREATE TABLE IF NOT EXISTS account_restrictions(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,state TEXT NOT NULL CHECK(state IN ('disabled','removing')),changed_at INTEGER NOT NULL)");
}
export function accountState(db:DatabaseSync,id:string):AccountState{
 return (has(db,'account_restrictions')?db.prepare('SELECT state FROM account_restrictions WHERE user_id=?').get(id)?.state:undefined) as AccountState|undefined??'active';
}
function transaction<T>(db:DatabaseSync,fn:()=>T):T{
 db.exec('BEGIN IMMEDIATE');try{const out=fn();db.exec('COMMIT');return out;}catch(e){db.exec('ROLLBACK');throw e;}
}
const discard=(db:DatabaseSync,t:string,id:string)=>{if(has(db,t))db.prepare('DELETE FROM '+t+' WHERE user_id=?').run(id);};
function revoke(db:DatabaseSync,id:string):void{
 for(const t of ['browser_sessions','auth_codes','device_codes','arc_enrollment_codes','arc_account_pending','connection_links'])discard(db,t,id);
 for(const t of ['tokens','api_keys','oauth_grants'])if(has(db,t))db.prepare('UPDATE '+t+' SET revoked=1 WHERE user_id=?').run(id);
 if(has(db,'plugin_requests'))db.prepare("UPDATE plugin_requests SET status='denied',decided_at=?,result='account access revoked' WHERE user_id=? AND status='pending'").run(Date.now(),id);
}
export function accountDevices(db:DatabaseSync,id:string):{kind:'brc'|'arc';deviceId:string}[]{
 const result:{kind:'brc'|'arc';deviceId:string}[]=[];
 for(const [kind,t] of [['brc','devices'],['arc','arc_reverse_devices']] as const)
  if(has(db,t))for(const d of db.prepare('SELECT device_id FROM '+t+' WHERE user_id=?').all(id))result.push({kind,deviceId:String(d.device_id)});
 return result;
}
export function changeAccount(db:DatabaseSync,id:string,operatorId:string,action:'disable'|'enable'|'remove'):boolean{
 return transaction(db,()=>{
  if(id===operatorId||!db.prepare('SELECT id FROM users WHERE id=?').get(id)||accountState(db,id)==='removing')return false;
  if(action==='enable'){db.prepare('DELETE FROM account_restrictions WHERE user_id=?').run(id);return true;}
  db.prepare('INSERT INTO account_restrictions VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET state=excluded.state,changed_at=excluded.changed_at').run(id,action==='remove'?'removing':'disabled',Date.now());
  revoke(db,id);
  if(action==='remove')for(const d of accountDevices(db,id))if(!beginRemoval(db,d.kind,d.deviceId,id))throw Error('registration_changed');
  return true;
 });
}
// No device row is deleted here: only the authenticated unregister receipt
// may finish a registration. Accounts with offline devices remain inaccessible.
export function finishRemovedAccounts(db:DatabaseSync,operatorId:string):number{
 let count=0;
 for(const row of db.prepare("SELECT user_id FROM account_restrictions WHERE state='removing'").all()){
  const id=String(row.user_id);
  if(id===operatorId)continue;
  count+=transaction(db,()=>{
   if(accountState(db,id)!=='removing'||accountDevices(db,id).length)return 0;
   for(const t of ['browser_sessions','browser_session_policy','auth_codes','tokens','api_keys','oauth_grants','connection_links','device_codes','arc_enrollment_codes','arc_account_pending','plugin_requests','skills','skill_requests','model_usage','mcp_estimate_daily','activity_events','activity_state','security_mfa','security_session_epochs','security_events','audit'])discard(db,t,id);
   db.prepare('DELETE FROM users WHERE id=?').run(id);
   return 1;
  });
 }
 return count;
}
