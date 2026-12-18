import type { DatabaseSync, SQLInputValue } from 'node:sqlite';
import { accountState } from 'brc-shared/service-auth-state';

/**
 * Offline migration from a consistent, read-only legacy snapshot into an
 * independently initialized ARC database. Never modifies the source.
 * Account identities are mapped explicitly, not inferred from usernames.
 * OAuth clients, codes, grants, tokens, browser sessions and BRC
 * registrations are deliberately not copied: ARC requires fresh OAuth consent.
 * Account passwords are prepared separately, before this transaction.
 */
const tableExists=(db:DatabaseSync,name:string)=>!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
const mfaRow=(db:DatabaseSync,id:string)=>tableExists(db,'security_mfa')?db.prepare('SELECT sealed,recovery_hashes FROM security_mfa WHERE user_id=?').get(id):undefined;
function distinct(source:DatabaseSync,target:DatabaseSync){
 if(source===target)throw Error('distinct_databases_required');
 const file=(db:DatabaseSync)=>String(db.prepare("PRAGMA database_list").all().find(r=>r.name==='main')?.file??'');
 if(file(source)&&file(source)===file(target))throw Error('distinct_databases_required');
}

/** Prepare mapped ARC accounts offline. The opaque password verifier is retained;
 * MFA secrets, recovery codes, browser sessions and other BRC account data are not.
 * Do not start the destination service until copyArcRegistrations succeeds.
 */
export function prepareArcOwners(source:DatabaseSync,target:DatabaseSync,owners:ReadonlyMap<string,string>,now=Date.now()){
 distinct(source,target);
 source.exec('BEGIN');let writing=false;
 try{
  target.exec('BEGIN IMMEDIATE');writing=true;
  const insert=target.prepare('INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?)');
  const restrict=target.prepare('INSERT INTO account_restrictions(user_id,state,changed_at) VALUES(?,?,?)');
  const used=new Set<string>();
  let accounts=0,mfaResetRequired=0;
  for(const [from,to] of owners){
   if(!from||!to||used.has(to))throw Error('invalid_owner_mapping');
   used.add(to);
   const row=source.prepare('SELECT username,password_hash FROM users WHERE id=?').get(from);
   if(!row||typeof row.username!=='string'||typeof row.password_hash!=='string'||!row.password_hash)throw Error('unmapped_arc_owner');
   if(target.prepare('SELECT 1 FROM users WHERE id=? OR username=?').get(to,row.username))throw Error('arc_owner_already_exists');
   insert.run(to,row.username,row.password_hash,now);
   const state=accountState(source,from);
   if(state!=='active')restrict.run(to,state,now);
   if(mfaRow(source,from))mfaResetRequired++;
   accounts++;
  }
  source.exec('COMMIT');target.exec('COMMIT');writing=false;
  return {accounts,mfaResetRequired};
 }catch(e){
  if(writing)target.exec('ROLLBACK');
  try{source.exec('ROLLBACK');}catch{}
  throw e;
 }
}

export function copyArcRegistrations(source:DatabaseSync,target:DatabaseSync,owners:ReadonlyMap<string,string>,now=Date.now()){
 distinct(source,target);
 const tables=['arc_reverse_devices','arc_enrollment_codes','arc_account_pending','device_unregister','api_keys'] as const;
 const empty=[...tables,'devices','oauth_clients','auth_codes','tokens','oauth_grants'];
 const count=(db:DatabaseSync,query:string,...args:SQLInputValue[])=>Number(db.prepare(query).get(...args)?.n);
 const destIds=new Set<string>();
 for(const [from,to] of owners){
  if(!from||!to||destIds.has(to))throw Error('invalid_owner_mapping');
  destIds.add(to);
 }
 const matchOwner=(id:unknown)=>{
  if(typeof id!=='string')throw Error('invalid_source_owner');
  const mapped=owners.get(id);
  if(!mapped||!source.prepare('SELECT 1 FROM users WHERE id=?').get(id)||!target.prepare('SELECT 1 FROM users WHERE id=?').get(mapped))throw Error('unmapped_arc_owner');
  // Independently provisioned accounts must not become more privileged through migration.
  if(accountState(source,id)!==accountState(target,mapped))throw Error('account_state_mismatch');
  const oldMfa=mfaRow(source,id);
  if(oldMfa){
   const fresh=mfaRow(target,mapped);
   if(!fresh||fresh.sealed===oldMfa.sealed||fresh.recovery_hashes===oldMfa.recovery_hashes)throw Error('arc_mfa_reset_required');
  }
  return mapped;
 };
 const copy=(table:typeof tables[number],columns:string[],where:string,args:SQLInputValue[],mapOwner=true)=>{
  const insert=target.prepare('INSERT INTO '+table+'('+columns.join(',')+') VALUES('+columns.map(()=>'?').join(',')+')');
  const rows=source.prepare('SELECT '+columns.join(',')+' FROM '+table+' WHERE '+where).all(...args);
  for(const row of rows){
   if(mapOwner&&row.user_id!==null)row.user_id=matchOwner(row.user_id);
   insert.run(...columns.map(c=>row[c]));
  }
  return rows.length;
 };
 source.exec('BEGIN');
 let writing=false;
 try{
  target.exec('BEGIN IMMEDIATE');writing=true;
  for(const table of empty){
   if(count(target,'SELECT COUNT(*) AS n FROM '+table)!==0)throw Error('nonempty_arc_destination');
  }
  for(const from of owners.keys())matchOwner(from);
  // Legacy completed receipts intentionally had no originating service. They
  // cannot be safely assigned to ARC or BRC; wait out their existing retention
  // window before removing the last compatibility endpoint.
  const cutoff=now-30*86400000;
  if(count(source,'SELECT COUNT(*) AS n FROM device_unregister WHERE completed_at>=? AND receipt_service IS NULL',cutoff)>0)throw Error('unclassified_recent_removal_receipts');
  const devices=copy('arc_reverse_devices',['device_id','user_id','name','device_type','token_hash','enabled','created_at'],'1=1',[]);
  const enrollmentCodes=copy('arc_enrollment_codes',['code_hash','user_id','name','device_type','expires_at'],'expires_at>?',[now]);
  const accountRequests=copy('arc_account_pending',['request_id','challenge','name','expires_at','user_id','consumed'],'expires_at>?',[now]);
  const removals=copy('device_unregister',['id','kind','device_id','user_id','token_hash','receipt_hash','requested_at','completed_at','forced','prior_paused','receipt_service'],"(kind='arc' AND completed_at IS NULL AND receipt_service='arc') OR (kind IS NULL AND completed_at>=? AND receipt_service='arc')",[cutoff]);
  const expectedPending=count(source,"SELECT COUNT(*) AS n FROM device_unregister WHERE kind='arc' AND completed_at IS NULL");
  if(count(target,"SELECT COUNT(*) AS n FROM device_unregister WHERE kind='arc' AND completed_at IS NULL")!==expectedPending)throw Error('unclassified_pending_removals');
  // A pending protocol transaction must still refer to the exact registration
  // and same mapped owner; never attach a receipt to a replacement device.
  if(count(target,"SELECT COUNT(*) AS n FROM device_unregister r LEFT JOIN arc_reverse_devices d ON d.device_id=r.device_id AND d.user_id=r.user_id AND d.token_hash=r.token_hash WHERE r.completed_at IS NULL AND (d.device_id IS NULL OR d.enabled<>0)")>0)throw Error('inconsistent_arc_removal');
  const apiKeys=copy('api_keys',['key_hash','user_id','name','prefix','created_at','last_used','revoked','service','expires_at'],"service='arc'",[]);
  if(target.prepare('PRAGMA foreign_key_check').all().length)throw Error('arc_destination_foreign_key_failure');
  const actual={devices,enrollmentCodes,accountRequests,removals,apiKeys};
  for(const [i,n] of Object.values(actual).entries()){
   if(count(target,'SELECT COUNT(*) AS n FROM '+tables[i])!==n)throw Error('arc_destination_count_mismatch');
  }
  target.exec("CREATE TABLE IF NOT EXISTS arc_database_ready (schema_version INTEGER PRIMARY KEY CHECK(schema_version=1)); INSERT INTO arc_database_ready VALUES(1)");
  // Close the source read transaction before committing the only write.
  source.exec('COMMIT');target.exec('COMMIT');writing=false;
  return actual;
 }catch(e){
  if(writing)target.exec('ROLLBACK');
  try{source.exec('ROLLBACK');}catch{ /* source read transaction ended */ }
  throw e;
 }
}
