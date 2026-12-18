/** Maintenance console: private offline copies only for migration. No
 * credentials in arguments, logs or output except interactive MFA setup. */
import { DatabaseSync } from 'node:sqlite';
import { lstatSync,openSync,closeSync,readFileSync } from 'node:fs';
import { dirname,isAbsolute } from 'node:path';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { SqliteStore } from './store/sqlite.js';
import { SecurityState,base32 } from './auth/security.js';
import { createReverseSchema } from './features/arc-owner.js';
import { createAccountSchema } from './features/arc-account.js';
import { createClientServiceAccessSchema,setClientServiceAccess } from './auth/client-service-access.js';
import { prepareArcOwners,copyArcRegistrations,detachArcSource } from './features/arc-migration.js';

process.umask(0o077);
function privateFile(path:string){
 if(!isAbsolute(path))throw Error('absolute_file_path_required');
 const stat=lstatSync(path);
 if(!stat.isFile()||(stat.mode&0o077)!==0)throw Error('private_regular_file_required');
 return path;
}
function secret(path:string){
 const s=readFileSync(privateFile(path),'utf8').trim();
 if(s.length<32)throw Error('private_arc_secret_required');
 return s;
}
function mappings(path:string){
 const rows:unknown=JSON.parse(readFileSync(privateFile(path),'utf8'));
 if(!Array.isArray(rows)||!rows.length||rows.some(x=>!Array.isArray(x)||x.length!==2||x.some((id:unknown)=>typeof id!=='string'||!id)))throw Error('invalid_owner_mapping');
 const map=new Map<string,string>(rows);
 if(map.size!==rows.length||new Set(map.values()).size!==rows.length)throw Error('invalid_owner_mapping');
 return map;
}
function initialize(path:string){
 const store=new SqliteStore(privateFile(path));
 try{createReverseSchema(store.db);createAccountSchema(store.db);createClientServiceAccessSchema(store.db);return store;}
 catch(e){store.close();throw e;}
}
function openSource(path:string){return new DatabaseSync(privateFile(path),{readOnly:true});}
function newPrivateDb(path:string){
 if(!isAbsolute(path)||!lstatSync(dirname(path)).isDirectory()||(lstatSync(dirname(path)).mode&0o077)!==0)throw Error('private_destination_directory_required');
 closeSync(openSync(path,'wx',0o600));
 return initialize(path);
}
async function main(){
 const [action,...args]=process.argv.slice(2);
 if(action==='normalize-offline-copy'&&args.length===1){
  const s=initialize(args[0]);try{s.db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get();console.log('offline_schema_ready');}finally{s.close();}
 }else if(action==='prepare'&&args.length===4){
  const [from,to,mapPath,secretPath]=args;
  const map=mappings(mapPath),key=secret(secretPath),src=openSource(from);
  try{const dst=newPrivateDb(to);try{new SecurityState(dst.db,key);console.log(JSON.stringify(prepareArcOwners(src,dst.db,map)));}finally{dst.close();}}finally{src.close();}
 }else if(action==='enroll-mfa'&&args.length===3){
  if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('direct_operator_terminal_required');
  const [file,keyPath,owner]=args;
  const s=initialize(file);
  try{
   if(s.db.prepare("SELECT 1 FROM sqlite_master WHERE name='arc_database_ready'").get())throw Error('use_account_management_after_migration');
   if(!s.getUser(owner))throw Error('active_arc_owner_required');
   const security=new SecurityState(s.db,secret(keyPath));if(security.enabled(owner))throw Error('arc_mfa_already_enabled');
   const seed=randomBytes(20),rl=createInterface({input:process.stdin,output:process.stdout});
   try{
    console.log('Add a new time-based account to your authenticator, SHA1, 6 digits, 30 seconds. Secret: '+base32(seed));
    const code=await rl.question('Enter current code: ');
    const recovery=security.enable(owner,seed,code.trim());if(!recovery)throw Error('mfa_verification_failed');
    console.log('Save these one-time recovery codes securely:\n'+recovery.join('\n'));
   }finally{rl.close();seed.fill(0);}
  }finally{s.close();}
 }else if(action==='copy'&&args.length===4){
  const [from,to,mapPath,discard]=args;
  if(!['reject','discard-completed'].includes(discard))throw Error('explicit_receipt_decision_required');
  const src=openSource(from);try{const dst=initialize(to);try{console.log(JSON.stringify(copyArcRegistrations(src,dst.db,mappings(mapPath),Date.now(),discard==='discard-completed')));}finally{dst.close();}}finally{src.close();}
 }else if(action==='detach-offline-copy'&&args.length===5){
  const [from,to,mapPath,audience,count]=args;
  if(!/^\d+$/.test(count))throw Error('explicit_receipt_count_required');
  const src=initialize(from);try{const dst=openSource(to);try{console.log(JSON.stringify(detachArcSource(src.db,dst,mappings(mapPath),audience,Number(count))));}finally{dst.close();}}finally{src.close();}
 }else if(action==='grant-client'&&args.length>=5){
  const [file,owner,client,audience,mode,...ids]=args;
  if(!['read','full'].includes(mode)||ids.length>100||ids.some(id=>!id||id.startsWith('arc:')))throw Error('explicit_arc_access_policy_required');
  const s=new DatabaseSync(privateFile(file));try{
   s.exec('PRAGMA foreign_keys=ON; BEGIN IMMEDIATE');
   try{
    if(!s.prepare('SELECT 1 FROM arc_database_ready WHERE schema_version=1').get()||
       !s.prepare('SELECT 1 FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=? AND revoked=0').get(owner,client,audience)||
       !s.prepare('SELECT 1 FROM oauth_clients WHERE client_id=?').get(client)||
       ids.some(id=>!s.prepare('SELECT 1 FROM arc_reverse_devices WHERE device_id=? AND user_id=? AND enabled=1').get(id,owner)))throw Error('arc_client_or_owner_not_authorized');
    if(new URL(audience).pathname!=='/arc/mcp')throw Error('invalid_arc_audience');
    // This policy is per client. For clients shared by multiple owners, only
    // the selected owner's devices receive permission; authority also checks ownership.
    setClientServiceAccess(s,client,'arc',mode as 'read'|'full',ids.map(id=>'arc:'+id));
    s.exec('COMMIT');console.log('arc_client_policy_updated');
   }catch(e){s.exec('ROLLBACK');throw e;}
  }finally{s.close();}
 }else throw Error('invalid_maintenance_command');
}
main().catch(e=>{const message=e instanceof Error?e.message:'maintenance_failed';console.error(/^[a-z_]+(?::[a-z_]+)?$/.test(message)?message:'maintenance_failed');process.exitCode=1;});
