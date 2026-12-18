import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {SqliteStore,verifyPassword} from '../dist/store/sqlite.js';
import {SecurityState,totp} from '../dist/auth/security.js';
import {createReverseSchema,issueArcCode,redeemArcCode} from '../dist/features/arc-owner.js';
import {createAccountSchema} from '../dist/features/arc-account.js';
import {copyArcRegistrations,prepareArcOwners,detachArcSource} from '../dist/features/arc-migration.js';
import {createArcAuthority} from 'brc-shared/arc-authority';
import {handleDeviceUnregister} from 'brc-shared/device-unregister';

const hash=s=>createHash('sha256').update(s).digest('hex');
const fixture=()=>{
 const old=new SqliteStore(':memory:'),arc=new SqliteStore(':memory:');
 for(const {db} of [old,arc]){createReverseSchema(db);createAccountSchema(db);}
 const from=old.createUser('legacy','fixture-old-credential').id,to=arc.createUser('arc-owner','fixture-new-credential').id;
 const map=new Map([[from,to]]);
 const device=redeemArcCode(old.db,issueArcCode(old.db,from,'Android','phone'));
 const pending=redeemArcCode(old.db,issueArcCode(old.db,from,'Pending','phone'));
 const removal=handleDeviceUnregister(old.db,'begin',pending.token,{kind:'arc',device_id:pending.device_id},'arc');
 assert.equal(removal.status,200);
 old.issueDeviceToken('windows',from,'BRC PC','win32');
 const arcKey='arc_ak_'+randomBytes(32).toString('base64url'),brcKey=hash('fixture-private-brc-key');
 const insert=old.db.prepare("INSERT INTO api_keys(key_hash,user_id,name,prefix,created_at,service) VALUES(?,?,?,?,?,?)");
 insert.run(hash(arcKey),from,'ARC key','arc-fixture',Date.now(),'arc');
 insert.run(brcKey,from,'BRC key','brc-fixture',Date.now(),'brc');
 const oauth='brc_at_'+randomBytes(32).toString('base64url');
 old.db.prepare("INSERT INTO tokens(token_hash,kind,client_id,user_id,scopes,resource,expires_at,created_at) VALUES(?,'access','legacy',?,'mcp:tools','https://example.test/arc/mcp',?,?)").run(hash(oauth),from,Date.now()+60000,Date.now());
 return {old,arc,from,to,map,device,pending,removal,arcKey,oauth};
};
test('offline migration preserves ARC registrations and receipts, but requires new OAuth consent',()=>{
 const f=fixture();
 try{
  const {old,arc,from,to,map,device,pending,removal,arcKey,oauth}=f;
  const code=issueArcCode(old.db,from,'Unredeemed','phone');
  const count=(db,t)=>Number(db.prepare('SELECT COUNT(*) AS n FROM '+t).get().n);
  const copied=copyArcRegistrations(old.db,arc.db,map);
  assert.deepEqual(copied,{devices:2,enrollmentCodes:1,accountRequests:0,removals:1,apiKeys:1});
  const a=createArcAuthority(arc.db,'https://example.test/arc/mcp');
  assert.equal(a({op:'deviceToken',args:[hash(device.token)]}).user_id,to);
  assert.equal(a({op:'deviceToken',args:[hash(pending.token)]}),null);
  assert.equal(a({op:'apiKey',args:[hash(arcKey)]}).userId,to);
  assert.equal(a({op:'access',args:[hash(oauth)]}),null);
  assert.equal(count(arc.db,'devices'),0);assert.equal(count(arc.db,'tokens'),0);
  assert.equal(handleDeviceUnregister(arc.db,'ack',removal.body.receipt,{operation_id:removal.body.operation_id},'arc').status,200);
  assert.ok(redeemArcCode(arc.db,code));
  // No mutation to the source snapshot.
  assert.equal(count(old.db,'arc_reverse_devices'),2);assert.equal(count(old.db,'api_keys'),2);
  assert.equal(count(old.db,'devices'),1);assert.equal(count(old.db,'tokens'),1);
  assert.throws(()=>copyArcRegistrations(old.db,arc.db,map),/nonempty_arc_destination/);
 }finally{f.old.close();f.arc.close();}
});
test('migration fails atomically for unknown owner, mismatch or legacy receipt',()=>{
 const f=fixture();
 try{
  assert.throws(()=>copyArcRegistrations(f.old.db,f.arc.db,new Map()),/unmapped_arc_owner/);
  assert.equal(f.arc.db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices').get().n,0);
  f.old.db.prepare("INSERT INTO account_restrictions(user_id,state,changed_at) VALUES(?,'disabled',?)").run(f.from,Date.now());
  assert.throws(()=>copyArcRegistrations(f.old.db,f.arc.db,f.map),/account_state_mismatch/);
  f.old.db.prepare('DELETE FROM account_restrictions WHERE user_id=?').run(f.from);
  f.old.db.prepare('INSERT INTO device_unregister(id,requested_at,completed_at) VALUES(?,?,?)').run('old-unknown',Date.now(),Date.now());
  assert.throws(()=>copyArcRegistrations(f.old.db,f.arc.db,f.map),/unclassified_recent_removal_receipts/);
  assert.equal(f.arc.db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices').get().n,0);
 }finally{f.old.close();f.arc.close();}
});

test('retain password verifier, provision fresh ARC MFA before device migration',()=>{
 const old=new SqliteStore(':memory:'),arc=new SqliteStore(':memory:');
 try{
  for(const {db} of [old,arc]){createReverseSchema(db);createAccountSchema(db);}
  const password='fixture-retained-password',from=old.createUser('legacy-owner',password).id,to='independent-arc-owner';
  const oldSecurity=new SecurityState(old.db,'old-fixture-secret'),newSecurity=new SecurityState(arc.db,'distinct-fixture-secret');
  const seed=randomBytes(20),freshSeed=randomBytes(20);
  const counter=Math.floor(Date.now()/30000);
  assert.ok(oldSecurity.enable(from,seed,totp(seed,counter)));
  const oldDevice=redeemArcCode(old.db,issueArcCode(old.db,from,'Android','phone'));
  const map=new Map([[from,to]]);
  assert.deepEqual(prepareArcOwners(old.db,arc.db,map),{accounts:1,mfaResetRequired:1});
  assert.ok(verifyPassword(password,arc.getUser(to).password_hash));
  assert.equal(newSecurity.enabled(to),false);
  assert.throws(()=>copyArcRegistrations(old.db,arc.db,map),/arc_mfa_reset_required/);
  assert.equal(arc.db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices').get().n,0);
  assert.ok(newSecurity.enable(to,freshSeed,totp(freshSeed,counter)));
  assert.equal(copyArcRegistrations(old.db,arc.db,map).devices,1);
  assert.equal(createArcAuthority(arc.db,'https://example.test/arc/mcp')({op:'deviceToken',args:[hash(oldDevice.token)]}).user_id,to);
  assert.throws(()=>prepareArcOwners(old.db,arc.db,map),/arc_owner_already_exists/);
 }finally{old.close();arc.close();}
});


test('detach only after exact comparison, with explicit anonymous receipt discard',()=>{
 const old=new SqliteStore(':memory:'),arc=new SqliteStore(':memory:');
 try{
  for(const {db} of [old,arc]){createReverseSchema(db);createAccountSchema(db);}
  const from=old.createUser('owner','fixture-password').id,to='arc-owner';
  const map=new Map([[from,to]]),now=Date.now(),audience='https://example.test/arc/mcp';
  prepareArcOwners(old.db,arc.db,map,now);
  const device=redeemArcCode(old.db,issueArcCode(old.db,from,'Phone','phone'));
  old.issueDeviceToken('windows',from,'BRC PC','win32');
  old.db.prepare("INSERT INTO device_unregister(id,requested_at,completed_at) VALUES(?,?,?)").run('anonymous',now,now);
  old.db.prepare("INSERT INTO tokens(token_hash,kind,client_id,user_id,scopes,resource,expires_at,created_at) VALUES(?,'access','legacy',?,'mcp:tools',?,?,?)").run(hash('fixture-arc-token'),from,audience,now+60000,now);
  assert.equal(copyArcRegistrations(old.db,arc.db,map,now,true).devices,1);
  assert.throws(()=>detachArcSource(old.db,arc.db,map,audience,0,now),/unclassified_receipt_count_changed/);
  arc.db.prepare("UPDATE arc_reverse_devices SET name='Changed'").run();
  assert.throws(()=>detachArcSource(old.db,arc.db,map,audience,1,now),/arc_destination_changed/);
  assert.equal(old.db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices').get().n,1);
  arc.db.prepare("UPDATE arc_reverse_devices SET name='Phone'").run();
  assert.equal(detachArcSource(old.db,arc.db,map,audience,1,now).discardedUnclassifiedReceipts,1);
  assert.equal(old.db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices').get().n,0);
  assert.equal(old.db.prepare('SELECT COUNT(*) AS n FROM tokens').get().n,0);
  assert.equal(old.db.prepare('SELECT COUNT(*) AS n FROM devices').get().n,1);
  assert.equal(createArcAuthority(arc.db,audience)({op:'deviceToken',args:[hash(device.token)]}).user_id,to);
 }finally{old.close();arc.close();}
});
