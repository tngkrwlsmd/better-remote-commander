import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {buildRelay} from '../dist/app.js';
import {SqliteStore,verifyPassword} from '../dist/store/sqlite.js';
import {createArcWebAuthority} from '../dist/arc-web.js';
import {startArcNavigationBridge} from '../dist/features/arc-auth.js';
import {createArcUserSyncOutbox,enqueueArcUserSync,applyArcUserSync,startArcUserSync} from '../dist/features/arc-user-sync.js';
import {arcAuthClient,validArcAuthQuery} from 'brc-shared/arc-auth-rpc';

const pub='https://relay.example.test';
const hash=s=>createHash('sha256').update(s).digest('hex');
const listen=async s=>{s.listen(0,'127.0.0.1');await once(s,'listening');return 'http://127.0.0.1:'+s.address().port;};
const close=server=>new Promise(resolve=>server.close(resolve));

test('BRC signup users are queued and pulled once into the independent ARC database over the private socket',async()=>{
 process.env.BRC_INVITES_ENABLED='1';
 const dir=mkdtempSync(join(tmpdir(),'arc-user-sync-'));
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:pub,trustProxy:false,dbFile:':memory:',sessionSecret:'arc-user-sync-brc-session-secret',adminUser:'owner',adminPassword:'fixture-owner-password',relayVersion:'test'},()=>{});
 const arc=new SqliteStore(':memory:');
 const web=createArcWebAuthority(arc,pub,'standalone-arc-user-sync-test-secret');
 let socketServer,webServer,sync;
 try{
  const base=await listen(relay.http);
  const inviteToken=randomBytes(24).toString('base64url'),codeHash=hash(inviteToken);
  relay.store.db.prepare('INSERT INTO signup_invites(code_hash,created_at) VALUES(?,?)').run(codeHash,Date.now());
  relay.store.db.prepare('INSERT INTO signup_invite_history(id,code_hash,created_at) VALUES(?,?,?)').run(randomBytes(16).toString('hex'),codeHash,Date.now());
  const signup=async(username,password)=>{
   const r=await fetch(base+'/signup',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',origin:pub,cookie:'__Host-brc-invite='+inviteToken},body:new URLSearchParams({username,password})});
   assert.equal(r.status,303);
   return relay.store.getUserByName(username);
  };
  // Signup still succeeds when no ARC consumer is running; the outbox holds the record.
  const pilot=await signup('pilot','fixture-pilot-password');
  assert.ok(pilot);
  assert.equal(relay.store.db.prepare('SELECT COUNT(*) n FROM arc_user_sync_outbox WHERE acked_at IS NULL').get().n,1);
  assert.equal(arc.getUserByName('pilot'),undefined);

  const socketPath=join(dir,'navigation.sock');
  socketServer=startArcNavigationBridge(socketPath,async()=>({isError:true,content:[]}),createArcUserSyncOutbox(relay.store.db));
  await once(socketServer,'listening');
  const client=arcAuthClient(socketPath);
  assert.equal(validArcAuthQuery({op:'arcUsersPending',args:[]}),true);
  assert.equal(validArcAuthQuery({op:'arcUserAck',args:[pilot.id,'synced']}),true);
  assert.equal(validArcAuthQuery({op:'arcUserAck',args:[pilot.id,'unknown']}),false);
  assert.equal(validArcAuthQuery({op:'arcUserAck',args:['short','synced']}),false);
  assert.equal(validArcAuthQuery({op:'arcUsersPending',args:['extra']}),false);

  sync=startArcUserSync(arc.db,client,{intervalMs:60000});
  await sync.ready;
  const synced=arc.getUserByName('pilot');
  assert.ok(synced);
  assert.equal(synced.id,pilot.id);
  assert.equal(synced.username,pilot.username);
  assert.equal(synced.password_hash,pilot.password_hash);
  assert.equal(synced.created_at,pilot.created_at);
  assert.equal(verifyPassword('fixture-pilot-password',synced.password_hash),true);
  assert.equal(web.security.enabled(synced.id),false);
  assert.equal(arc.db.prepare('SELECT COUNT(*) n FROM security_mfa').get().n,0);
  const acked=relay.store.db.prepare('SELECT result,acked_at FROM arc_user_sync_outbox WHERE user_id=?').get(pilot.id);
  assert.equal(acked.result,'synced');assert.ok(acked.acked_at);
  assert.deepEqual(await client('arcUsersPending'),[]);
  // Idempotent replay does not duplicate or overwrite the ARC account.
  await sync.runOnce();
  await sync.runOnce();
  assert.equal(arc.db.prepare('SELECT COUNT(*) n FROM users WHERE username=?').get('pilot').n,1);

  // ARC login works with the synced verifier and creates an ARC-only session.
  webServer=await new Promise(resolve=>{const s=web.app.listen(0,'127.0.0.1',()=>resolve(s));});
  const webBase='http://127.0.0.1:'+webServer.address().port;
  const login=async(username,password)=>fetch(webBase+'/arc/auth/login',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',origin:pub},body:new URLSearchParams({username,password})});
  assert.equal((await login('pilot','wrong-password')).status,401);
  const ok=await login('pilot','fixture-pilot-password');
  assert.equal(ok.status,302);
  assert.match(ok.headers.get('set-cookie'),/^arc_session=/);
  assert.equal(arc.db.prepare('SELECT COUNT(*) n FROM browser_sessions WHERE user_id=?').get(synced.id).n,1);
  assert.equal(relay.store.db.prepare('SELECT COUNT(*) n FROM browser_sessions').get().n,0);

  // Conflicts never overwrite an existing ARC account.
  const taken=relay.store.createUser('taken','fixture-taken-password');
  enqueueArcUserSync(relay.store.db,taken);
  const arcTaken=arc.createUser('taken','different-arc-password');
  await sync.runOnce();
  assert.equal(arc.getUserByName('taken').id,arcTaken.id);
  assert.equal(verifyPassword('different-arc-password',arc.getUserByName('taken').password_hash),true);
  assert.equal(relay.store.db.prepare('SELECT result FROM arc_user_sync_outbox WHERE user_id=?').get(taken.id).result,'conflict');

  // Invalid queued verifier data is acknowledged as rejected and never inserted.
  const malformed=relay.store.createUser('badhash','fixture-badhash-password');
  enqueueArcUserSync(relay.store.db,malformed);
  relay.store.db.prepare('UPDATE arc_user_sync_outbox SET password_hash=? WHERE user_id=?').run('not-a-verifier',malformed.id);
  await sync.runOnce();
  assert.equal(arc.getUserByName('badhash'),undefined);
  assert.equal(relay.store.db.prepare('SELECT result FROM arc_user_sync_outbox WHERE user_id=?').get(malformed.id).result,'rejected');

  // ARC outage: sync consumer tolerates an unavailable socket, then catches up later.
  sync.stop();
  await close(socketServer);socketServer=undefined;
  const offline=await signup('offlineuser','fixture-offline-password');
  assert.ok(offline);
  assert.equal(relay.store.db.prepare('SELECT acked_at FROM arc_user_sync_outbox WHERE user_id=?').get(offline.id).acked_at,null);
  sync=startArcUserSync(arc.db,client,{intervalMs:60000});
  await sync.ready;
  assert.equal(arc.getUserByName('offlineuser'),undefined);
  sync.stop();
  const socketPath2=join(dir,'navigation-2.sock');
  socketServer=startArcNavigationBridge(socketPath2,async()=>({isError:true,content:[]}),createArcUserSyncOutbox(relay.store.db));
  await once(socketServer,'listening');
  sync=startArcUserSync(arc.db,arcAuthClient(socketPath2),{intervalMs:60000});
  await sync.ready;
  assert.equal(arc.getUserByName('offlineuser').id,offline.id);
  assert.equal(relay.store.db.prepare('SELECT result FROM arc_user_sync_outbox WHERE user_id=?').get(offline.id).result,'synced');
 }finally{
  sync?.stop();
  if(socketServer)await close(socketServer);
  if(webServer){webServer.closeAllConnections?.();await close(webServer);}
  delete process.env.BRC_INVITES_ENABLED;
  relay.http.closeAllConnections();await relay.close();
  arc.close();rmSync(dir,{recursive:true,force:true});
 }
});

test('applyArcUserSync is idempotent, rejects malformed records, and preserves differing existing accounts',()=>{
 const db=new SqliteStore(':memory:');
 try{
  const user=db.createUser('syncuser','fixture-sync-password');
  const record={id:user.id,username:user.username,password_hash:user.password_hash,created_at:user.created_at};
  assert.equal(applyArcUserSync(db.db,record),'synced');
  assert.equal(applyArcUserSync(db.db,record),'synced');
  assert.equal(db.db.prepare('SELECT COUNT(*) n FROM users WHERE username=?').get('syncuser').n,1);
  assert.equal(applyArcUserSync(db.db,{...record,id:'short'}),'rejected');
  assert.equal(applyArcUserSync(db.db,{...record,username:'Bad Name'}),'rejected');
  assert.equal(applyArcUserSync(db.db,{...record,password_hash:'abc'}),'rejected');
  assert.equal(applyArcUserSync(db.db,{...record,created_at:-1}),'rejected');
  assert.equal(applyArcUserSync(db.db,null),'rejected');
  assert.equal(applyArcUserSync(db.db,{...record,password_hash:'a'.repeat(32)+':'+'b'.repeat(128)}),'conflict');
  const other=db.createUser('othername','fixture-other-password');
  assert.equal(applyArcUserSync(db.db,{...record,id:other.id,username:'syncuser'}),'conflict');
  assert.equal(db.getUserByName('othername').id,other.id);
 }finally{db.close();}
});
