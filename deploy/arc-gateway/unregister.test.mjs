import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,createHash} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {WebSocketServer} from 'ws';
import {createArcAuthority} from 'brc-shared/arc-authority';
import {arcAuthClient,serveArcAuth} from 'brc-shared/arc-auth-rpc';
import {createUnregisterSchema,handleDeviceUnregister} from 'brc-shared/device-unregister';
import {createArcRelay} from './arc-relay.mjs';

const base='https://unregister.example.test';
const hash=s=>createHash('sha256').update(s).digest('hex');
const token=p=>p+randomBytes(32).toString('base64url');
const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url)));
const path='/arc/device/unregister/';
const hub=()=>({attach(){},list(){return[];},resolve(){return null;},invoke(){throw Error('unexpected dispatch');},pendingCount(){return 0;},close(){}});
async function start(t,options){
 const relay=createArcRelay({publicBase:base,catalog,WebSocketServer,reverseHub:hub(),...options});
 t.after(()=>relay.close());
 relay.server.listen(0,'127.0.0.1');await once(relay.server,'listening');
 const url='http://127.0.0.1:'+relay.server.address().port;
 return {url,post:(action,credential,body)=>fetch(url+path+action,{method:'POST',headers:{authorization:'Bearer '+credential,'content-type':'application/json'},body:JSON.stringify(body)})};
}
test('ARC unregister authenticates and mutates only ARC registrations; ACK is replay-safe',async t=>{
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 db.exec("CREATE TABLE users(id TEXT PRIMARY KEY); INSERT INTO users VALUES('owner'); CREATE TABLE arc_reverse_devices(device_id TEXT PRIMARY KEY,user_id TEXT,token_hash TEXT,enabled INTEGER); CREATE TABLE devices(device_id TEXT PRIMARY KEY,user_id TEXT,token_hash TEXT,paused INTEGER);");
 // Exercise migration from the existing production schema, not just a fresh schema.
 db.exec("CREATE TABLE device_unregister (id TEXT PRIMARY KEY,kind TEXT,device_id TEXT,user_id TEXT,token_hash TEXT,receipt_hash TEXT,requested_at INTEGER NOT NULL,completed_at INTEGER,forced INTEGER NOT NULL DEFAULT 0,prior_paused INTEGER,UNIQUE(kind,device_id))");
 const arc=token('arc_dev_'),brc=token('brc_dev_'),other=token('arc_dev_');
 db.prepare("INSERT INTO arc_reverse_devices VALUES('phone','owner',?,1),('other','owner',?,1)").run(hash(arc),hash(other));
 db.prepare("INSERT INTO devices VALUES('phone','owner',?,0)").run(hash(brc));
 const authority=createArcAuthority(db,base+'/arc/mcp');
 const dir=mkdtempSync(join(tmpdir(),'arc-unregister-test-'));
 const socket=join(dir,'auth.sock');
 const rpc=serveArcAuth(socket,authority);
 t.after(async()=>{try{await new Promise((resolve,reject)=>rpc.close(err=>err?reject(err):resolve()));}finally{rmSync(dir,{recursive:true,force:true});}});
 await once(rpc,'listening');
 const query=arcAuthClient(socket);
 const {url,post}=await start(t,{query,unregisterEnabled:true});
 assert.equal((await fetch(url+'/ready')).status,503);
 createUnregisterSchema(db);
 assert.equal((await fetch(url+'/ready')).status,200);
 const ab={kind:'arc',device_id:'phone'},bb={kind:'brc',device_id:'phone'};
 assert.equal((await fetch(url+path+'status')).status,405);
 assert.equal((await post('status',brc,bb)).status,401);
 assert.equal((await post('begin',other,ab)).status,401);
 assert.deepEqual(await (await post('status',arc,ab)).json(),{state:'active'});
 const b=handleDeviceUnregister(db,'begin',brc,bb);
 assert.equal(b.status,200);
 const ackB={operation_id:b.body.operation_id};
 assert.equal((await post('ack',b.body.receipt,ackB)).status,401);
 assert.equal(db.prepare("SELECT paused FROM devices WHERE device_id='phone'").get().paused,1);
 const begin=await post('begin',arc,ab);assert.equal(begin.status,200);
 const a=await begin.json();assert.equal(a.state,'pending');
 assert.deepEqual(await (await post('status',arc,ab)).json(),a);
 assert.equal(db.prepare("SELECT enabled FROM arc_reverse_devices WHERE device_id='phone'").get().enabled,0);
 assert.equal(db.prepare("SELECT enabled FROM arc_reverse_devices WHERE device_id='other'").get().enabled,1);
 const ackA={operation_id:a.operation_id};
 assert.equal((await post('ack',token('unreg_'),ackA)).status,401);
 for(let i=0;i<2;i++){
  const resp=await post('ack',a.receipt,ackA);assert.equal(resp.status,200);
  assert.deepEqual(await resp.json(),{state:'complete',operation_id:a.operation_id});
 }
 assert.equal(db.prepare("SELECT COUNT(*) AS n FROM arc_reverse_devices WHERE device_id='phone'").get().n,0);
 assert.equal(db.prepare("SELECT COUNT(*) AS n FROM devices WHERE device_id='phone'").get().n,1);
 const receipt=db.prepare("SELECT kind,device_id,user_id,token_hash,receipt_service FROM device_unregister WHERE id=?").get(a.operation_id);
 assert.deepEqual({...receipt},{kind:null,device_id:null,user_id:null,token_hash:null,receipt_service:'arc'});
 // Old receipts did not retain service ownership. Only an exact completed proof
 // gets the explicit fallback response; no ARC or BRC data can change.
 db.prepare("UPDATE device_unregister SET receipt_service=NULL WHERE id=?").run(a.operation_id);
 const legacy=await post('ack',a.receipt,ackA);assert.equal(legacy.status,404);
 assert.deepEqual(await legacy.json(),{error:'not_found'});
 assert.equal((await post('ack',token('unreg_'),ackA)).status,401);
 assert.equal(handleDeviceUnregister(db,'ack',a.receipt,ackA).status,200);
 assert.equal((await fetch(url+'/device/unregister/status',{method:'POST'})).status,404);
});
test('disabled route supports old clients; enabled route with unavailable authority fails closed',async t=>{
 const c=token('arc_dev_'),body={kind:'arc'};
 const old=await start(t,{});
 const missing=await start(t,{unregisterEnabled:true});
 const down=await start(t,{unregisterEnabled:true,query:async()=>{throw Error('offline');}});
 const fallback=await old.post('status',c,body);
 assert.equal(fallback.status,404);assert.deepEqual(await fallback.json(),{error:'not_found'});
 for(const instance of [missing,down]){
  assert.equal((await fetch(instance.url+'/ready')).status,503);
  assert.equal((await instance.post('status',c,body)).status,503);
 }
});
