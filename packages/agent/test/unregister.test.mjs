import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {buildRelay} from '../../relay/dist/app.js';
import {issueArcCode,redeemArcCode} from '../../relay/dist/features/arc-owner.js';
import {requestRemoval,forceRemoval,cancelBrcRemoval} from '../../relay/dist/features/device-unregister.js';
import {createReverseHub} from '../../../deploy/arc-gateway/reverse-hub.mjs';
import {createServer} from 'node:http';
import {WebSocket,WebSocketServer} from 'ws';
import {saveCredentials,loadCredentials} from '../dist/transport/pairing.js';
import {synchronizeSavedRemoval,hasPendingRemoval} from '../dist/transport/unregister.js';
test('actual HTTP: ARC token-only, WebSocket authorization, BRC local-first and offline/replay recovery',{timeout:45000},async()=>{
 const dir=mkdtempSync(path.join(tmpdir(),'unregister-test-'));
 process.env.BRC_HOME=path.join(dir,'agent');process.env.BRC_ARC_REVERSE='1';
 const dbPath=path.join(dir,'relay.sqlite');let r,server,hub,ws;
 const listen=async s=>{s.listen(0,'127.0.0.1');await once(s,'listening');return 'http://127.0.0.1:'+s.address().port};
 try{
  r=buildRelay({port:0,host:'127.0.0.1',publicUrl:'https://relay.example.test',trustProxy:false,dbFile:dbPath,sessionSecret:'fixture-unregister-test',adminUser:'owner',adminPassword:'fixture-owner-password',relayVersion:'test'},()=>{});
  const base=await listen(r.http),db=r.store.db,owner=r.store.getUserByName('owner'),other=r.store.createUser('other','fixture-other-password');
  const token=r.store.issueDeviceToken('pc',owner.id,'PC','linux');
  const otherToken=r.store.issueDeviceToken('other',other.id,'Other','win32');
  const arc=redeemArcCode(db,issueArcCode(db,owner.id,'Android','phone'));
  const arc2=redeemArcCode(db,issueArcCode(db,other.id,'Other Android','phone'));
  const post=async (action,credential,body)=>{const response=await fetch(base+'/device/unregister/'+action,{method:'POST',headers:{authorization:'Bearer '+credential,'content-type':'application/json'},body:JSON.stringify(body)});return {status:response.status,data:await response.json()};};
  assert.equal((await post('status',arc.token,{kind:'arc'})).data.state,'active');
  assert.equal((await post('begin',arc.token,{kind:'arc',device_id:arc2.device_id})).status,401);
  assert.equal((await post('begin',arc.token,{kind:'brc',device_id:'pc'})).status,401);
  assert.equal((await post('begin',token,{kind:'brc'})).status,400);
  assert.equal((await post('begin',token,{kind:'brc',device_id:'other'})).status,401);
  assert.equal((await post('status',otherToken,{kind:'brc',device_id:'other'})).data.state,'active');
  hub=createReverseHub({dbPath,WebSocketServer,publicBase:'https://relay.example.test',authCheckMs:50});
  server=createServer((_q,s)=>s.end());hub.attach(server);const origin=await listen(server);
  ws=new WebSocket(origin.replace('http','ws')+'/arc/connect',{headers:{authorization:'Bearer '+arc.token}});await once(ws,'open');
  assert.equal((await hub.list(owner.id)).find(x=>x.device_id===arc.device_id).online,true);
  const closed=once(ws,'close');const op=requestRemoval(db,'arc',arc.device_id,owner.id);assert.ok(op);
  assert.equal(await hub.resolve(owner.id,arc.device_id),null);
  assert.equal((await hub.list(owner.id)).find(x=>x.device_id===arc.device_id).enabled,false);
  await closed;
  const offer=(await post('status',arc.token,{kind:'arc'})).data;
  assert.equal(offer.operation_id,op.id);assert.equal(offer.state,'pending');
  assert.deepEqual((await post('begin',arc.token,{kind:'arc'})).data,offer);
  assert.ok(db.prepare('SELECT 1 FROM arc_reverse_devices WHERE device_id=?').get(arc.device_id));
  assert.equal((await post('ack','unreg_'+'z'.repeat(43),{operation_id:offer.operation_id})).status,401);
  assert.equal((await post('ack',offer.receipt,{operation_id:offer.operation_id})).data.state,'complete');
  assert.equal((await post('ack',offer.receipt,{operation_id:offer.operation_id})).data.state,'complete');
  assert.equal((await post('status',arc.token,{kind:'arc'})).status,401);
  assert.equal(db.prepare('SELECT 1 FROM arc_reverse_devices WHERE device_id=?').get(arc.device_id),undefined);
  assert.ok(db.prepare('SELECT 1 FROM arc_reverse_devices WHERE device_id=?').get(arc2.device_id));
  const saved={relayUrl:base,deviceId:'pc',deviceToken:token,name:'PC',pairedAt:'fixture'};
  saveCredentials(saved);writeFileSync(path.join(process.env.BRC_HOME,'project.txt'),'preserve');
  assert.equal(await synchronizeSavedRemoval(),'active');assert.equal(loadCredentials().deviceToken,token);
  assert.ok(requestRemoval(db,'brc','pc',owner.id));assert.throws(()=>r.store.issueDeviceToken('pc',owner.id,'Replacement','linux'));
  r.store.setDevicePaused('pc',false);assert.equal(r.store.getDevice('pc').paused,1);
  const original=globalThis.fetch;
  globalThis.fetch=async (...args)=>{if(String(args[0]).endsWith('/device/unregister/ack')){assert.equal(loadCredentials(),null);assert.ok(hasPendingRemoval());assert.equal(cancelBrcRemoval(db,'pc',owner.id),false);await original(...args);throw Error('lost response');}return original(...args)};
  try{await assert.rejects(synchronizeSavedRemoval(false,saved));}finally{globalThis.fetch=original;}
  assert.equal(r.store.getDevice('pc'),undefined);assert.ok(hasPendingRemoval());assert.equal(loadCredentials(),null);
  assert.equal(await synchronizeSavedRemoval(),'complete');assert.equal(hasPendingRemoval(),false);
  assert.equal(readFileSync(path.join(process.env.BRC_HOME,'project.txt'),'utf8'),'preserve');
  const token2=r.store.issueDeviceToken('pc2',owner.id,'PC2','win32');saveCredentials({...saved,deviceId:'pc2',deviceToken:token2});
  globalThis.fetch=async()=>{throw Error('offline')};try{await assert.rejects(synchronizeSavedRemoval(true));}finally{globalThis.fetch=original;}
  assert.ok(hasPendingRemoval());assert.equal(loadCredentials().deviceToken,token2);assert.throws(()=>saveCredentials(saved));
  assert.equal(await synchronizeSavedRemoval(),'complete');assert.equal(r.store.getDevice('pc2'),undefined);assert.equal(hasPendingRemoval(),false);
  assert.ok(r.store.getDevice('other'));
  assert.ok(requestRemoval(db,'arc',arc2.device_id,other.id));assert.equal(forceRemoval(db,'arc',arc2.device_id,owner.id),false);assert.equal(forceRemoval(db,'arc',arc2.device_id,other.id),true);
  assert.equal(db.prepare('PRAGMA foreign_key_check').all().length,0);
 }finally{ws?.terminate();hub?.close();if(server)await new Promise(done=>{server.close(done);server.closeAllConnections()});if(r){r.http.closeAllConnections();await r.close()}rmSync(dir,{recursive:true,force:true});}
});

test('compiled BRC client handles server-initiated removal both connected and offline',{timeout:45000},async()=>{
 const {spawn}=await import('node:child_process');
 const {randomUUID}=await import('node:crypto');
 const {mkdirSync,existsSync}=await import('node:fs');
 const dir=mkdtempSync(path.join(tmpdir(),'unregister-cli-'));
 let r,child;
 const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
 const wait=async(fn,label)=>{const end=Date.now()+12000;while(Date.now()<end){if(fn())return;await delay(35)}throw Error('Timed out: '+label)};
 try{
  r=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3210',trustProxy:false,dbFile:path.join(dir,'relay.sqlite'),sessionSecret:'unregister-cli-fixture',adminUser:'owner',adminPassword:'fixture-owner-password',relayVersion:'test'},()=>{});
  r.http.listen(0,'127.0.0.1');await once(r.http,'listening');
  const base='http://127.0.0.1:'+r.http.address().port;
  const owner=r.store.getUserByName('owner');
  const form=async(route,fields,cookie)=>fetch(base+route,{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{})},body:new URLSearchParams(fields)});
  const login=await form('/auth/login',{username:'owner',password:'fixture-owner-password',returnTo:'/brc'});
  assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0];
  const session=await (await fetch(base+'/api/session/status',{headers:{cookie}})).json();
  for(const offline of [false,true]){
   const id=randomUUID(),home=path.join(dir,id),token=r.store.issueDeviceToken(id,owner.id,'Fixture','linux');
   mkdirSync(home);writeFileSync(path.join(home,'device.json'),JSON.stringify({relayUrl:base,deviceId:id,deviceToken:token,name:'Fixture',pairedAt:'fixture'}));
   writeFileSync(path.join(home,'config.json'),JSON.stringify({allowedDirectories:[home],telemetryEnabled:false}));
   const route='/brc/device/unregister',query=route+'?device_id='+id;
   const fields={csrf:session.csrf,device_id:id,confirm:'yes'};
   const lookup=()=>r.store.getDevice(id);
   const db=r.store.db;
   db.prepare('INSERT INTO device_plugins(device_id,plugins,updated_at) VALUES(?,?,?)').run(id,'[]',Date.now());
   const related=()=>db.prepare('SELECT * FROM device_plugins WHERE device_id=?').get(id);
   const originalRelated=related();
   const page=await fetch(base+query,{headers:{cookie}});
   assert.equal(page.status,200);assert.match(await page.text(),/정말 해제하시겠습니까/);
   assert.ok(lookup());assert.equal(lookup().paused,0);assert.deepEqual(related(),originalRelated);
   const legacy=await form('/brc/device',{csrf:session.csrf,device_id:id,action:'delete'},cookie);
   assert.equal(legacy.status,303);assert.equal(legacy.headers.get('location'),query);
   assert.ok(lookup());assert.equal(lookup().paused,0);assert.deepEqual(related(),originalRelated);
   assert.equal((await form(route,{...fields,action:'request',confirm:''},cookie)).status,400);
   assert.equal((await form(route,{...fields,action:'request',csrf:''},cookie)).status,403);
   const remove=async()=>{const res=await form(route,{...fields,action:'request'},cookie);assert.equal(res.status,303);};
   if(offline){
    // Offline cancel restores the exact pre-request paused flag.
    r.store.setDevicePaused(id,true);
    await remove();
    assert.ok(lookup());
    assert.equal((await form('/brc/device',{...fields,action:'force-delete'},cookie)).status,303);
    assert.ok(lookup());
    const pending=await fetch(base+query,{headers:{cookie}});
    assert.match(await pending.text(),/등록 해제 요청 취소/);
    assert.equal((await form(route,{...fields,action:'cancel'},cookie)).status,303);
    assert.equal(lookup().paused,1);
    r.store.setDevicePaused(id,false);
    await remove();
    assert.equal((await form(route,{...fields,action:'cancel'},cookie)).status,303);
    assert.equal(lookup().paused,0);assert.deepEqual(related(),originalRelated);
   }
   if(offline){await remove();assert.ok(r.store.getDevice(id));assert.equal(r.store.getDevice(id).paused,1);assert.deepEqual(related(),originalRelated);}
   const env={...process.env,BRC_HOME:home,BRC_PLUGINS:'none',BRC_LOG_LEVEL:'info'};
   for(const key of ['BRC_RELAY','BRC_TOKEN','BRC_DEVICE_ID','BRC_NAME','NODE_TEST_CONTEXT'])delete env[key];
   child=spawn(process.execPath,[path.resolve('packages/agent/dist/cli.js'),'--non-interactive','--no-plugins'],{env,stdio:['ignore','pipe','pipe']});
   let output='';child.stdout.on('data',v=>output+=v);child.stderr.on('data',v=>output+=v);
   const exited=once(child,'exit');
   if(!offline){await wait(()=>{if(child.exitCode!==null)throw Error('Fixture agent exited: '+child.exitCode);return !!r.hub.get(id);},'initial agent connection');await remove();}
   await wait(()=>!r.store.getDevice(id),'server removed after client acknowledgement');
   assert.equal(related(),undefined);
   await wait(()=>!existsSync(path.join(home,'unregister.json')),'receipt cleanup');
   assert.equal(existsSync(path.join(home,'device.json')),false);
   assert.ok(existsSync(path.join(home,'config.json')));
   const [code]=await exited;assert.equal(code,0);assert.ok(!output.includes(token));assert.doesNotMatch(output,/Pairing required/);
   child=undefined;
  }
 }finally{if(child&&child.exitCode===null){child.kill('SIGTERM');await Promise.race([once(child,'exit'),delay(3000)]);}if(r){r.http.closeAllConnections();await r.close();}rmSync(dir,{recursive:true,force:true});}
});
