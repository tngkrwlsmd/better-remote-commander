import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {buildRelay} from '../dist/app.js';

test('authenticated browser actions reach a real agent and persist inactive draft policies across reconnect', {timeout:45000}, async()=>{
 const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'brc-file-policy-live-')));
 process.env.BRC_HOME=path.join(root,'agent-home');
 process.env.BRC_PLUGINS='none';
 const {WsClient}=await import('../../agent/dist/transport/ws-client.js');
 const {callTool,listTools}=await import('../../agent/dist/dispatcher.js');
 const {configManager}=await import('../../agent/dist/core/config-manager.js');
 const {setFilePermissions}=await import('../../agent/dist/runtime/file-permissions.js');
 const id=randomUUID(),work=path.join(root,'work'),privateDir=path.join(work,'private'),moved=path.join(work,'renamed');
 await fs.mkdir(privateDir,{recursive:true});
 await fs.writeFile(path.join(privateDir,'secret.txt'),'secret-fixture');
 await fs.writeFile(path.join(work,'public.txt'),'public-fixture');
 await configManager.setValue('allowedDirectories',[work]);
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:'test-only',relayVersion:'test'},()=>{});
 let client;
 async function until(fn){for(let i=0;i<200;i++){if(fn())return;await new Promise(r=>setTimeout(r,50));}throw Error('Live device did not reach expected state');}
 try{
  await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
  const base='http://127.0.0.1:'+relay.http.address().port;
  const owner=relay.store.getUserByName('fixture').id,token=relay.store.issueDeviceToken(id,owner,'Fixture PC',process.platform);
  function connect(){
   client=new WsClient({relayUrl:base,token,deviceId:id,name:'Fixture PC',agentVersion:'test',coreVersion:'test',tools:listTools(),callTool});
   client.start();
  }
  connect();await until(()=>relay.hub.get(id)?.filePermissions===true);
  const get=(p,cookie='')=>fetch(base+p,{headers:{cookie},redirect:'manual'});
  const post=(p,b,cookie='')=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b),redirect:'manual'});
  const login=await post('/auth/login',{username:'fixture',password:'test-only',returnTo:'/brc'});
  assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0],{csrf}=await (await get('/api/session/status',cookie)).json();
  const url='/brc/file-permissions';
  const request=(over={})=>post(url,{device_id:id,kind:'folder',csrf,action:'list',...over},cookie);
  const read=(file)=>relay.hub.call(id,'read_files',{path:work,files:[{path:file}]});
  const browser=await request({action:'browse',path:work});assert.equal(browser.status,200);assert.match(await browser.text(),/private/);
  const add=await request({action:'add',path:privateDir,read:'deny',write:'allow',create:'allow',delete:'deny'});
  assert.equal(add.status,303);
  let r=await request({format:'json'});assert.equal(r.status,200);let rule=(await r.json()).rules[0];assert.equal(rule.status,'draft');
  assert.equal(rule.path,privateDir);assert.equal(rule.rights.read,false);
  assert.match(JSON.stringify(await read('public.txt')),/public-fixture/);
  assert.match(JSON.stringify(await read('private/secret.txt')),/secret-fixture/);
  await fs.rename(privateDir,moved);
  r=await request({format:'json'});rule=(await r.json()).rules[0];
  assert.equal(rule.status,'moved');assert.equal(rule.candidatePath,moved);
  assert.match(JSON.stringify(await read('renamed/secret.txt')),/secret-fixture/);
  assert.equal((await request({action:'retarget',id:rule.id,path:moved})).status,303);
  client.stop();await until(()=>!relay.hub.get(id));
  assert.equal((await request()).status,409);
  const offline=(await (await get('/brc/privacy/status',cookie)).json()).html;
  assert.match(offline,/<button class="secondary" disabled>폴더 권한 관리/);
  connect();await until(()=>relay.hub.get(id)?.filePermissions===true);
  r=await request({format:'json'});rule=(await r.json()).rules[0];
  assert.equal(rule.path,moved);assert.equal(rule.rights.read,false);
  assert.match(JSON.stringify(await read('renamed/secret.txt')),/secret-fixture/);
  assert.equal((await request({action:'remove',id:rule.id})).status,303);
  assert.match(JSON.stringify(await read('renamed/secret.txt')),/secret-fixture/);
 }finally{
  client?.stop();setFilePermissions(undefined);
  relay.http.closeAllConnections();await relay.close();await configManager.close();
  await fs.rm(root,{recursive:true,force:true,maxRetries:8,retryDelay:100});
 }
});
