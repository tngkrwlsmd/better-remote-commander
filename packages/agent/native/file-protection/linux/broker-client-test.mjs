// Real unprivileged control peer and separate BRC dispatcher worker.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import net from 'node:net';
import readline from 'node:readline';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {compileDraft} from './policy-compiler.mjs';
import {BrokerClient,BrokerPolicySession,uploadAuditSnapshot} from '/brc-broker-session.mjs';
import {randomBytes,randomUUID} from 'node:crypto';
assert.equal(process.getuid(),10002);
const socket='/brc-broker-socket/control.sock',work='/fixture/live-worker';
if(process.argv[2]==='crash'){
 const client=new BrokerClient(socket);
 await client.command('apply','8201','\n');
 const worker=await client.worker('8201');
 try{
  const code='import os,time\np=os.fork()\nif p==0:\n open("crash-ready","w").close()\ntime.sleep(300)';
  await assert.rejects(worker.call('run_command',{cwd:work,program:'/usr/bin/python3',argv:['-c',code],timeout_ms:60000}),/disconnected|closed|timeout/i);
 }finally{worker.close();await worker.closed;}
 process.exit(0);
}
await assert.rejects(fs.access('/control/broker-test'),{code:'EACCES'});
async function connection(){
 const s=net.createConnection(socket);
 s.setTimeout(20000,()=>s.destroy(Error('broker timeout')));
 await once(s,'connect');return s;
}
async function request(header,payload=''){
 const s=await connection();const chunks=[];let size=0;
 try{
  s.end(header+'\n'+payload);
  for await(const chunk of s){size+=chunk.length;assert.ok(size<=128);chunks.push(chunk);}
  return Buffer.concat(chunks).toString().trim();
 }finally{s.destroy();}
}
assert.match(await request('execute 1'),/^ERROR /);
assert.match(await request('apply 1 33554433'),/^ERROR /);
assert.match(await request('status 0'),/^ERROR /);
const file=work+'/one',st=await fs.lstat(file,{bigint:true});
const plan=await compileDraft({rules:[{path:file,kind:'file',identity:st.dev+':'+st.ino+':'+st.birthtimeNs,rights:{read:false,write:true,create:true,delete:true}}]});
const generation='8101';
assert.equal(await request('apply '+generation+' '+Buffer.byteLength(plan.text),plan.text),'RESULT 0');
assert.equal(await request('status '+generation),'RESULT 0');
const worker=await connection(),closed=new Promise(r=>worker.once('close',r));
const lines=readline.createInterface({input:worker,crlfDelay:Infinity})[Symbol.asyncIterator]();
async function nextRpc(){
 for(;;){
  const r=await lines.next();assert.equal(r.done,false,'worker closed before reply');
  if(r.value.startsWith('BRC_RPC '))return JSON.parse(r.value.slice(8));
 }
}
try{
 worker.write('run '+generation+'\n');
 assert.equal((await nextRpc()).ready,true);
 for(const [id,name,denied] of [[1,'one',true],[2,'two',false]]){
  worker.write(JSON.stringify({id,name:'read_files',args:{path:work,files:[{path:name}]}})+'\n');
  const r=await nextRpc();assert.equal(r.id,id);
  if(denied){assert.equal(r.result.isError,true);assert.match(JSON.stringify(r),/EACCES|Permission denied/i);}
  else{assert.ok(!r.result.isError);assert.match(JSON.stringify(r),/two-fixture/);}
 }
 assert.equal(await request('status '+generation),'RESULT 0');
 assert.match(await request('audit'),/^ERROR /);
 assert.equal(await request('drain'),'RESULT 0');
 await closed;
 const immediate=await new BrokerClient(socket).auditSnapshot();
 assert.ok(immediate.length>=48&&immediate.length%48===0);
 assert.equal(await request('remove '+generation),'RESULT 0');
 console.log('BRC_PRIVILEGED_BROKER_REAL_AGENT_PASS');
}finally{worker.destroy();}

// The relay-connected control agent itself is non-root and can reach the
// kernel only through the fixed-operation, peer-authenticated broker.
process.env.BRC_HOME='/brc-broker-control/home';
process.env.BRC_PLUGINS='none';
const {FilePermissions,setFilePermissions}=await import('/brc/packages/agent/dist/runtime/file-permissions.js');
const {WsClient}=await import('/brc/packages/agent/dist/transport/ws-client.js');
const {listTools}=await import('/brc/packages/agent/dist/dispatcher.js');
const {AgentError}=await import('/brc/packages/agent/dist/runtime/errors.js');
const {configManager}=await import('/brc/packages/agent/dist/core/config-manager.js');
const {buildRelay}=await import('/brc/packages/relay/dist/app.js');
let session=new BrokerPolicySession(new BrokerClient(socket));
class ManagedPolicy extends FilePermissions{
 assertWorkAvailable(){
  super.assertWorkAvailable();
  if(!session.ready)throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Protected worker unavailable');
 }
 async admin(req){
  if(['list','browse'].includes(req.action))return super.admin(req);
  try{return await session.change(()=>super.admin(req),()=>this.draftSnapshot());}
  catch{return {error:'Protected worker unavailable'};}
 }
}
const policy=new ManagedPolicy();
const id=randomUUID(),password=randomBytes(24).toString('hex');
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test',nativeProtectionAudit:true},()=>{});
let client;
try{
 await session.initialize(()=>policy.draftSnapshot());
 await new Promise((r,j)=>{relay.http.once('error',j);relay.http.listen(0,'127.0.0.1',r);});
 const base='http://127.0.0.1:'+relay.http.address().port;
 const owner=relay.store.getUserByName('fixture').id,token=relay.store.issueDeviceToken(id,owner,'Broker live guest',process.platform);
 client=new WsClient({relayUrl:base,token,deviceId:id,name:'Broker live guest',agentVersion:'test',coreVersion:'test',tools:listTools(),filePermissions:policy,concurrency:1,callTool:(name,args)=>session.dispatch(name,args)});
 client.start();
 for(let i=0;i<200&&!relay.hub.get(id)?.filePermissions;i++)await new Promise(r=>setTimeout(r,50));
 assert.equal(relay.hub.get(id)?.filePermissions,true);
 const post=(p,b,cookie='')=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b),redirect:'manual'});
 const login=await post('/auth/login',{username:'fixture',password,returnTo:'/brc'});
 assert.equal(login.status,302);
 const cookie=login.headers.get('set-cookie').split(';')[0];
 const {csrf}=await(await fetch(base+'/api/session/status',{headers:{cookie}})).json();
 const request=over=>post('/brc/file-permissions',{device_id:id,csrf,kind:'file',action:'list',...over},cookie);
 const read=async(name,deny)=>{
  const result=await relay.hub.call(id,'read_files',{path:work,files:[{path:name}]});
  if(deny){assert.equal(result.isError,true);assert.match(JSON.stringify(result),/EACCES|Permission denied/i);}
  else{assert.ok(!result.isError);assert.match(JSON.stringify(result),new RegExp(name+'-fixture'));}
 };
 await read('one',false);
 assert.equal((await request({action:'add',path:file,read:'deny',write:'allow',delete:'allow'})).status,303);
 await read('one',true);await read('two',false);
 const list=await(await request({format:'json'})).json(),rule=list.rules[0];
 // Restart the control session without clearing the persisted restrictions.
 await session.close();
 session=new BrokerPolicySession(new BrokerClient(socket));
 await session.initialize(()=>new FilePermissions().draftSnapshot());
 await read('one',true);await read('two',false);
 assert.equal((await request({action:'update',id:rule.id,read:'allow',write:'deny',delete:'allow'})).status,303);
 await read('one',false);
 const denied=await relay.hub.call(id,'run_command',{cwd:work,command:'printf bad > one',raw:true});
 assert.notEqual(denied.structuredContent?.exitCode,0);
 assert.equal(await fs.readFile(file,'utf8'),'one-fixture');
 // Keep one real relay/control connection alive for a bounded five-minute
 // endurance test. Repeatedly change the committed generation and exercise
 // ordinary and denied accesses between transitions, including idle periods.
 const started=performance.now(),duration=300000;
 let cycles=0,reads=0;
 while(performance.now()-started<duration){
  const deny=cycles%2===0;
  assert.equal((await request({action:'update',id:rule.id,read:deny?'deny':'allow',write:deny?'allow':'deny',delete:'allow'})).status,303);
  const until=Math.min(started+duration,performance.now()+25000);
  do{
   await read('one',deny);await read('two',false);reads+=2;
   assert.equal(session.ready,true);
   await new Promise(r=>setTimeout(r,Math.min(3000,Math.max(0,until-performance.now()))));
  }while(performance.now()<until);
  ++cycles;
 }
 assert.ok(cycles>=8&&reads>=40);
 assert.equal(await fs.readFile(file,'utf8'),'one-fixture');
 console.log('BRC_BROKER_ENDURANCE_PASS '+JSON.stringify({elapsed_ms:Math.round(performance.now()-started),cycles,reads}));
 assert.equal((await request({action:'remove',id:rule.id})).status,303);
 await read('one',false);
 await session.close({remove:true});
 assert.equal(session.ready,false);
 // The broker exports a consistent, bounded snapshot only after drain.
 const auditClient=new BrokerClient(socket),snapshot=await auditClient.auditSnapshot();
 assert.ok(snapshot.length>=48);
 const decisions=[];
 for(let at=0;at<snapshot.length;at+=48)if(snapshot.readUInt32LE(at+36))decisions.push(snapshot.readInt32LE(at+44));
 assert.ok(decisions.includes(0)&&decisions.includes(-13));
 const url=base+'/device/file-protection/audit';
 assert.equal((await fetch(url,{method:'POST',headers:{'content-type':'application/octet-stream'},body:snapshot})).status,401);
 assert.equal((await fetch(url,{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/octet-stream'},body:Buffer.alloc(48)})).status,400);
 assert.equal(await uploadAuditSnapshot(auditClient,base,token),snapshot.length/48);
 const download=base+'/brc/file-protection/audit?device_id='+encodeURIComponent(id);
 assert.notEqual((await fetch(download,{redirect:'manual'})).status,200);
 const received=await fetch(download,{headers:{cookie}});
 assert.equal(received.status,200);assert.deepEqual(Buffer.from(await received.arrayBuffer()),snapshot);
 assert.equal((await fetch(base+'/brc/file-protection/audit?device_id=unrelated',{headers:{cookie}})).status,404);
 assert.equal(await uploadAuditSnapshot(auditClient,base,token),snapshot.length/48);
 assert.equal(relay.store.db.prepare('SELECT count(*) AS count FROM native_protection_audit').get().count,1);
 console.log('BRC_CENTRAL_NATIVE_AUDIT_SNAPSHOT_PASS');
 const stopped=await relay.hub.call(id,'read_files',{path:work,files:[{path:'one'}]});
 assert.equal(stopped.isError,true);
 console.log('BRC_NONROOT_BROKER_WEB_RESTART_PASS');
 // Use the real installed Agent CLI and its packaged protected worker.
 // The control process is non-root and the worker is a different UID.
 client.stop();client=undefined;
 const cliId=randomUUID(),cliToken=relay.store.issueDeviceToken(cliId,owner,'Native CLI guest',process.platform);
 const cliHome='/brc-broker-control/cli-home';
 const cliArgs=['/brc/packages/agent/dist/cli.js','--relay',base,'--device-id',cliId,'--name','Native CLI guest','--non-interactive','--no-browser','--no-plugins'];
 const env={PATH:'/usr/bin:/bin',HOME:'/brc-broker-control',BRC_HOME:cliHome,BRC_TOKEN:cliToken,BRC_PLUGINS:'none'};
 const launch=(native=true,extra=[])=>{
  const child=spawn(process.execPath,[...cliArgs,...(native?['--native-file-protection-socket',socket]:[]),...extra],{env,stdio:['ignore','pipe','pipe']});
  let logs='';
  for(const stream of [child.stdout,child.stderr])stream.on('data',chunk=>{logs=(logs+chunk).slice(-40000);});
  const ended=new Promise((resolve,reject)=>{child.once('error',reject);child.once('exit',(code,signal)=>resolve({code,signal}));});
  return {child,ended,details:()=>logs.replaceAll(cliToken,'[redacted]')};
 };
 const until=async(condition,message,ms=30000)=>{
  const end=Date.now()+ms;
  while(Date.now()<end){if(await condition())return;await new Promise(r=>setTimeout(r,50));}
  throw Error(message);
 };
 const stopAgent=async a=>{
  a.child.kill('SIGTERM');
  let timer;
  try{
   const out=await Promise.race([a.ended,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Native CLI shutdown timeout')),25000);})]);
   assert.equal(out.code,0,a.details());
  }finally{clearTimeout(timer);if(a.child.exitCode===null)a.child.kill('SIGKILL');}
  await until(()=>!relay.hub.get(cliId),'Native CLI did not disconnect');
 };
 const cliRequest=over=>post('/brc/file-permissions',{device_id:cliId,csrf,kind:'file',action:'list',...over},cookie);
 const cliRead=async(name,deny)=>{
  const result=await relay.hub.call(cliId,'read_files',{path:work,files:[{path:name}]});
  if(deny){assert.equal(result.isError,true);assert.match(JSON.stringify(result),/EACCES|Permission denied/i);}
  else{assert.ok(!result.isError);assert.match(JSON.stringify(result),new RegExp(name+'-fixture'));}
 };
 let a=launch();
 try{
  await until(()=>relay.hub.get(cliId)?.filePermissions,'Native CLI connection missing: '+a.details());
  const dup=launch();
  assert.equal((await dup.ended).code,2,dup.details());
  await cliRead('one',false);
  assert.equal((await cliRequest({action:'add',path:file,read:'deny',write:'allow',delete:'allow'})).status,303);
  const active=await(await cliRequest({format:'json'})).json();
  assert.equal(active.enforcement,'native-active');assert.equal(active.rules[0].status,'active');
  await cliRead('one',true);await cliRead('two',false);
  assert.equal((await relay.hub.pluginAdmin(cliId,{action:'refresh'})).ok,false);
  const marker=JSON.parse(await fs.readFile(cliHome+'/file-permissions.json','utf8'));
  assert.equal(marker.version,3);assert.equal(marker.enforcement,'native-required');
  // A cancelled relay call must not keep executing in the other process.
  const abort=new AbortController();
  const command=relay.hub.call(cliId,'run_command',{cwd:work,program:'/usr/bin/python3',argv:['-c','import time;open("cancel-started","w").close();time.sleep(10);open("cancel-finished","w").close()'],timeout_ms:15000},{signal:abort.signal,timeoutMs:20000});
  const rejected=assert.rejects(command,/CALL_CANCELLED/);
  await until(async()=>{try{await fs.access(work+'/cancel-started');return true;}catch{return false;}},'Protected command did not start',10000);
  // Policy updates must not race the currently executing child.
  const busy=await cliRequest({action:'remove',id:active.rules[0].id});
  assert.equal(busy.status,409);
  assert.match(await busy.text(),/실행 중인 작업/);
  abort.abort();await rejected;
  await new Promise(r=>setTimeout(r,10500));
  await assert.rejects(fs.access(work+'/cancel-finished'),{code:'ENOENT'});
  await cliRead('two',false);
  console.log('BRC_NATIVE_CLI_CANCEL_PROPAGATED_PASS');
  await stopAgent(a);
  a=null;
  const blocked=launch(false);
  assert.equal((await blocked.ended).code,2,blocked.details());
  assert.equal(relay.hub.get(cliId),undefined);
  const service=launch(false,['--install-service']);
  assert.equal((await service.ended).code,2,service.details());
  assert.match(service.details(),/Refusing an unprotected Agent start or service registration/);
  a=launch();
  await until(()=>relay.hub.get(cliId)?.filePermissions,'Native CLI restart missing');
  await cliRead('one',true);await cliRead('two',false);
  assert.equal((await cliRequest({action:'remove',id:active.rules[0].id})).status,303);
  await cliRead('one',false);
  await stopAgent(a);
  a=null;
  const empty=JSON.parse(await fs.readFile(cliHome+'/file-permissions.json','utf8'));
  assert.equal(empty.enforcement,'native-required');assert.equal(empty.rules.length,0);
  console.log('BRC_NATIVE_CLI_POLICY_RESTART_AND_FAIL_CLOSED_PASS');
 }finally{
  if(a&&a.child.exitCode===null){a.child.kill('SIGKILL');await a.ended;}
 }

}finally{
 client?.stop();setFilePermissions(undefined);
 relay.http.closeAllConnections();await relay.close();await configManager.close();
 await session.close({remove:true});
}
