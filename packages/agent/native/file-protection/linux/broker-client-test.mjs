// Real unprivileged control peer and separate BRC dispatcher worker.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import net from 'node:net';
import readline from 'node:readline';
import {once} from 'node:events';
import {compileDraft} from '/brc-policy-compiler.mjs';
assert.equal(process.getuid(),10002);
const socket='/brc-broker-socket/control.sock',work='/fixture/live-worker';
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
if(process.argv[2]==='crash'){
 assert.equal(await request('apply 8201 1','\n'),'RESULT 0');
 const w=await connection();
 // TCG may need considerably longer to start the actual interpreter.
 // Wait beyond the independent parent readiness deadline; do not treat a
 // mere socket timeout as evidence that the broker crash drained a worker.
 w.setTimeout(0);
 const timer=setTimeout(()=>w.destroy(Error('crash fixture deadline')),90000);
 const done=new Promise(resolve=>w.once('close',resolve));
 const iter=readline.createInterface({input:w,crlfDelay:Infinity})[Symbol.asyncIterator]();
 async function next(){
  for(;;){const r=await iter.next();if(r.done)throw Error('worker disconnected');if(r.value.startsWith('BRC_RPC '))return JSON.parse(r.value.slice(8));}
 }
 try{
  w.write('run 8201\n');assert.equal((await next()).ready,true);
  const code='import os,time\np=os.fork()\nif p==0:\n open("crash-ready","w").close()\ntime.sleep(300)';
  w.write(JSON.stringify({id:1,name:'run_command',args:{cwd:work,program:'/usr/bin/python3',argv:['-c',code],timeout_ms:110000}})+'\n');
  await assert.rejects(async()=>{const reply=await next();throw Error('Unexpected RPC completion before broker crash: '+JSON.stringify(reply).slice(0,1000));},/worker disconnected|ECONNRESET|EPIPE|Premature close/i);
 }finally{clearTimeout(timer);w.destroy();await done;}
 process.exit(0);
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
 assert.equal(await request('drain'),'RESULT 0');
 await closed;
 assert.equal(await request('remove '+generation),'RESULT 0');
 console.log('BRC_PRIVILEGED_BROKER_REAL_AGENT_PASS');
}finally{worker.destroy();}

// Boot the actual packaged CLI under the unprivileged control UID.
const {spawn}=await import('node:child_process');
const {randomBytes,randomUUID}=await import('node:crypto');
const cliHome='/control-peer-policy/cli';
await fs.mkdir(cliHome,{mode:0o700});
process.env.BRC_HOME='/control-peer-policy/relay';
process.env.HOME='/control-peer-policy';
process.env.BRC_PLUGINS='none';
const {buildRelay}=await import('/brc/packages/relay/dist/app.js');
const cliPassword=randomBytes(24).toString('hex'),cliId=randomUUID();
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:cliPassword,relayVersion:'test'},()=>{});
let cli;
async function stopCli(){
 if(!cli)return;
 const old=cli;cli=undefined;
 if(old.child.exitCode===null&&old.child.signalCode===null)old.child.kill('SIGTERM');
 let timer;
 try{
  const result=await Promise.race([old.closed,new Promise((_,reject)=>{timer=setTimeout(()=>{old.child.kill('SIGKILL');reject(Error('CLI shutdown timeout'));},30000);})]);
  assert.equal(result.code,0,old.output.slice(-2000));
 }finally{clearTimeout(timer);}
}
try{
 await new Promise((r,j)=>{relay.http.once('error',j);relay.http.listen(0,'127.0.0.1',r);});
 const base='http://127.0.0.1:'+relay.http.address().port;
 const owner=relay.store.getUserByName('fixture').id,token=relay.store.issueDeviceToken(cliId,owner,'CLI guest',process.platform);
 function launch(endpoint){
  const child=spawn(process.execPath,['/brc/packages/agent/dist/cli.js','--non-interactive','--no-plugins'],{env:{...process.env,HOME:cliHome,BRC_HOME:cliHome,BRC_RELAY:base,BRC_TOKEN:token,BRC_DEVICE_ID:cliId,BRC_NAME:'CLI guest',BRC_MANAGED_PROTECTION_SOCKET:endpoint},stdio:['ignore','pipe','pipe']});
  const record={child,output:'',closed:null};
  for(const stream of [child.stdout,child.stderr])stream.on('data',b=>{record.output=(record.output+b).slice(-4096);});
  record.closed=new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',(code,signal)=>resolve({code,signal}));});
  return record;
 }
 const until=async(predicate,record)=>{
  for(let i=0;i<400;i++){if(predicate())return;if(record.child.exitCode!==null)throw Error('CLI exited: '+record.output.slice(-2000));await new Promise(r=>setTimeout(r,50));}
  throw Error('CLI readiness timeout: '+record.output.slice(-2000));
 };
 const broken=launch('/brc-broker-socket/missing.sock');
 const brokenResult=await broken.closed;
 assert.equal(brokenResult.code,2);assert.ok(!relay.hub.get(cliId));
 cli=launch(socket);await until(()=>relay.hub.get(cliId)?.filePermissions,cli);
 const post=(p,b,cookie='')=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b),redirect:'manual'});
 const login=await post('/auth/login',{username:'fixture',password:cliPassword,returnTo:'/brc'});
 assert.equal(login.status,302);
 const cookie=login.headers.get('set-cookie').split(';')[0];
 const {csrf}=await (await fetch(base+'/api/session/status',{headers:{cookie}})).json();
 const request=over=>post('/brc/file-permissions',{device_id:cliId,csrf,kind:'file',action:'list',...over},cookie);
 const read=name=>relay.hub.call(cliId,'read_files',{path:work,files:[{path:name}]});
 const run=command=>relay.hub.call(cliId,'run_command',{cwd:work,command,raw:true});
 assert.ok(!(await read('one')).isError);
 assert.equal((await request({action:'add',path:file,read:'deny',write:'allow',delete:'allow'})).status,303);
 assert.equal((await read('one')).isError,true);assert.ok(!(await read('two')).isError);
 assert.notEqual((await run('cat one')).structuredContent.exitCode,0);
 await stopCli();
 for(let i=0;i<200&&relay.hub.get(cliId);i++)await new Promise(r=>setTimeout(r,50));
 assert.ok(!relay.hub.get(cliId));
 cli=launch(socket);await until(()=>relay.hub.get(cliId)?.filePermissions,cli);
 assert.equal((await read('one')).isError,true);assert.ok(!(await read('two')).isError);
 const list=await (await request({format:'json'})).json();
 assert.equal(list.rules.length,1);
 assert.equal((await request({action:'remove',id:list.rules[0].id})).status,303);
 assert.ok(!(await read('one')).isError);
 await stopCli();
 console.log('BRC_PACKAGED_MANAGED_CLI_RESTART_PASS');
}finally{
 await stopCli();
 relay.http.closeAllConnections();await relay.close();
}

// Reuse the real agent-side managed adapter with a separate control identity.
const {LinuxBrokerWorker}=await import('/brc/packages/agent/dist/runtime/linux-broker-worker.js');
const {ManagedFilePermissions}=await import('/brc/packages/agent/dist/runtime/managed-file-permissions.js');
const store='/control-peer-policy';
const make=()=>new ManagedFilePermissions(store,new LinuxBrokerWorker(socket,compileDraft));
let managed=make();
let last;
try{
 await managed.initialize();
 const read=name=>managed.dispatch('read_files',{path:work,files:[{path:name}]});
 assert.ok(!(await read('one')).isError);
 const saved=await managed.admin({action:'add',kind:'file',path:file,rights:{read:false,write:true,create:true,delete:true}});
 assert.equal(saved.error,undefined);
 assert.equal((await read('one')).isError,true);assert.ok(!(await read('two')).isError);
 last=managed.lastActivation.generation;
 await managed.shutdown();await assert.rejects(read('two'));
 // Reopen the saved policy with a new controller instance; no local fallback.
 managed=make();await managed.initialize();
 assert.notEqual(managed.lastActivation.generation,last);
 assert.equal((await read('one')).isError,true);
 const updated=await managed.admin({action:'restore',kind:'file',expectedRevision:saved.revision,restoreRevision:saved.previousRevision});
 assert.equal(updated.error,undefined);
 assert.ok(!(await read('one')).isError);
 last=managed.lastActivation.generation;
 await managed.shutdown();
 await assert.rejects(read('one'));
 assert.equal(await request('remove '+last),'RESULT 0');
 console.log('BRC_MANAGED_BROKER_RESTART_PASS');
}finally{await managed.shutdown();}
