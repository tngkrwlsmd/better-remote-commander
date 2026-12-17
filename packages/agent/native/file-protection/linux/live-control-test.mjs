// Real authenticated web actions, root-local controller and persistent
// non-root BRC dispatcher in the same isolated Linux guest. The production UI
// remains a draft UI: this test does not certify the production security boundary.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import {randomBytes,randomUUID} from 'node:crypto';
import {spawn,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import readline from 'node:readline';
const exec=promisify(execFile);
process.env.BRC_HOME='/control/live/relay-home';
process.env.BRC_PLUGINS='none';
const {setFilePermissions}=await import('/brc/packages/agent/dist/runtime/file-permissions.js');
const {ManagedFilePermissions}=await import('/brc/packages/agent/dist/runtime/managed-file-permissions.js');
const {WsClient}=await import('/brc/packages/agent/dist/transport/ws-client.js');
const {listTools}=await import('/brc/packages/agent/dist/dispatcher.js');
const {buildRelay}=await import('/brc/packages/relay/dist/app.js');
const {configManager}=await import('/brc/packages/agent/dist/core/config-manager.js');
const {compileDraft}=await import('/brc-policy-compiler.mjs');
const state='/control/live/controller',scope='/sys/fs/cgroup/brc-live',pins='/sys/fs/bpf/brc';
const work='/fixture/live-worker';
await fs.mkdir('/control/live',{mode:0o700});
await fs.mkdir(state,{mode:0o700});
await fs.mkdir(scope);
await fs.mkdir(work);await fs.chown(work,10001,10001);
await fs.writeFile(work+'/one','one-fixture');await fs.chown(work+'/one',10001,10001);
await fs.writeFile(work+'/two','two-fixture');await fs.chown(work+'/two',10001,10001);
const control=(op,...a)=>exec('/brc-controller',[op,pins,state,scope,...a],{timeout:120000,maxBuffer:65536});
let generation=null,channel=null,next=0;
const newGeneration=()=>String((randomBytes(8).readBigUInt64LE()&0x3fffffffffffffffn)|0x6000000000000000n);
function startWorker(id){
 const child=spawn('/brc-controller',['run',pins,state,scope,id,'10001','10001','/usr/bin/node',work,'/brc-worker-rpc.mjs'],{stdio:['pipe','pipe','pipe']});
 const pending=new Map();
 let error='',dead=false,readyResolve,readyReject;
 const ready=new Promise((r,j)=>{readyResolve=r;readyReject=j;});
 const timer=setTimeout(()=>readyReject(Error('worker start timeout')),15000);
 child.stderr.on('data',b=>{error=(error+b).slice(-4096)});
 const fail=e=>{
  if(dead)return;dead=true;clearTimeout(timer);readyReject(e);
  for(const p of pending.values()){clearTimeout(p.timer);p.reject(e);}pending.clear();
 };
 const closed=new Promise(r=>child.once('close',(code,signal)=>{fail(Error('worker closed '+code+' '+signal+' '+error));r();}));
 child.once('error',fail);
 child.stdin.on('error',fail);
 const lines=readline.createInterface({input:child.stdout,crlfDelay:Infinity});
 lines.on('line',line=>{
  if(!line.startsWith('BRC_RPC '))return;
  try{
   if(Buffer.byteLength(line)>1048600)throw Error('worker response too large');
   const reply=JSON.parse(line.slice(8));
   if(reply.ready===true){clearTimeout(timer);readyResolve();return;}
   const p=pending.get(reply.id);
   if(!p||!reply.result||typeof reply.result!=='object')throw Error('invalid worker reply');
   pending.delete(reply.id);clearTimeout(p.timer);p.resolve(reply.result);
  }catch(e){fail(e);child.stdin.end();}
 });
 return {child,closed,ready,call(name,args){
  if(dead)return Promise.reject(Error('worker unavailable'));
  const id=++next,line=JSON.stringify({id,name,args})+'\n';
  if(Buffer.byteLength(line)>262144)return Promise.reject(Error('request too large'));
  return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>{pending.delete(id);reject(Error('worker response timeout'));},60000);
   pending.set(id,{resolve,reject,timer});child.stdin.write(line);
  });
 }};
}
async function stopWorker(){
 await control('drain');
 if(channel){channel.child.stdin.end();await channel.closed;channel=null;}
 assert.match(await fs.readFile(scope+'/cgroup.events','utf8'),/^populated 0$/m);
}
async function activate(snapshot){
 const started=performance.now();
 const plan=await compileDraft(snapshot),id=newGeneration(),file=state+'/candidate';
 const compiled=performance.now();
 await fs.writeFile(file,plan.text,{flag:'wx',mode:0o600});
 try{await control('apply',id,file);generation=id;}
 finally{await fs.unlink(file);}
 const applied=performance.now();
 await control('status',id);
 const verified=performance.now();
 channel=startWorker(id);await channel.ready;
 return {inodes:plan.inodes,names:plan.names,compileMs:Math.round(compiled-started),
  applyMs:Math.round(applied-compiled),verifyMs:Math.round(verified-applied),launchMs:Math.round(performance.now()-verified)};
}
const policy=new ManagedFilePermissions('/control/live/owner-policy',{
 quiesce:stopWorker,
 activate,
 verify:async()=>{if(!channel||!generation)throw Error('worker unavailable');await control('status',generation);},
 call:(name,args)=>channel.call(name,args)
});
const id=randomUUID(),password=randomBytes(24).toString('hex');
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
let client;
try{
 await policy.initialize();
 await new Promise((r,j)=>{relay.http.once('error',j);relay.http.listen(0,'127.0.0.1',r);});
 const base='http://127.0.0.1:'+relay.http.address().port;
 const owner=relay.store.getUserByName('fixture').id,token=relay.store.issueDeviceToken(id,owner,'Live guest',process.platform);
 client=new WsClient({relayUrl:base,token,deviceId:id,name:'Live guest',agentVersion:'test',coreVersion:'test',tools:listTools(),filePermissions:policy,concurrency:1,callTool:(name,args)=>policy.dispatch(name,args)});
 client.start();
 for(let i=0;i<200&&!relay.hub.get(id)?.filePermissions;i++)await new Promise(r=>setTimeout(r,50));
 assert.equal(relay.hub.get(id)?.filePermissions,true);
 const post=(p,b,cookie='')=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b),redirect:'manual'});
 const login=await post('/auth/login',{username:'fixture',password,returnTo:'/brc'});
 assert.equal(login.status,302);
 const cookie=login.headers.get('set-cookie').split(';')[0];
 const {csrf}=await (await fetch(base+'/api/session/status',{headers:{cookie}})).json();
 const request=over=>post('/brc/file-permissions',{device_id:id,csrf,kind:'file',action:'list',...over},cookie);
 const read=file=>relay.hub.call(id,'read_files',{path:work,files:[{path:file}]});
 const run=command=>relay.hub.call(id,'run_command',{cwd:work,command,raw:true});
 const allowed=async file=>{const r=await read(file);assert.ok(!r.isError);assert.match(JSON.stringify(r),new RegExp(file+'-fixture'));};
 const denied=async file=>{const r=await read(file);assert.equal(r.isError,true);assert.match(JSON.stringify(r),/EACCES|Permission denied/i);};
 await allowed('one');await allowed('two');
 const previousWorker=channel;
 const before=policy.draftSnapshot().revision;
 const racing=policy.admin({action:'add',kind:'file',path:work+'/two',rights:{read:false,write:true,create:true,delete:true}});
 const rejected=await policy.admin({action:'add',kind:'file',path:work+'/one',rights:{read:false,write:true,create:true,delete:true}});
 assert.ok(rejected.error);
 await assert.rejects(policy.dispatch('read_files',{path:work,files:[{path:'one'}]}));
 const applied=await racing;
 assert.equal(applied.error,undefined);assert.equal(applied.revision,before+1);
 assert.equal(applied.rules.length,1);
 await previousWorker.closed;assert.notEqual(channel,previousWorker);
 await allowed('one');await denied('two');
 assert.equal((await policy.admin({action:'remove',kind:'file',id:applied.rules[0].id})).error,undefined);
 await allowed('two');
 console.log('BRC_SERIALIZED_LIVE_ADMISSION_PASS');
 const old=generation;
 assert.equal((await request({action:'add',path:work+'/one',read:'deny',write:'allow',delete:'allow'})).status,303);
 assert.notEqual(generation,old);
 await denied('one');await allowed('two');
 assert.equal((await run('cat one')).structuredContent.exitCode,1);
 assert.equal((await run('cat two | cat')).structuredContent.exitCode,0);
 const list=await (await request({format:'json'})).json(),rule=list.rules[0];
 assert.equal(rule.status,'draft'); // no production activation claim
 const first=generation;
 assert.equal((await request({action:'update',id:rule.id,read:'allow',write:'deny',delete:'allow'})).status,303);
 assert.notEqual(generation,first);
 await allowed('one');
 assert.notEqual((await run('printf bad > one')).structuredContent.exitCode,0);
 assert.equal(await fs.readFile(work+'/one','utf8'),'one-fixture');
 assert.equal((await request({action:'remove',id:rule.id})).status,303);
 await allowed('one');assert.equal((await run('printf ok > one')).structuredContent.exitCode,0);
 assert.equal(await fs.readFile(work+'/one','utf8'),'ok');
 console.log('BRC_LIVE_WEB_GENERATION_SWITCH_PASS');
 // The relay stays connected throughout; policy changes replace the worker,
 // not the original tool implementation or the remote connection.
 assert.equal(relay.hub.get(id)?.filePermissions,true);
 // Large-folder tests use the trusted controller directly, rather than
 // pretending the current bounded web request can wait for a large compile.
 client.stop();
 const bulk=work+'/bulk';
 const fixture=String.raw`import os,sys
root=sys.argv[1]
os.mkdir(root)
for i in range(100):
 d=os.path.join(root,str(i))
 os.mkdir(d)
 for j in range(1000):
  with open(os.path.join(d,str(j)),'xb'): pass`;
 const start=performance.now();
 await exec('/usr/bin/python3',['-c',fixture,bulk],{timeout:120000,maxBuffer:65536});
 console.log('BRC_BULK_FIXTURE 100000 create_ms='+Math.round(performance.now()-start));
 const io=String.raw`import os,sys,time
root,mode=sys.argv[1:]
start=time.monotonic_ns()
children=[]
for w in range(8):
 p=os.fork()
 if p:
  children.append(p)
  continue
 try:
  for i in range(1000):
   f=os.path.join(root,str((w*13+i)%100),str(i))
   try:
    with open(f,'rb') as h: h.read(1)
    if mode=='deny': os._exit(11)
   except PermissionError:
    if mode!='deny': os._exit(12)
   with open(os.path.join(os.path.dirname(root),'two'),'rb') as h:
    if h.read()!=b'two-fixture': os._exit(13)
  os._exit(0)
 except BaseException:
  os._exit(14)
ok=True
for p in children:
 _,s=os.waitpid(p,0)
 if s!=0: ok=False
print('BRC_BULK_IO',mode,'workers=8 operations=16000 elapsed_ns='+str(time.monotonic_ns()-start),flush=True)
sys.exit(0 if ok else 1)`;
 async function ioTest(mode){
  const r=await policy.dispatch('run_command',{cwd:work,program:'/usr/bin/python3',argv:['-c',io,bulk,mode],timeout_ms:60000});
  assert.equal(r.structuredContent?.exitCode,0,JSON.stringify(r).slice(0,2000));
  const output=r.structuredContent.stdout;
  assert.equal(typeof output,'string');assert.equal(r.structuredContent.outputTruncated,false);
  const line=output.split('\n').find(l=>l.startsWith('BRC_BULK_IO '+mode+' workers=8 operations=16000 elapsed_ns='));
  assert.ok(line,JSON.stringify(r.structuredContent).slice(0,1000));console.log(line);
 }
 await ioTest('allow');
 const initial=await policy.admin({action:'add',kind:'folder',path:bulk,rights:{read:false,write:true,create:true,delete:true}});
 assert.equal(initial.error,undefined);
 assert.ok(policy.lastActivation.inodes>=100000);
 console.log('BRC_BULK_POLICY_FIRST '+JSON.stringify(policy.lastActivation));
 await ioTest('deny');
 const folderRule=initial.rules.find(r=>r.path===bulk);
 const swapped=await policy.admin({action:'update',kind:'folder',id:folderRule.id,rights:{read:false,write:false,create:true,delete:true}});
 assert.equal(swapped.error,undefined);
 assert.ok(policy.lastActivation.inodes>=100000);
 console.log('BRC_BULK_POLICY_REPLACED '+JSON.stringify(policy.lastActivation));
 await ioTest('deny');
 // Over-limit input must be rejected by the compiler, with no partial map
 // publication. Keep the active policy and verify it after the rejection.
 const overflow=String.raw`import os,sys
root=sys.argv[1]
d=os.path.join(root,'overflow')
os.mkdir(d)
for i in range(20001):
 with open(os.path.join(d,str(i)),'xb'): pass`;
 await exec('/usr/bin/python3',['-c',overflow,bulk],{timeout:120000,maxBuffer:65536});
 await assert.rejects(compileDraft(policy.draftSnapshot()),/kernel map capacity exceeded/);
 await control('status',generation);
 await fs.rm(bulk+'/overflow',{recursive:true,force:true});
 console.log('BRC_BULK_CAPACITY_REJECTED_WITH_ACTIVE_POLICY');
 const removed=await policy.admin({action:'remove',kind:'folder',id:folderRule.id});
 assert.equal(removed.error,undefined);
 await ioTest('allow');
 console.log('BRC_BULK_100K_GENERATION_AND_CONCURRENCY_PASS');
}finally{
 client?.stop();setFilePermissions(undefined);
 relay.http.closeAllConnections();await relay.close();await configManager.close();
 await stopWorker();
 if(generation)await control('remove',generation);
 await fs.rmdir(scope);
 await fs.rm('/control/live',{recursive:true,force:true});
 await fs.rm(work,{recursive:true,force:true});
}
