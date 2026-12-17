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
const {FilePermissions,setFilePermissions}=await import('/brc/packages/agent/dist/runtime/file-permissions.js');
const {AgentError}=await import('/brc/packages/agent/dist/runtime/errors.js');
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
const control=(op,...a)=>exec('/brc-controller',[op,pins,state,scope,...a],{timeout:20000,maxBuffer:65536});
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
   const timer=setTimeout(()=>{pending.delete(id);reject(Error('worker response timeout'));},25000);
   pending.set(id,{resolve,reject,timer});child.stdin.write(line);
  });
 }};
}
async function stopWorker(){
 if(!channel)return;
 await control('drain');channel.child.stdin.end();await channel.closed;channel=null;
}
async function activate(snapshot){
 await stopWorker();
 const plan=await compileDraft(snapshot),id=newGeneration(),file=state+'/candidate';
 await fs.writeFile(file,plan.text,{flag:'wx',mode:0o600});
 try{await control('apply',id,file);generation=id;}
 finally{await fs.unlink(file);}
 await control('status',id);
 channel=startWorker(id);await channel.ready;
}
class ManagedFixturePolicy extends FilePermissions{
 ready=false;
 async initialize(){await activate(this.draftSnapshot());this.ready=true;}
 assertWorkAvailable(){
  super.assertWorkAvailable();
  if(!this.ready||!channel)throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Protected worker not available');
 }
 async admin(req){
  const mutation=!['list','browse'].includes(req.action);
  if(!mutation)return super.admin(req);
  const before=this.ready;
  this.ready=false;
  const reply=await super.admin(req);
  if(reply.error){this.ready=before;return reply;}
  try{await activate(this.draftSnapshot());this.ready=true;return reply;}
  catch(e){console.error('guest policy activation failed',e);return {error:'Policy saved but kernel activation failed'};}
 }
}
const policy=new ManagedFixturePolicy('/control/live/owner-policy');
const id=randomUUID(),password=randomBytes(24).toString('hex');
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
let client;
try{
 await policy.initialize();
 await new Promise((r,j)=>{relay.http.once('error',j);relay.http.listen(0,'127.0.0.1',r);});
 const base='http://127.0.0.1:'+relay.http.address().port;
 const owner=relay.store.getUserByName('fixture').id,token=relay.store.issueDeviceToken(id,owner,'Live guest',process.platform);
 client=new WsClient({relayUrl:base,token,deviceId:id,name:'Live guest',agentVersion:'test',coreVersion:'test',tools:listTools(),filePermissions:policy,concurrency:1,callTool:async(name,args)=>{
  policy.assertWorkAvailable();
  await control('status',generation);
  return channel.call(name,args);
 }});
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
}finally{
 client?.stop();setFilePermissions(undefined);
 relay.http.closeAllConnections();await relay.close();await configManager.close();
 await stopWorker();
 if(generation)await control('remove',generation);
 await fs.rmdir(scope);
 await fs.rm('/control/live',{recursive:true,force:true});
 await fs.rm(work,{recursive:true,force:true});
}
