// GitHub-hosted synthetic fixture only. Real web policy -> immutable kernel plan.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {randomBytes,randomUUID} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
const root=await fs.realpath(process.argv[2]);
assert.equal(process.env.GITHUB_ACTIONS,'true');
assert.equal(process.platform,'win32');
assert.match(path.basename(root),/^brc-kernel-fixture-[a-f0-9]{12}$/);
process.env.BRC_HOME=path.join(root,'owner-policy');
process.env.BRC_PLUGINS='none';
const load=p=>import(pathToFileURL(path.join(process.env.GITHUB_WORKSPACE,p)).href);
const {FilePermissions,setFilePermissions}=await load('packages/agent/dist/runtime/file-permissions.js');
const {buildRelay}=await load('packages/relay/dist/app.js');
const {WsClient}=await load('packages/agent/dist/transport/ws-client.js');
const {callTool,listTools}=await load('packages/agent/dist/dispatcher.js');
const {configManager}=await load('packages/agent/dist/core/config-manager.js');
const password=randomBytes(24).toString('hex'),id=randomUUID();
await configManager.setValue('allowedDirectories',[root]);
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
const rules=[['folder','private',15],['file','individual/keep.txt',11],['folder','readonly',2],['folder','no-create',4],['folder','backup',10],['folder','read-denied',1]];
let client;
async function until(fn){for(let i=0;i<200;i++){if(fn())return;await new Promise(r=>setTimeout(r,50));}throw Error('Connection timeout');}
try{
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+relay.http.address().port,owner=relay.store.getUserByName('fixture').id;
 client=new WsClient({relayUrl:base,token:relay.store.issueDeviceToken(id,owner,'Fixture PC',process.platform),deviceId:id,name:'Fixture PC',agentVersion:'test',coreVersion:'test',tools:listTools(),callTool});
 client.start();await until(()=>relay.hub.get(id)?.filePermissions===true);
 const post=(p,b,cookie='')=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b),redirect:'manual'});
 const login=await post('/auth/login',{username:'fixture',password,returnTo:'/brc'});
 assert.equal(login.status,302);
 const cookie=login.headers.get('set-cookie').split(';')[0];
 const {csrf}=await(await fetch(base+'/api/session/status',{headers:{cookie}})).json();
 assert.ok(csrf);
 for(const [kind,relative,mask] of rules){
  const rights=Object.fromEntries(['read','write','create','delete'].map((k,i)=>[k,mask&(1<<i)?'deny':'allow']));
  const res=await post('/brc/file-permissions',{device_id:id,csrf,action:'add',kind,path:path.join(root,relative),...rights},cookie);
  assert.equal(res.status,303);
 }
 client.stop();await until(()=>!relay.hub.get(id));
 const snapshot=new FilePermissions(process.env.BRC_HOME).draftSnapshot();
 assert.equal(snapshot.rules.length,rules.length);
 const buf=Buffer.alloc(4+528*snapshot.rules.length);buf.writeUInt32LE(snapshot.rules.length);
 const objects=new Map();
 for(const [i,r] of snapshot.rules.entries()){
  const real=await fs.realpath(r.path),st=await fs.stat(real,{bigint:true});
  assert.equal(real,r.path);assert.equal(st.dev+':'+st.ino+':'+st.birthtimeNs,r.identity);
  const rel=path.relative(root,real);
  assert.ok(rel&&!path.isAbsolute(rel)&&!rel.split(path.sep).includes('..'));
  assert.match(rel,/^[A-Za-z0-9_.\\-]+$/);
  const mask=['read','write','create','delete'].reduce((m,k,n)=>m|(r.rights[k]?0:1<<n),0);
  const encoded=Buffer.from('\\'+rel,'utf16le');assert.ok(mask&&encoded.length<520);
  const offset=4+528*i;
  buf.writeUInt32LE(mask,offset);buf.writeUInt32LE(r.kind==='folder'?1:0,offset+4);encoded.copy(buf,offset+8);
  const stack=[real];
  while(stack.length){
   const p=stack.pop(),entry=await fs.lstat(p);
   assert.ok(!entry.isSymbolicLink()&&(entry.isDirectory()||entry.isFile()));
   const key=execFileSync(process.argv[4],['--id',p],{encoding:'utf8',timeout:5000}).trim();
   assert.match(key,/^[a-f0-9]{16} [a-f0-9]{32}$/);
   const bits=entry.isDirectory()?mask:mask&11;
   if(bits)objects.set(key,(objects.get(key)||0)|bits);
   assert.ok(objects.size<=512);
   if(entry.isDirectory())for(const name of await fs.readdir(p))stack.push(path.join(p,name));
  }
 }
 const identity=Buffer.alloc(4+32*objects.size);identity.writeUInt32LE(objects.size);
 let index=0;
 for(const [key,mask] of objects){
  const [volume,id]=key.split(' '),offset=4+32*index++;
  identity.writeBigUInt64LE(BigInt('0x'+volume),offset);Buffer.from(id,'hex').copy(identity,offset+8);
  identity.writeUInt32LE(mask,offset+24);
 }
 await fs.writeFile(process.argv[5],identity,{flag:'wx'});
 await fs.writeFile(process.argv[3],buf,{flag:'wx'});
 console.log('BRC_WINDOWS_OBJECT_RULES_COMPILED '+objects.size);
 console.log('BRC_WINDOWS_WEB_POLICY_SAVED '+snapshot.rules.length);
}finally{client?.stop();setFilePermissions(undefined);relay.http.closeAllConnections();await relay.close();await configManager.close();}
