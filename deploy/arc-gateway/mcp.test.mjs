import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createArcRelay,arcBindAddress,arcOAuthIssuer} from './arc-relay.mjs';
test('ARC bind defaults to loopback and rejects unexpected addresses',()=>{
 assert.equal(arcBindAddress({}),'127.0.0.1');
 assert.equal(arcBindAddress({ARC_RELAY_BIND:'0.0.0.0'}),'0.0.0.0');
 for(const address of ['', '::', 'localhost', '192.0.2.1'])assert.throws(()=>arcBindAddress({ARC_RELAY_BIND:address}));
});
import {createArcAudit} from './audit.mjs';
const base='https://arc.example.test';
const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url),'utf8'));
const listen=s=>new Promise(r=>s.listen(0,'127.0.0.1',()=>r(s.address().port)));
const close=s=>new Promise(r=>{s.close(r);s.closeAllConnections?.();});
test('ARC discovery metadata accepts GET and HEAD without widening MCP access',async()=>{
 const hub={list:()=>[],resolve:()=>null,invoke:async()=>{throw Error('unexpected invocation');},attach:()=>{}};
 const relay=createArcRelay({dbPath:':memory:',publicBase:base,catalog,reverseHub:hub});
 const origin='http://127.0.0.1:'+await listen(relay.server);
 try{
  const expected={resource:base+'/arc/mcp',authorization_servers:[base],scopes_supported:['mcp:tools'],resource_name:'Android Remote Control (ARC)'};
  for(const path of ['/.well-known/oauth-protected-resource/arc/mcp','/arc','/arc/']){
   const get=await fetch(origin+path);
   assert.equal(get.status,200);assert.deepEqual(await get.json(),expected);
   const head=await fetch(origin+path,{method:'HEAD'});
   assert.equal(head.status,200,path);
   for(const header of ['content-type','cache-control'])assert.equal(head.headers.get(header),get.headers.get(header));
   assert.equal(await head.text(),'');
   const post=await fetch(origin+path,{method:'POST'});
   assert.equal(post.status,405);assert.equal(post.headers.get('allow'),'GET, HEAD');
  }
  assert.equal((await fetch(origin+'/health')).status,200);
  assert.equal((await fetch(origin+'/health',{method:'HEAD'})).status,405);
  assert.equal((await fetch(origin+'/arc/mcp')).status,401);
  assert.equal((await fetch(origin+'/.well-known/oauth-protected-resource')).status,404);
 }finally{await relay.close();}
});

test('ARC issuer may be separated without changing its protected resource',async()=>{
 for(const invalid of ['',base+'/',base+'/arc/',base+'/mcp',base+'/arc?next=1','http://arc.example.test/arc','https://other.example.test/arc','https://name@arc.example.test/arc'])
  assert.throws(()=>arcOAuthIssuer(base,invalid));
 assert.equal(arcOAuthIssuer(base),base);
 assert.equal(arcOAuthIssuer(base,base+'/arc'),base+'/arc');
 const hub={list:()=>[],resolve:()=>null,invoke:async()=>{throw Error('unexpected invocation');},attach:()=>{}};
 const relay=createArcRelay({publicBase:base,oauthIssuer:base+'/arc',catalog,reverseHub:hub});
 const origin='http://127.0.0.1:'+await listen(relay.server);
 try{
  const path='/.well-known/oauth-protected-resource/arc/mcp';
  const metadata=await (await fetch(origin+path)).json();
  assert.equal(metadata.resource,base+'/arc/mcp');
  assert.deepEqual(metadata.authorization_servers,[base+'/arc']);
  assert.equal((await fetch(origin+path,{method:'HEAD'})).status,200);
  assert.equal((await fetch(origin+'/arc/mcp')).status,401);
  assert.equal((await fetch(origin+'/.well-known/oauth-protected-resource/mcp')).status,404);
 }finally{await relay.close();}
});

test('single ARC endpoint lists, selects and explicitly routes both devices, while isolating OAuth owners and sessions',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'arc-multiplex-')),dbPath=join(dir,'db.sqlite');
 const db=new DatabaseSync(dbPath);
 db.exec("CREATE TABLE users(id TEXT PRIMARY KEY); INSERT INTO users VALUES('A'),('B'); CREATE TABLE security_client_access(client_id TEXT PRIMARY KEY,mode TEXT,device_ids TEXT);");
 db.exec('CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,client_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER)');
 let i=0,now=Date.now();
 function mint(user,client,resource='/arc/mcp',scopes='mcp:tools',revoked=0){
  const t='brc_at_'+String(++i).padStart(40,'x');
  db.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?,?)').run(createHash('sha256').update(t).digest('hex'),'access',user,client,scopes,base+resource,now+3600000,revoked);return t;
 }
 const orphan=mint('missing','C');
 const a=mint('A','C'),other=mint('A','other'),b=mint('B','C'),old=mint('A','C','/arc-emulator/mcp'),bad=mint('A','C','/arc/mcp','other'),revoked=mint('A','C','/arc/mcp','mcp:tools',1);
 db.close();
 const hits=[],devices={A:[{device_id:'phone',name:'Phone'},{device_id:'emulator',name:'Emulator'}],B:[{device_id:'other-phone',name:'Other'}]};
 const audit=createArcAudit(join(dir,'audit.sqlite'));
 let gate;
 try{
  const hub={list:u=>devices[u]??[],resolve:(u,id)=>{const d=(devices[u]??[]).find(x=>x.device_id===id);return d?{deviceId:d.device_id,userId:u}:null;},invoke:async(b,name,args)=>{hits.push({id:b.deviceId,args});return {content:[{type:'text',text:b.deviceId}]};},attach:()=>{}};
  gate=createArcRelay({dbPath,publicBase:base,catalog,reverseHub:hub,clock:()=>now,audit,mcpOptions:{ttl:60000}}).server;
  const url='http://127.0.0.1:'+await listen(gate)+'/arc/mcp';
  async function rpc(token,method,params={},sid,extra={}){
   const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{}),...(sid?{'mcp-session-id':sid}:{}),...extra},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
   return {status:r.status,sid:r.headers.get('mcp-session-id'),body:await r.json()};
  }
  const call=(token,name,args={},sid)=>rpc(token,'tools/call',{name,arguments:args},sid);
  const value=r=>JSON.parse(r.body.result.content[0].text);
  for(const [token,status] of [[undefined,401],[orphan,401],[old,401],[bad,403],[revoked,401]])assert.equal((await rpc(token,'tools/list')).status,status);
  assert.equal((await rpc(a,'tools/list',{},undefined,{origin:'https://wrong.test'})).status,403);
  const init=await rpc(a,'initialize');assert.equal(init.status,200);assert.ok(init.sid);const sid=init.sid;
  const sid2=(await rpc(a,'initialize')).sid;
  const tools=(await rpc(a,'tools/list',{},sid)).body.result.tools;
  assert.equal(tools.length,55);
  assert.equal(tools.filter(t=>t.name.startsWith('android_')&&t.inputSchema.required.includes('device_id')).length,52);
  assert.deepEqual(value(await call(a,'arc_list_devices',{},sid)).devices,devices.A);
  assert.deepEqual(value(await call(b,'arc_list_devices')).devices,devices.B);
  assert.equal(value(await call(a,'arc_get_current_device',{},sid)).device,null);
  assert.equal(value(await call(a,'arc_select_device',{device_id:'emulator'},sid)).device_id,'emulator');
  assert.equal(value(await call(a,'arc_get_current_device',{},sid)).device.device_id,'emulator');
  assert.equal(value(await call(a,'arc_get_current_device',{},sid2)).device,null);
  for(const token of [b,other])assert.equal((await call(token,'arc_get_current_device',{},sid)).status,404);
  const callAndroid=(id,s)=>call(a,'android_list_apps',{device_id:id,filter:'system'},s);
  assert.equal((await callAndroid('phone',sid)).body.result.content[0].text,'phone');
  assert.equal((await callAndroid('emulator',sid)).body.result.content[0].text,'emulator');
  assert.equal((await call(a,'android_list_apps',{},sid)).body.result.content[0].text,'emulator');
  assert.equal((await call(a,'android_list_apps',{},sid2)).body.result.isError,true);
  assert.equal((await call(a,'android_list_apps',{})).body.result.isError,true);
  assert.equal((await callAndroid('emulator')).body.result.content[0].text,'emulator');
  assert.equal((await callAndroid('phone')).body.result.content[0].text,'phone');
  assert.equal(hits[0].args.device_id,undefined);
  assert.equal(hits[1].id,'emulator');
  const n=hits.length;
  for(const id of ['other-phone','missing','../phone',null])assert.equal((await callAndroid(id,sid)).body.result.isError,true);
  assert.equal((await call(a,'arc_select_device',{device_id:'other-phone'},sid)).body.result.isError,true);
  assert.equal(hits.length,n);
  devices.A=devices.A.filter(x=>x.device_id!=='emulator');
  assert.equal((await callAndroid('emulator',sid)).body.result.isError,true);
  assert.equal((await call(a,'android_list_apps',{},sid)).body.result.isError,true);
  assert.equal(hits.length,n);
  const policyDb=new DatabaseSync(dbPath);
  try{
   policyDb.prepare('INSERT INTO security_client_access VALUES(?,?,?)').run('C','read',JSON.stringify(['arc:phone']));
   const visible=(await rpc(a,'tools/list')).body.result.tools;
   assert.ok(visible.some(t=>t.name==='android_list_apps'));
   assert.ok(!visible.some(t=>t.name==='android_write_file'));
   assert.deepEqual(value(await call(a,'arc_list_devices')).devices,devices.A);
   assert.equal((await call(a,'android_write_file',{device_id:'phone'})).body.result.isError,true);
   assert.equal((await callAndroid('phone')).body.result.content[0].text,'phone');
   assert.equal((await call(b,'arc_list_devices')).body.result.content[0].text.includes('other-phone'),false);
   policyDb.prepare('UPDATE security_client_access SET device_ids=? WHERE client_id=?').run(JSON.stringify(['phone']),'C');
   assert.deepEqual(value(await call(a,'arc_list_devices')).devices,[]);
  }finally{policyDb.close();}
  const del=await fetch(url,{method:'DELETE',headers:{authorization:'Bearer '+a,'mcp-session-id':sid}});
  assert.equal(del.status,204);
  assert.equal((await call(a,'arc_list_devices',{},sid)).status,404);
  now+=60001;assert.equal((await call(a,'arc_list_devices',{},sid2)).status,404);
 }finally{if(gate)await close(gate);audit.close();rmSync(dir,{recursive:true,force:true});}
});

test('ARC maintenance denies new requests, resumes and closes within budget',async()=>{
 let pending=1,draining=false,closed=false;
 const hub={list:()=>[],resolve:()=>null,invoke:async()=>{},attach:()=>{},pendingCount:()=>pending,beginDrain:()=>{draining=true;},resume:()=>{draining=false;},close:()=>{closed=true;pending=0;}};
 const relay=createArcRelay({dbPath:':memory:',publicBase:'https://example.test',catalog,reverseHub:hub});
 const port=await listen(relay.server);const base='http://127.0.0.1:'+port;
 try{
  assert.equal((await relay.prepareDeploy()).ready,false);assert.equal(draining,true);
  assert.equal((await fetch(base+'/health')).status,200);
  assert.equal((await fetch(base+'/ready')).status,503);
  assert.equal((await fetch(base+'/arc/mcp')).status,503);
  relay.resume();assert.equal((await fetch(base+'/ready')).status,200);
  const start=Date.now();await relay.close();assert.ok(Date.now()-start<9000);assert.equal(closed,true);
 }finally{await relay.close();}
});

test('ARC session capacity reclaims only the same OAuth client idle LRU and protects pending requests',async()=>{
 const {createArcMcp}=await import('./mcp.mjs');
 const {createServer}=await import('node:http');
 let now=0,release,entered,blocked;
 const waiting=new Promise(r=>{entered=r;});
 const gate=new Promise(r=>{release=r;});
 const auths={a:{userId:'A',clientId:'C'},a2:{userId:'A',clientId:'D'},b:{userId:'B',clientId:'C'},a3:{userId:'A',clientId:'E'},c:{userId:'Z',clientId:'C'}};
 const mcp=createArcMcp({catalog,listDevices:async()=>[{device_id:'phone',name:'Phone'}],
  resolveDevice:async(u,id)=>{if(blocked){blocked=false;entered();await gate;}return {deviceId:id,userId:u};},
  verify:async(_audience,token)=>auths[token]?{status:200,...auths[token]}:{status:401,error:'invalid_token'},
  invoke:async()=>({content:[{type:'text',text:'ok'}]}),clock:()=>now,perUser:64,maxSessions:65});
 const server=createServer((req,res)=>void mcp(req,res,{audience:base+'/arc/mcp',metadata:base+'/meta'}));
 const url='http://127.0.0.1:'+await listen(server)+'/arc/mcp';
 async function rpc(token,method,params={},sid){
  const r=await fetch(url,{method:'POST',headers:{authorization:token,'content-type':'application/json',...(sid?{'mcp-session-id':sid}:{})},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  return {status:r.status,sid:r.headers.get('mcp-session-id'),body:await r.json()};
 }
 const init=async token=>{now++;const r=await rpc(token,'initialize');assert.equal(r.status,200);assert.ok(r.sid);return r.sid;};
 const ping=(token,sid)=>rpc(token,'ping',{},sid);
 try{
  const b=await init('b');let other=await init('a2');const active=await init('a'),old=await init('a');
  for(let i=0;i<61;i++)await init('a');
  assert.equal((await rpc('a3','initialize')).status,503);
  assert.equal((await rpc('c','initialize')).status,503);
  const renewed=await rpc('a2','initialize');assert.equal(renewed.status,200); // its own idle session is eligible
  assert.equal((await ping('a2',other)).status,404);other=renewed.sid;
  assert.equal((await rpc('b','initialize')).status,200); // global cap: reclaim only B's own session
  assert.equal((await ping('b',b)).status,404);
  blocked=true;
  const pending=rpc('a','tools/call',{name:'android_list_apps',arguments:{device_id:'phone'}},active);
  await waiting;
  for(let i=0;i<160;i++){const sid=await init('a');assert.equal((await rpc('a','tools/list',{},sid)).status,200);}
  assert.equal((await ping('a',old)).status,404);
  assert.equal((await ping('a2',other)).status,200);
  assert.equal((await ping('a',other)).status,404);
  assert.equal((await fetch(url,{method:'DELETE',headers:{authorization:'a','mcp-session-id':active}})).status,409);
  release();
  assert.equal((await pending).body.result.content[0].text,'ok');
  assert.equal((await ping('a',active)).status,200);
  assert.equal((await fetch(url,{method:'DELETE',headers:{authorization:'a','mcp-session-id':active}})).status,204);
  assert.equal((await ping('a',active)).status,404);
  now+=3600001;
  assert.equal((await ping('a2',other)).status,404);
 }finally{release();await close(server);}
});
