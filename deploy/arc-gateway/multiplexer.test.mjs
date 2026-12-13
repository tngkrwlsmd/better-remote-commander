import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createArcMultiplexer,invokeAndroid} from './multiplexer.mjs';
import {createUnifiedGateway,verifyToken} from './unified-gateway.mjs';
const base='https://arc.example.test';
const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url),'utf8'));
const listen=s=>new Promise(r=>s.listen(0,'127.0.0.1',()=>r(s.address().port)));
const close=s=>new Promise(r=>{s.close(r);s.closeAllConnections?.();});
test('single ARC endpoint lists, selects and explicitly routes both devices, while isolating OAuth owners and sessions',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'arc-multiplex-')),dbPath=join(dir,'db.sqlite');
 const db=new DatabaseSync(dbPath);
 db.exec('CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,client_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER)');
 let i=0,now=Date.now();
 function mint(user,client,resource='/arc/mcp',scopes='mcp:tools',revoked=0){
  const t='brc_at_'+String(++i).padStart(40,'x');
  db.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?,?)').run(createHash('sha256').update(t).digest('hex'),'access',user,client,scopes,base+resource,now+3600000,revoked);return t;
 }
 const a=mint('A','C'),other=mint('A','other'),b=mint('B','C'),old=mint('A','C','/arc-emulator/mcp'),bad=mint('A','C','/arc/mcp','other'),revoked=mint('A','C','/arc/mcp','mcp:tools',1);
 db.close();
 const hits=[],devices={A:[{device_id:'phone',name:'Phone'},{device_id:'emulator',name:'Emulator'}],B:[{device_id:'other-phone',name:'Other'}]};
 const upstreams=[];const ports={};let gate;
 try{
  for(const id of ['phone','emulator','other-phone']){
   const srv=http.createServer(async(req,res)=>{
    let body='';for await(const chunk of req)body+=chunk;
    const m=JSON.parse(body);
    hits.push({id,args:m.params.arguments,auth:req.headers.authorization});
    const out={jsonrpc:'2.0',id:m.id,result:{content:[{type:'text',text:id}]}};
    if(id==='emulator'){res.writeHead(200,{'content-type':'text/event-stream'});res.end('event: message\ndata: '+JSON.stringify(out)+'\n\n');}
    else{res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(out));}
   });
   upstreams.push(srv);ports[id]=await listen(srv);
  }
  const listDevices=u=>devices[u]??[];
  const resolveBackend=(u,path,id)=>{const d=listDevices(u).find(x=>x.device_id===(id??listDevices(u)[0]?.device_id));return d?{deviceId:d.device_id,host:'127.0.0.1',port:ports[d.device_id],token:'fixture-'+d.device_id}:null;};
  const multiplex=createArcMultiplexer({catalog,listDevices,resolveBackend,verify:(audience,auth,t)=>verifyToken(dbPath,audience,auth,t),clock:()=>now,ttl:60000});
  gate=createUnifiedGateway({dbPath,publicBase:base,resolveBackend,multiplex});
  const url='http://127.0.0.1:'+await listen(gate)+'/arc/mcp';
  async function rpc(token,method,params={},sid,extra={}){
   const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{}),...(sid?{'mcp-session-id':sid}:{}),...extra},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
   return {status:r.status,sid:r.headers.get('mcp-session-id'),body:await r.json()};
  }
  const call=(token,name,args={},sid)=>rpc(token,'tools/call',{name,arguments:args},sid);
  const value=r=>JSON.parse(r.body.result.content[0].text);
  for(const [token,status] of [[undefined,401],[old,401],[bad,403],[revoked,401]])assert.equal((await rpc(token,'tools/list')).status,status);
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
  assert.equal((await call(a,'android_list_apps',{})).body.result.content[0].text,'phone');
  assert.equal((await callAndroid('emulator')).body.result.content[0].text,'emulator');
  assert.equal((await callAndroid('phone')).body.result.content[0].text,'phone');
  assert.equal(hits[0].args.device_id,undefined);
  assert.equal(hits[1].auth,'Bearer fixture-emulator');
  const n=hits.length;
  for(const id of ['other-phone','missing','../phone',null])assert.equal((await callAndroid(id,sid)).body.result.isError,true);
  assert.equal((await call(a,'arc_select_device',{device_id:'other-phone'},sid)).body.result.isError,true);
  assert.equal(hits.length,n);
  devices.A=devices.A.filter(x=>x.device_id!=='emulator');
  assert.equal((await callAndroid('emulator',sid)).body.result.isError,true);
  assert.equal((await call(a,'android_list_apps',{},sid)).body.result.isError,true);
  assert.equal(hits.length,n);
  const del=await fetch(url,{method:'DELETE',headers:{authorization:'Bearer '+a,'mcp-session-id':sid}});
  assert.equal(del.status,204);
  assert.equal((await call(a,'arc_list_devices',{},sid)).status,404);
  now+=60001;assert.equal((await call(a,'arc_list_devices',{},sid2)).status,404);
 }finally{if(gate)await close(gate);await Promise.all(upstreams.map(close));rmSync(dir,{recursive:true,force:true});}
});
