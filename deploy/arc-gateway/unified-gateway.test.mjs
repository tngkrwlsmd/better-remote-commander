import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {createUnifiedGateway} from './unified-gateway.mjs';
const base='https://example.test';
const listen=s=>new Promise(r=>s.listen(0,'127.0.0.1',()=>r(s.address().port)));
const close=s=>new Promise(r=>{s.close(r);s.closeAllConnections?.();});
test('unified gateway isolates OAuth audiences, verified identities, client IDs, routes and opaque sessions',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'unified-arc-test-'));
 const dbPath=join(dir,'db.sqlite');
 const db=new DatabaseSync(dbPath);
 db.exec('CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,client_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER)');
 let serial=0, now=Date.now();
 function mint(user,client,kind,scope='mcp:tools',revoked=0,expires=now+3600000,tokenKind='access'){
  const token='brc_at_'+String(++serial).padStart(40,'x');
  db.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?,?)').run(createHash('sha256').update(token).digest('hex'),tokenKind,user,client,scope,base+'/'+kind+'/mcp',expires,revoked);
  return token;
 }
 const a=mint('A','client1','arc'), aNew=mint('A','client1','arc'), a2=mint('A','client2','arc'), b=mint('B','client1','arc'), e=mint('A','client1','arc-emulator'), eb=mint('B','client1','arc-emulator'), unknown=mint('C','client1','arc'), wrong=mint('A','client1','mcp'), badScope=mint('A','client1','arc','other'), revoked=mint('A','client1','arc','mcp:tools',1), expired=mint('A','client1','arc','mcp:tools',0,now-1), refresh=mint('A','client1','arc','mcp:tools',0,now+3600000,'refresh');
 db.close();
 const routes={phone:{},emulator:{}}, hits=[], servers=[];
 let extra;
 let gate;
 try {
  for(const kind of ['phone','emulator'])for(const user of ['A','B']){
   let backend=http.createServer((req,res)=>{
    hits.push({kind,user,method:req.method,url:req.url,session:req.headers['mcp-session-id'],auth:req.headers.authorization,last:req.headers['last-event-id'],version:req.headers['mcp-protocol-version']});
    req.resume();
    const headers={'content-type':'text/event-stream'};
    if(req.method==='DELETE'){res.writeHead(204);res.end();return;}
    if(req.method==='POST')headers['mcp-session-id']='same-upstream-id';
    res.writeHead(200,headers);res.end('data: {"jsonrpc":"2.0","result":{}}\n\n');
   });
   servers.push(backend);
   routes[kind][user]={deviceId:kind+'-'+user,host:'127.0.0.1',port:await listen(backend),token:'fixture-'+kind+'-'+user};
  }
  extra={...routes.phone.B,deviceId:'extra-A',token:'fixture-extra-A'};
  gate=createUnifiedGateway({dbPath,publicBase:base,clock:()=>now,sessionTtlMs:60000,maxSessions:8,perUserSessions:4,resolveBackend:(u,path,id)=>{const kind=path==='/arc/mcp'?'phone':'emulator';const backend=routes[kind][u];if(kind==='phone'&&u==='A'&&id===extra.deviceId)return extra;return !id||id===backend?.deviceId?backend:null;}});
  const url='http://127.0.0.1:'+await listen(gate);
  async function request(path,token,method='GET',session,extra={}){
   const headers={...(token?{authorization:'Bearer '+token}:{}),...(session?{'mcp-session-id':session}:{}),...extra};
   return fetch(url+path,{method,headers,...(method==='POST'?{body:JSON.stringify({jsonrpc:'2.0',id:1,method:session?'tools/list':'initialize'}),headers:{...headers,'content-type':'application/json'}}:{})});
  }
  for(const [path,kind] of [['/metadata/phone','arc'],['/metadata/emulator','arc-emulator'],['/.well-known/oauth-protected-resource/arc/mcp','arc'],['/.well-known/oauth-protected-resource/arc-emulator/mcp','arc-emulator']]){
   const r=await request(path);assert.equal(r.status,200);assert.equal((await r.json()).resource,base+'/'+kind+'/mcp');
  }
  assert.equal(gate.maxConnections,128);
  for(const [path,token,status] of [['/mcp',a,404],['/arc/mcp',undefined,401],['/arc/mcp',e,401],['/arc-emulator/mcp',a,401],['/arc/mcp',unknown,403],['/arc/mcp',wrong,401],['/arc/mcp',badScope,403],['/arc/mcp',revoked,401],['/arc/mcp',expired,401],['/arc/mcp',refresh,401]]){
   const r=await request(path,token);assert.equal(r.status,status);await r.text();
  }
  for(const [method,extra,status] of [['PUT',{},405],['GET',{origin:'https://untrusted.example'},403]]){
   const denied=await request('/arc/mcp',a,method,undefined,extra);assert.equal(denied.status,status);await denied.text();
  }
  routes.phone.C={...routes.phone.A,deviceId:'phone-C',token:''};
  let unavailable=await request('/arc/mcp',unknown);assert.equal(unavailable.status,503);await unavailable.text();
  Object.defineProperty(routes.phone,'C',{get(){throw new Error('fixture missing credential')},configurable:true});
  unavailable=await request('/arc/mcp',unknown);assert.equal(unavailable.status,503);await unavailable.text();
  delete routes.phone.C;
  assert.equal(hits.length,0);
  let r=await request('/arc/mcp?probe=1',a,'POST');assert.equal(r.status,200);let id=r.headers.get('mcp-session-id');assert.ok(id);assert.notEqual(id,'same-upstream-id');assert.match(await r.text(),/data:/);
  assert.deepEqual(hits.at(-1),{kind:'phone',user:'A',method:'POST',url:'/mcp?probe=1',auth:'Bearer fixture-phone-A',session:undefined,last:undefined,version:undefined});
  let before=hits.length;
  for(const [path,token,status] of [['/arc/mcp?device_id=phone-B',a,403],['/arc/mcp?device_id=emulator-A',a,403],['/arc/mcp?device_id=phone-A&device_id=phone-B',a,400],['/arc/mcp?device_id=phone-B',a,404]]){
   const r=await request(path,token,'GET',status===404?id:undefined);assert.equal(r.status,status);await r.text();
  }
  assert.equal(hits.length,before);
  for(const [path,token,sess] of [['/arc/mcp',b,id],['/arc/mcp',a2,id],['/arc-emulator/mcp',e,id],['/arc/mcp',a,'same-upstream-id']]){
   r=await request(path,token,'GET',sess);assert.equal(r.status,404);await r.text();
  }
  assert.equal(hits.length,before);
  r=await request('/arc/mcp?device_id=phone-A',aNew,'GET',id,{'last-event-id':'event-1','mcp-protocol-version':'2025-03-26'});assert.equal(r.status,200);await r.text();
  assert.equal(hits.at(-1).url,'/mcp');assert.equal(hits.at(-1).session,'same-upstream-id');assert.equal(hits.at(-1).last,'event-1');assert.equal(hits.at(-1).version,'2025-03-26');
  for(const [path,token,kind,user] of [['/arc/mcp',b,'phone','B'],['/arc-emulator/mcp',e,'emulator','A'],['/arc-emulator/mcp',eb,'emulator','B']]){
   r=await request(path,token,'POST');assert.equal(r.status,200);assert.notEqual(r.headers.get('mcp-session-id'),id);await r.text();assert.equal(hits.at(-1).kind,kind);assert.equal(hits.at(-1).user,user);
  }
  r=await request('/arc/mcp',a,'DELETE',id);assert.equal(r.status,204);assert.equal(hits.at(-1).session,'same-upstream-id');
  const count=hits.length;r=await request('/arc/mcp',a,'GET',id);assert.equal(r.status,404);await r.text();assert.equal(hits.length,count);
  r=await request('/arc/mcp',a,'POST');id=r.headers.get('mcp-session-id');await r.text();
  now+=60001;r=await request('/arc/mcp',a,'GET',id);assert.equal(r.status,404);await r.text();
  r=await request('/arc/mcp',a,'POST');id=r.headers.get('mcp-session-id');await r.text();
  routes.phone.A={...routes.phone.A,token:'rotated'};r=await request('/arc/mcp',a,'GET',id);assert.equal(r.status,404);await r.text();
  // The old session consumes one slot until it expires; new sessions are bounded.
  for(let i=0;i<3;i++){r=await request('/arc/mcp',a,'POST');assert.equal(r.status,200);assert.ok(r.headers.get('mcp-session-id'));await r.text();}
  r=await request('/arc/mcp',a,'POST');assert.equal(r.status,503);assert.equal((await r.json()).error,'session_capacity_exceeded');
  r=await request('/arc/mcp',b,'POST');assert.equal(r.status,200);await r.text();
  now+=60001;
  r=await request('/arc/mcp?device_id=extra-A&probe=2',a,'POST');assert.equal(r.status,200);const extraId=r.headers.get('mcp-session-id');await r.text();
  assert.equal(hits.at(-1).auth,'Bearer fixture-extra-A');assert.equal(hits.at(-1).url,'/mcp?probe=2');
  r=await request('/arc/mcp',a,'GET',extraId);assert.equal(r.status,200);await r.text();assert.equal(hits.at(-1).auth,'Bearer fixture-extra-A');
  r=await request('/arc/mcp?device_id=phone-A',a,'GET',extraId);assert.equal(r.status,404);await r.text();
 }finally{if(gate)await close(gate);await Promise.all(servers.map(close));rmSync(dir,{recursive:true,force:true});}
});
