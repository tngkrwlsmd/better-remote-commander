import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import http from 'node:http';
import {createRegistryResolver} from './resolver.mjs';
import {createGateway} from './gateway.mjs';
import {createEmulatorGateway} from './emulator-gateway.mjs';
const base='https://example.test';
test('registry maps owners, refuses unknown, duplicate routes and non-tailnet IPs',()=>{
 const dir=mkdtempSync(join(tmpdir(),'registry-'));
 try {
  const a={userId:'A',host:'100.64.0.1',port:8080,tokenFile:'a.token'};
  const b={userId:'B',host:'100.64.0.2',port:8080,tokenFile:'b.token'};
  writeFileSync(join(dir,'a.token'),'test-a'); writeFileSync(join(dir,'b.token'),'test-b');
  const write=x=>writeFileSync(join(dir,'routes.json'),JSON.stringify(x));
  const resolve=createRegistryResolver(dir);
  write([a,b]); assert.deepEqual(resolve('A'),{host:a.host,port:a.port,token:'test-a'});
  assert.deepEqual(resolve('B'),{host:b.host,port:b.port,token:'test-b'});
  assert.equal(resolve('C'),null);
  for(const bad of [[a,{...b,host:a.host}],[a,{...b,userId:'A'}],[a,{...b,tokenFile:a.tokenFile}],[{...a,host:'127.0.0.1'}],[{...a,tokenFile:'../x.token'}]]) {
   write(bad); assert.throws(()=>resolve('A'));
  }
  write([{...a,tokenFile:'missing.token'}]);assert.throws(()=>resolve('A'));
 } finally {rmSync(dir,{recursive:true,force:true})}
});
const listen=s=>new Promise(r=>s.listen(0,'127.0.0.1',()=>r(s.address().port)));
const close=s=>new Promise(r=>s.close(r));
for(const [kind,create] of [['arc',createGateway],['arc-emulator',createEmulatorGateway]]) test(kind+' isolates two real OAuth identities and rejects unknown owner',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'route-test-')); const dbPath=join(dir,'db.sqlite');
 const db=new DatabaseSync(dbPath);db.exec('CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER)');
 const mint=(user,resource=base+'/'+kind+'/mcp')=>{const token='brc_at_'+createHash('sha256').update(user+resource).digest('hex');db.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?)').run(createHash('sha256').update(token).digest('hex'),'access',user,'mcp:tools',resource,Date.now()+60000,0);return token};
 const a=mint('A'),b=mint('B'),c=mint('C'),wrong=mint('A',base+'/mcp');db.close();
 const hits={A:0,B:0},routes={};const servers=[];
 try {
  for(const owner of ['A','B']){
   const server=http.createServer((req,res)=>{hits[owner]++;assert.equal(req.headers.authorization,'Bearer fixture-'+owner);res.end(owner)});
   servers.push(server);routes[owner]={host:'127.0.0.1',port:await listen(server),token:'fixture-'+owner};
  }
  const gateway=create({dbPath,publicBase:base,resolveBackend:owner=>routes[owner]??null});servers.push(gateway);
  const url='http://127.0.0.1:'+await listen(gateway)+'/mcp';
  for(const [token,expected] of [[a,'A'],[b,'B']]){
   const r=await fetch(url,{headers:{Authorization:'Bearer '+token,'x-user-id':'other'}});assert.equal(r.status,200);assert.equal(await r.text(),expected);
  }
  for(const [token,status] of [[c,403],[wrong,401]]){const r=await fetch(url,{headers:{Authorization:'Bearer '+token}});assert.equal(r.status,status);await r.text();}
  assert.deepEqual(hits,{A:1,B:1});
 } finally { await Promise.all(servers.map(close));rmSync(dir,{recursive:true,force:true})}
});
