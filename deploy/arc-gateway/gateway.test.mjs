import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import {checkToken,createGateway} from './gateway.mjs';
const base='https://relay.example.invalid';
const audience=base+'/arc/mcp';
const owner='test-owner';
const tmp=mkdtempSync(join(tmpdir(),'arc-test-'));
const dbPath=join(tmp,'db.sqlite');
const d=new DatabaseSync(dbPath);
d.exec('CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER)');
const mint=(n,kind='access',user=owner,scope='mcp:tools',resource=audience,expires=Date.now()+60000,revoked=0)=>{
 const token='brc_at_'+String(n).padStart(40,'x');
 d.prepare('INSERT INTO tokens VALUES(?,?,?,?,?,?,?)').run(createHash('sha256').update(token).digest('hex'),kind,user,scope,resource,expires,revoked);
 return token;
};
const good=mint(1);
const cases=[[good,200],[mint(2,'refresh'),401],[mint(3,'access','other'),403],[mint(4,'access',owner,'other'),403],[mint(5,'access',owner,'mcp:tools',base+'/mcp'),401],[mint(6,'access',owner,'mcp:tools',audience,Date.now()-10),401],[mint(7,'access',owner,'mcp:tools',audience,Date.now()+60000,1),401],[mint(8,'access',owner,'mcp:tools',base+'/arc-emulator/mcp'),401],['forged',401]];
d.close();
test('owner, scope, audience, expiry, revocation, access-kind gates',()=>{
 for(const [token,status] of cases)assert.equal(checkToken(dbPath,owner,audience,'Bearer '+token).status,status);
 assert.equal(checkToken(dbPath,owner,audience,undefined).status,401);
});
const listen=async server=>await new Promise(resolve=>server.listen(0,'127.0.0.1',()=>resolve(server.address().port)));
test('proxy replaces token; denies bad auth; preserves MCP session and SSE',async()=>{
 let count=0; const upstream=http.createServer((req,res)=>{
  count++; assert.equal(req.headers.authorization,'Bearer INTERNAL_TEST_SECRET'); assert.equal(req.url,'/mcp'); assert.equal(req.headers['mcp-session-id'],'session-a');
  res.writeHead(200,{'Content-Type':'text/event-stream','Mcp-Session-Id':'session-a'});res.end('data: {"jsonrpc":"2.0","id":1,"result":{}}\n\n');
 });
 const upstreamPort=await listen(upstream);
 const gateway=createGateway({dbPath,ownerId:owner,arcToken:'INTERNAL_TEST_SECRET',publicBase:base,upstreamPort}); const port=await listen(gateway);
 const url='http://127.0.0.1:'+port;
 try {
  let r=await fetch(url+'/metadata'); assert.equal((await r.json()).resource,audience);
  for(const [token,status] of cases.slice(1)) { r=await fetch(url+'/mcp',{headers:{Authorization:'Bearer '+token}});assert.equal(r.status,status);await r.text(); }
  assert.equal(count,0);
  r=await fetch(url+'/mcp',{method:'POST',headers:{Authorization:'Bearer '+good,'Mcp-Session-Id':'session-a','Content-Type':'application/json'},body:'{}'});
  assert.equal(r.status,200);assert.equal(r.headers.get('mcp-session-id'),'session-a');assert.match(await r.text(),/data:/);assert.equal(count,1);
 } finally { gateway.close();upstream.close(); }
});
test.after(()=>rmSync(tmp,{recursive:true,force:true}));
