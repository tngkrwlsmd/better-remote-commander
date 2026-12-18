import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,createHash} from 'node:crypto';
import {once} from 'node:events';
import {readFileSync} from 'node:fs';
import {WebSocket,WebSocketServer} from 'ws';
import {createArcAuthority} from 'brc-shared/arc-authority';
import {createArcRelay} from './arc-relay.mjs';

const base='https://independent.example.test';
const audience=base+'/arc/mcp';
const hash=s=>createHash('sha256').update(s).digest('hex');
const token=prefix=>prefix+randomBytes(32).toString('base64url');
const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url)));
function database(){
 const db=new DatabaseSync(':memory:');
 db.exec("CREATE TABLE users(id TEXT PRIMARY KEY); CREATE TABLE tokens(token_hash TEXT PRIMARY KEY,kind TEXT,user_id TEXT,client_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER); CREATE TABLE security_client_access(client_id TEXT PRIMARY KEY,mode TEXT,device_ids TEXT); CREATE TABLE security_service_access(client_id TEXT,service TEXT,mode TEXT,device_ids TEXT,PRIMARY KEY(client_id,service)); CREATE TABLE arc_reverse_devices(device_id TEXT PRIMARY KEY,user_id TEXT,name TEXT,enabled INTEGER,token_hash TEXT); CREATE TABLE account_restrictions(user_id TEXT PRIMARY KEY,state TEXT); CREATE TABLE oauth_disabled_clients(client_id TEXT PRIMARY KEY); CREATE TABLE oauth_grants(user_id TEXT,client_id TEXT,resource TEXT,last_used INTEGER); CREATE TABLE api_keys(key_hash TEXT PRIMARY KEY,user_id TEXT,prefix TEXT,service TEXT,revoked INTEGER,expires_at INTEGER,last_used INTEGER);");
 return db;
}
function mint(db,user,client,resource,prefix='brc_at_'){
 const raw=token(prefix);
 db.prepare("INSERT INTO tokens VALUES(?,'access',?,?,?, ?,?,0)").run(hash(raw),user,client,'mcp:tools',resource,Date.now()+60000);
 return raw;
}
test('ARC consumes an isolated authority database without a BRC process or socket', {timeout:30000},async()=>{
 const brc=database(),arc=database();
 let relay,ws,brcClosed=false;
 try{
  brc.exec("INSERT INTO users VALUES('brc-owner')");
  arc.exec("INSERT INTO users VALUES('arc-owner'),('other-owner')");
  const brcToken=mint(brc,'brc-owner','brc-client',base+'/mcp');
  const arcToken=mint(arc,'arc-owner','arc-client',audience,'arc_at_');
  const wrongAudience=mint(arc,'arc-owner','arc-client',base+'/mcp');
  const otherToken=mint(arc,'other-owner','other-client',audience);
  const deviceToken=token('arc_dev_');
  const key=token('arc_ak_');
  arc.prepare("INSERT INTO arc_reverse_devices VALUES('phone','arc-owner','Independent phone',1,?)").run(hash(deviceToken));
  arc.prepare("INSERT INTO api_keys VALUES(?,'arc-owner','fixture','arc',0,NULL,NULL)").run(hash(key));
  arc.prepare("INSERT INTO oauth_grants VALUES('arc-owner','arc-client',?,NULL)").run(audience);
  const authority=createArcAuthority(arc,audience);
  assert.throws(()=>authority({op:'sql',args:['SELECT * FROM users']}));
  const query=async(op,...args)=>authority({op,args});
  relay=createArcRelay({publicBase:base,oauthIssuer:base+'/arc',catalog,WebSocketServer,query});
  relay.server.listen(0,'127.0.0.1');await once(relay.server,'listening');
  const local='http://127.0.0.1:'+relay.server.address().port;
  const request=(t,device='phone')=>fetch(local+'/arc/mcp',{method:'POST',headers:{authorization:'Bearer '+t,'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'android_list_apps',arguments:{device_id:device}}})});
  assert.equal((await fetch(local+'/ready')).status,200);
  ws=new WebSocket(local.replace('http','ws')+'/arc/connect',{headers:{authorization:'Bearer '+deviceToken}});await once(ws,'open');
  let dispatches=0;ws.on('message',raw=>{const m=JSON.parse(raw);dispatches++;ws.send(JSON.stringify({type:'result',id:m.id,result:{content:[{type:'text',text:'arc-only'}]}}));});
  // Stop the BRC data store entirely. ARC, the registered device and its token
  // remain usable; neither BRC's token nor a token for BRC's audience is accepted.
  brc.close();brcClosed=true;
  assert.equal((await request(brcToken)).status,401);
  assert.equal((await request(wrongAudience)).status,401);
  assert.equal((await (await request(otherToken)).json()).result.isError,true);
  assert.equal((await (await request(arcToken)).json()).result.content[0].text,'arc-only');
  assert.equal(dispatches,1);
  assert.ok(arc.prepare("SELECT last_used FROM oauth_grants WHERE client_id='arc-client'").get().last_used>0);
  arc.exec("INSERT INTO security_service_access VALUES('arc-client','brc','full',NULL),('arc-client','arc','read','[]')");
  assert.equal((await (await request(arcToken)).json()).result.isError,true);
  assert.equal(dispatches,1);
  arc.exec("UPDATE security_service_access SET mode='full',device_ids='[\"arc:phone\"]' WHERE service='arc'");
  assert.equal((await (await request(arcToken)).json()).result.content[0].text,'arc-only');
  assert.equal((await (await request(key)).json()).result.content[0].text,'arc-only');
  assert.equal(dispatches,3);
  arc.exec("INSERT INTO oauth_disabled_clients VALUES('arc-client')");
  assert.equal((await request(arcToken)).status,401);
  arc.exec("DELETE FROM oauth_disabled_clients; INSERT INTO account_restrictions VALUES('arc-owner','disabled')");
  assert.equal((await request(arcToken)).status,401);
  assert.equal((await request(key)).status,401);
  arc.exec("DELETE FROM account_restrictions; UPDATE tokens SET revoked=1 WHERE resource LIKE '%/arc/mcp'");
  assert.equal((await request(arcToken)).status,401);
  assert.equal(dispatches,3);
 }finally{
  ws?.terminate();try{await relay?.close();}finally{if(!brcClosed)brc.close();arc.close();}
 }
});
