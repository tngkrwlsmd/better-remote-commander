// Runs inside the disposable Linux guest before the worker is released.
// Exercise actual owner policy storage, reload and compilation, not hand-coded map masks.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
process.env.BRC_HOME='/fixture-policy';
process.env.BRC_PLUGINS='none';
const {FilePermissions}=await import('/brc/packages/agent/dist/runtime/file-permissions.js');
const {compileDraft,compileRefresh}=await import('/brc-policy-compiler.mjs');
const rights=over=>({read:true,write:true,create:true,delete:true,...over});
await fs.mkdir('/fixture-policy',{mode:0o700});
await fs.writeFile('/fixture/relocated/absent','temporary',{flag:'wx'});
const {buildRelay}=await import('/brc/packages/relay/dist/app.js');
const {WsClient}=await import('/brc/packages/agent/dist/transport/ws-client.js');
const {callTool,listTools}=await import('/brc/packages/agent/dist/dispatcher.js');
const {configManager}=await import('/brc/packages/agent/dist/core/config-manager.js');
const {setFilePermissions}=await import('/brc/packages/agent/dist/runtime/file-permissions.js');
const rules=[
 ['folder','/fixture/private',{read:false,write:false,create:false,delete:false}],
 ['file','/fixture/individual/keep',{read:false,write:false,delete:false}],
 ['folder','/fixture/backup',{write:false,delete:false}],
 ['folder','/fixture/no-create',{create:false}],
 ['folder','/fixture/readonly',{write:false}],
 ['folder','/fixture/read-blocked',{read:false}],
 ['file','/fixture/relocated/selected',{read:false,write:false,delete:false}],
 ['file','/fixture/relocated/absent',{read:false,write:false,delete:false}],
];
// The real relay and WsClient run only on guest loopback. No external NIC or
// credentials are present. Only authenticated owner requests create rules.
const id=randomUUID();
const password=randomBytes(24).toString('hex');
await configManager.setValue('allowedDirectories',['/fixture']);
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
let client;
async function until(fn){
 for(let i=0;i<200;i++){if(fn())return;await new Promise(r=>setTimeout(r,50));}
 throw Error('Guest relay/agent connection timeout');
}
try{
 await new Promise((resolve,reject)=>{relay.http.once('error',reject);relay.http.listen(0,'127.0.0.1',resolve);});
 const base='http://127.0.0.1:'+relay.http.address().port;
 const owner=relay.store.getUserByName('fixture').id;
 const token=relay.store.issueDeviceToken(id,owner,'Fixture PC',process.platform);
 client=new WsClient({relayUrl:base,token,deviceId:id,name:'Fixture PC',agentVersion:'test',coreVersion:'test',tools:listTools(),callTool});
 client.start();
 await until(()=>relay.hub.get(id)?.filePermissions===true);
 const get=(p,cookie='')=>fetch(base+p,{headers:{cookie},redirect:'manual'});
 const post=(p,b,cookie='')=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b),redirect:'manual'});
 const login=await post('/auth/login',{username:'fixture',password,returnTo:'/brc'});
 assert.equal(login.status,302);
 const cookie=login.headers.get('set-cookie').split(';')[0];
 const {csrf}=await (await get('/api/session/status',cookie)).json();
 assert.ok(csrf);
 const url='/brc/file-permissions';
 const request=(body)=>post(url,{device_id:id,csrf,...body},cookie);
 const browser=await request({action:'browse',kind:'folder',path:'/fixture'});
 assert.equal(browser.status,200);assert.match(await browser.text(),/private/);
 for(const [kind,path,over] of rules){
  const configured=Object.fromEntries(Object.entries(rights(over)).map(([k,v])=>[k,v?'allow':'deny']));
  const add=await request({action:'add',kind,path,...configured});
  assert.equal(add.status,303);
  const list=await request({action:'list',kind,format:'json'});
  assert.equal(list.status,200);
  const r=await list.json();
  assert.equal(r.enforcement,'unavailable');
  assert.ok(r.rules.some(x=>x.path===path&&x.status==='draft'));
 }
 const before=await (await request({action:'list',kind:'folder',format:'json'})).json();
 const target=before.rules.find(x=>x.path==='/fixture/private');assert.ok(target);
 assert.equal((await request({action:'update',kind:'folder',id:target.id,expected_revision:String(before.revision),read:'allow',write:'allow',create:'allow',delete:'allow'})).status,303);
 const changed=await (await request({action:'list',kind:'folder',format:'json'})).json();
 assert.equal(changed.previousRevision,before.revision);
 assert.equal((await request({action:'restore',kind:'folder',expected_revision:String(changed.revision),restore_revision:String(before.revision)})).status,303);
 const restored=await (await request({action:'list',kind:'folder',format:'json'})).json();
 assert.deepEqual(restored.rules.find(x=>x.id===target.id).rights,target.rights);
 console.log('BRC_GUEST_WEB_DRAFT_RESTORED');
 client.stop();
 await until(()=>!relay.hub.get(id));
 const offline=await request({action:'list',kind:'folder',format:'json'});
 assert.equal(offline.status,409);
 console.log('BRC_GUEST_WEB_POLICY_SAVED '+rules.length);
}finally{
 client?.stop();setFilePermissions(undefined);
 relay.http.closeAllConnections();await relay.close();await configManager.close();
}
const loaded=new FilePermissions('/fixture-policy');
const snapshot=loaded.draftSnapshot();
assert.equal(snapshot.rules.length,rules.length);
const compiled=await compileDraft(snapshot);
assert.equal(compiled.names,8);
assert.ok(compiled.inodes>=10);
assert.equal((await compileDraft(snapshot)).text,compiled.text);
const invalid=structuredClone(snapshot);invalid.rules[0].identity='invalid';
await assert.rejects(compileDraft(invalid),/identity changed/);
assert.equal(loaded.enforcement,'unavailable');
await fs.writeFile('/brc-policy.plan',compiled.text,{flag:'wx',mode:0o600});
await fs.unlink('/fixture/relocated/absent');
console.log('BRC_DRAFT_POLICY_COMPILED '+compiled.inodes+' inode rules '+compiled.names+' name reservations');

// Two real persisted snapshots, exercising removal and replacement of rights
// before admission under a new immutable kernel generation.
await fs.mkdir('/generation-policy',{mode:0o700});
const g=new FilePermissions('/generation-policy');
const p1='/fixture/swap/one',p2='/fixture/swap/two';
let r=await g.admin({action:'add',kind:'file',path:p1,rights:rights({read:false})});
assert.equal(r.error,undefined);
const first=r.rules.find(x=>x.path===p1).id;
r=await g.admin({action:'add',kind:'file',path:p2,rights:rights({})});
assert.equal(r.error,undefined);
const second=r.rules.find(x=>x.path===p2).id;
const ga=await compileDraft(new FilePermissions('/generation-policy').draftSnapshot());
await fs.writeFile('/brc-generation-a.plan',ga.text,{flag:'wx',mode:0o600});
assert.equal((await g.admin({action:'update',kind:'file',id:first,rights:rights({})})).error,undefined);
assert.equal((await g.admin({action:'update',kind:'file',id:second,rights:rights({read:false})})).error,undefined);
const gb=await compileDraft(new FilePermissions('/generation-policy').draftSnapshot());
assert.notEqual(ga.text,gb.text);
await fs.writeFile('/brc-generation-b.plan',gb.text,{flag:'wx',mode:0o600});
await fs.writeFile('/brc-generation-invalid.plan',gb.text+'malformed\n',{flag:'wx',mode:0o600});
await fs.writeFile('/brc-generation-duplicate.plan',gb.text+gb.text.split('\n')[0]+'\n',{flag:'wx',mode:0o600});
console.log('BRC_GENERATION_PLANS_COMPILED');

// Same saved draft, trusted namespace update before any worker admission.
await fs.mkdir('/dynamic-policy',{mode:0o700});
const dyn=new FilePermissions('/dynamic-policy');
assert.equal((await dyn.admin({action:'add',kind:'folder',path:'/fixture/dynamic',rights:rights({read:false})})).error,undefined);
const initial=dyn.draftSnapshot(),plan=await compileDraft(initial);
await fs.writeFile('/brc-refresh-a.plan',plan.text,{flag:'wx',mode:0o600});
await fs.writeFile('/fixture/dynamic/new','synthetic-new',{flag:'wx',mode:0o644});
await fs.link('/fixture/dynamic/new','/fixture/public/dynamic-alias');
await fs.rename('/fixture/dynamic/new','/fixture/dynamic/renamed');
const fresh=new FilePermissions('/dynamic-policy').draftSnapshot();
const refreshed=await compileRefresh(fresh,initial,plan);
assert.ok(refreshed.inodes>plan.inodes);
await fs.writeFile('/brc-refresh-b.plan',refreshed.text,{flag:'wx',mode:0o600});
await fs.rename('/fixture/dynamic/old','/fixture/public/dynamic-moved');
await assert.rejects(compileRefresh(fresh,initial,refreshed),/disappeared/);
await fs.rename('/fixture/public/dynamic-moved','/fixture/dynamic/old');
await assert.rejects(compileRefresh({...fresh,revision:fresh.revision+1},initial,plan),/same draft/);
console.log('BRC_QUIESCENT_REFRESH_PLANS_COMPILED');
