import {test} from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {randomBytes} from 'node:crypto';
import {buildRelay} from '../dist/app.js';
import {privacyCards} from '../dist/pages/privacy.js';
import {BRC_PROTOCOL_VERSION} from 'brc-shared';

class Socket extends EventEmitter{
 readyState=1;OPEN=1;sent=[];
 send(data){const m=JSON.parse(data);this.sent.push(m);if(m.type==='file_permission_admin')queueMicrotask(()=>this.frame({type:'file_permission_result',id:m.id,reply:this.answer(m.request)}));}
 frame(m){this.emit('message',Buffer.from(JSON.stringify(m)));}
 close(){if(this.readyState===3)return;this.readyState=3;this.emit('close');}
 terminate(){this.close();}
 answer(r){
  if(r.action==='browse')return {entries:[{path:'/test/<x>',name:'<x>',kind:'folder'}],parent:'/'};
  return {supported:true,enforcement:'unavailable',revision:1,rules:[{id:'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',path:'/test/<private>',kind:r.kind,rights:{read:false,write:true,create:true,delete:false},status:'draft',checkedAt:Date.now()}]};
 }
}
function connect(relay,owner,id){
 const s=new Socket();relay.hub.attach(s,owner,id);
 s.frame({type:'hello',protocol:BRC_PROTOCOL_VERSION,device:{deviceId:id,name:'PC',platform:'linux',arch:'x64',hostname:'h',agentVersion:'1',coreVersion:'1'},tools:[]});
 s.frame({type:'file_permission_status',supported:true});return s;
}
test('separate per-device management buttons require live supported, unpaused agent',()=>{
 const d={id:'a',name:'PC',platform:'linux',online:true,paused:false,stale:false,filePermissions:true};
 for(const o of [{online:false},{paused:true},{filePermissions:false},{}]){
  const html=privacyCards([{...d,...o}],'csrf');
  const matches=[...html.matchAll(/<button class="secondary"([^>]*)>(?:폴더|파일) 권한 관리<\/button>/g)];
  assert.equal(matches.length,2);
  for(const m of matches)assert.equal(m[1].includes('disabled'),Object.keys(o).length>0);
 }
});
test('owner-authenticated live policy routes, csrf, escaped names, browse, mutation and disconnect',async()=>{
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:'test-only',relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+relay.http.address().port;
 const get=(p,cookie='')=>fetch(base+p,{headers:{cookie},redirect:'manual'});
 const post=(p,body,cookie='',extra={})=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded',...extra},body:new URLSearchParams(body),redirect:'manual'});
 try{
  const owner=relay.store.getUserByName('fixture').id,other=relay.store.upsertUser('other','test-only').id;
  relay.store.issueDeviceToken('a',owner,'Owner PC','linux');relay.store.issueDeviceToken('b',other,'Other PC','linux');
  const socket=connect(relay,owner,'a'),foreign=connect(relay,other,'b');
  const login=await post('/auth/login',{username:'fixture',password:'test-only',returnTo:'/brc'});assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0],{csrf}=await (await get('/api/session/status',cookie)).json();
  const url='/brc/file-permissions';
  assert.equal((await get(url+'?device_id=a&kind=folder')).status,302);
  assert.equal((await get(url+'?device_id=b&kind=folder',cookie)).status,404);
  const page=await get(url+'?device_id=a&kind=folder',cookie);assert.equal(page.status,200);
  const html=await page.text();assert.match(html,/&lt;private&gt;/);assert.doesNotMatch(html,/<private>/);assert.match(html,/생성/);assert.match(html,/보호 미적용/);
  const request=(body={},headers={})=>post(url,{device_id:'a',kind:'folder',csrf,action:'list',...body},cookie,headers);
  assert.equal((await request({csrf:'bad'})).status,403);
  assert.equal((await request({}, {origin:'https://evil.invalid'})).status,403);
  assert.equal((await request({device_id:'b'})).status,404);
  const list=await request({format:'json'});assert.equal(list.status,200);assert.equal((await list.json()).rules[0].status,'draft');
  const browser=await request({action:'browse',path:'/test'});assert.equal(browser.status,200);assert.match(await browser.text(),/&lt;x&gt;/);
  const selected=await request({action:'select',path:'/test/folder'});assert.equal(selected.status,200);assert.match(await selected.text(),/권한 설정/);
  assert.equal((await request({action:'add',path:'/test/folder',read:'deny',write:'allow',create:'allow',delete:'deny'})).status,303);
  assert.deepEqual(socket.sent.filter(m=>m.type==='file_permission_admin').at(-1).request.rights,{read:false,write:true,create:true,delete:false});
  assert.equal((await request({action:'update',id:'invalid',read:'allow',write:'allow',create:'allow',delete:'allow'})).status,400);
  relay.store.setDevicePaused('a',true);assert.equal((await request()).status,409);
  relay.store.setDevicePaused('a',false);socket.close();assert.equal((await request()).status,409);
  assert.equal(foreign.sent.some(m=>m.type==='file_permission_admin'),false);
 }finally{relay.http.closeAllConnections();await relay.close();}
});
