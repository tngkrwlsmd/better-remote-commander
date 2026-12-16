import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import { buildRelay } from '../dist/app.js';
import { privacyCards,privacySection } from '../dist/pages/privacy.js';
import { parsePrivacyStatus,BRC_PROTOCOL_VERSION } from 'brc-shared';

const status=(over={})=>({enabled:false,installed:false,busy:null,progress:0,error:false,...over});
const device=(over={})=>({id:'d',name:'Test PC',platform:'linux/x64',online:true,paused:false,stale:false,status:status(),...over});
const btn=(html,action)=>html.match(new RegExp('<button[^>]*value="'+action+'"[^>]*>'))?.[0];
test('privacy cards show only applicable actions, with offline and paused controls disabled',()=>{
  for(const online of [true,false])for(const paused of [true,false]){
    const disabled=!online||paused;
    let html=privacyCards([device({online,paused})],'csrf');
    assert.ok(btn(html,'download'));
    assert.equal(btn(html,'download').includes('disabled'),disabled);
    assert.equal(btn(html,'enable'),undefined);
    html=privacyCards([device({online,paused,status:status({installed:true})})],'csrf');
    assert.equal(btn(html,'enable').includes('disabled'),disabled);
    assert.equal(btn(html,'remove').includes('disabled'),disabled);
    html=privacyCards([device({online,paused,status:status({installed:true,enabled:true})})],'csrf');
    assert.equal(btn(html,'disable').includes('disabled'),disabled);
  }
  const stale=privacyCards([device({stale:true,status:status({installed:true})})],'csrf');
  assert.ok(btn(stale,'enable').includes('disabled'));
  assert.match(privacyCards([device({status:status({busy:'download',progress:50})})],'csrf'),/<progress[^>]*value="50"/);
  assert.match(privacySection([device({name:'<script>x</script>'})],'csrf'),/Newmean PII Large Q4/);
  assert.doesNotMatch(privacySection([device({name:'<script>x</script>'})],'csrf'),/<script>|모델 버전/);
  assert.equal(parsePrivacyStatus({...status(),progress:101}),undefined);
  assert.equal(parsePrivacyStatus({...status(),busy:'unknown'}),undefined);
});

class FakeSocket extends EventEmitter{
  readyState=1;OPEN=1;bufferedAmount=0;sent=[];
  send(data){this.sent.push(JSON.parse(data));}
  close(){if(this.readyState===3)return;this.readyState=3;this.emit('close');}
  terminate(){this.close();}
  frame(message){this.emit('message',Buffer.from(JSON.stringify(message)));}
}
function connect(relay,owner,id){
  const socket=new FakeSocket();
  relay.hub.attach(socket,owner,id);
  socket.frame({type:'hello',protocol:BRC_PROTOCOL_VERSION,device:{deviceId:id,name:'PC',platform:'linux',arch:'x64',hostname:'fixture',agentVersion:'1',coreVersion:'1'},tools:[]});
  return socket;
}
test('privacy web actions enforce owner, csrf, connection, pause, model state and duplicate prevention',async()=>{
  const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:'test-only',relayVersion:'test'},()=>{});
  await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
  const base='http://127.0.0.1:'+relay.http.address().port;
  const get=(p,cookie='')=>fetch(base+p,{headers:{cookie},redirect:'manual'});
  const post=(p,body,cookie='',extra={})=>fetch(base+p,{method:'POST',headers:{cookie,'content-type':'application/x-www-form-urlencoded',...extra},body:new URLSearchParams(body),redirect:'manual'});
  try{
    const owner=relay.store.getUserByName('fixture').id;
    const other=relay.store.upsertUser('other','test-only').id;
    relay.store.issueDeviceToken('d1',owner,'Owner PC','linux');
    relay.store.issueDeviceToken('d2',other,'Other PC','linux');
    const socket=connect(relay,owner,'d1'),foreign=connect(relay,other,'d2');
    socket.frame({type:'privacy_status',status:status()});
    foreign.frame({type:'privacy_status',status:status()});
    const login=await post('/auth/login',{username:'fixture',password:'test-only',returnTo:'/brc'});
    assert.equal(login.status,302);
    const cookie=login.headers.get('set-cookie').split(';')[0];
    const {csrf}=await (await get('/api/session/status',cookie)).json();
    const page=await (await get('/brc',cookie)).text();
    assert.ok(page.indexOf('id="devices"')<page.indexOf('id="privacy"'));
    assert.ok(page.indexOf('id="privacy"')<page.indexOf('id="plugins"'));
    const card=(await (await get('/brc/privacy/status',cookie)).json()).html;
    assert.match(card,/Owner PC/);assert.doesNotMatch(card,/Other PC/);
    const action=(id,action,over={},headers={})=>post('/brc/privacy/action',{device_id:id,action,csrf,...over},cookie,headers);
    assert.equal((await action('d1','download',{csrf:'invalid'})).status,403);
    assert.equal((await action('d1','download',{}, {origin:'https://evil.invalid'})).status,403);
    assert.equal((await action('d2','download')).status,404);
    assert.equal((await action('d1','enable')).status,409);
    assert.equal((await action('d1','unknown')).status,400);
    relay.store.setDevicePaused('d1',true);
    assert.equal((await action('d1','download')).status,409);
    relay.store.setDevicePaused('d1',false);
    assert.equal((await action('d1','download')).status,303);
    assert.deepEqual(socket.sent.at(-1),{type:'privacy_admin',action:'download'});
    assert.equal((await action('d1','download')).status,409);
    assert.ok(relay.hub.pendingCount()>0);
    socket.frame({type:'privacy_status',status:status({installed:true})});
    assert.equal((await action('d1','enable')).status,303);
    socket.frame({type:'privacy_status',status:status({installed:true,enabled:true})});
    assert.equal((await action('d1','disable')).status,303);
    socket.frame({type:'privacy_status',status:status({installed:true})});
    socket.close();
    assert.equal((await action('d1','remove')).status,409);
    const offline=(await (await get('/brc/privacy/status',cookie)).json()).html;
    assert.match(offline,/마지막 확인 상태/);assert.ok(btn(offline,'remove').includes('disabled'));
    assert.equal(foreign.sent.some(m=>m.type==='privacy_admin'),false);
  }finally{relay.http.closeAllConnections();await relay.close();}
});
