import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {issueArcCode,redeemArcCode} from '../dist/features/arc-owner.js';
import {buildRelay} from '../dist/app.js';
const publicUrl='https://relay.example.test';
const post=(base,path,fields,cookie)=>fetch(base+path,{method:'POST',redirect:'manual',headers:{origin:publicUrl,'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{})},body:new URLSearchParams(fields)});
const get=(base,path,cookie)=>fetch(base+path,{redirect:'manual',headers:cookie?{cookie}:{}});
function form(html,action){
 const forms=[...html.matchAll(/<form method="post"[^>]*>([\s\S]*?)<\/form>/g)].map(m=>m[1]);
 return forms.find(f=>f.includes(action));
}
const csrf=f=>f.match(/name="csrf" value="([^"]+)"/)[1];
const code=h=>h.match(/id="arc-code" readonly value="([A-Za-z0-9_-]{32})"/)?.[1];
test('rendered ARC form issues visible copyable code, reissues, and removes registered devices with ownership and CSRF',async()=>{
 process.env.BRC_ARC_REVERSE='1';
 const r=buildRelay({port:0,host:'127.0.0.1',publicUrl,trustProxy:false,dbFile:':memory:',sessionSecret:'isolated-ui-test-secret',adminUser:'owner',adminPassword:'fixture-owner-password',relayVersion:'test'},()=>{});
 try{
  r.http.listen(0,'127.0.0.1');await once(r.http,'listening');const base='http://127.0.0.1:'+r.http.address().port;
  const owner=r.store.getUserByName('owner'),other=r.store.createUser('other','fixture-other-password');
  const otherDevice=redeemArcCode(r.store.db,issueArcCode(r.store.db,other.id,'other-device','phone')).device_id;
  const login=async(n,p)=>(await post(base,'/auth/login',{username:n,password:p,returnTo:'/brc'})).headers.get('set-cookie').split(';')[0];
  const cookie=await login('owner','fixture-owner-password'),oc=await login('other','fixture-other-password');
  const brc=await (await get(base,'/brc',cookie)).text();assert.match(brc,/BRC · 내 컴퓨터/);assert.match(brc,/href="\/device\/verify">컴퓨터 등록/);
  const page=await (await get(base,'/arc/manage',cookie)).text();assert.match(page,/ARC · 내 Android 기기/);assert.match(page,/https:\/\/relay.example.test\/arc\/mcp/);assert.match(page,/data-copy="arc-mcp"/);assert.doesNotMatch(page,/name="device_type"/);assert.doesNotMatch(page,/other-device|name="transport"/);
  const register=await (await get(base,'/arc/manage?register=1',cookie)).text();assert.doesNotMatch(register,/name="device_type"/);const f=form(register,'name="action" value="issue"');assert.ok(f);const token=csrf(f);
  const issue=async name=>post(base,'/arc/manage',{csrf:token,action:'issue',name},cookie);
  const missing=await issue('');assert.equal(missing.status,400);assert.match(await missing.text(),/1~128자/);
  const one=await issue('갤럭시 S25 Ultra');assert.equal(one.status,200);const html=await one.text();const first=code(html);assert.ok(first);assert.match(html,/data-copy="arc-code"/);assert.match(html,/5분/);assert.equal(one.headers.get('cache-control'),'no-store');
  const two=await issue('갤럭시 S25 Ultra');assert.equal(two.status,200);const second=code(await two.text());assert.ok(second&&second!==first);
  const enroll=async v=>fetch(base+'/arc/enroll',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code:v})});
  assert.equal((await enroll(first)).status,400);const enrolled=await enroll(second);assert.equal(enrolled.status,201);const registration=await enrolled.json(),dev=registration.device_id;assert.equal((await enroll(second)).status,400);
  const a=await issue('A');assert.equal(a.status,200);const b=await issue('B');assert.equal(b.status,200);const c=await issue('C');assert.equal(c.status,200);const d=await issue('D');assert.equal(d.status,409);assert.match(await d.text(),/미사용 등록 코드가 3개/);
  assert.equal((await issue('B')).status,200);
  const updated=await (await get(base,'/arc/manage',cookie)).text();assert.doesNotMatch(updated,/name="transport"|기존 직접 연결/);assert.match(updated,/갤럭시 S25 Ultra/);
  const otherPage=await (await get(base,'/arc/manage?register=1',oc)).text();const ot=csrf(form(otherPage,'name="action" value="issue"'));
  const del=(id,t,c,confirm='yes',extra={})=>post(base,'/arc/manage',{csrf:t,action:'revoke',device_id:id,confirm,...extra},c);
  assert.equal((await del(dev,ot,oc)).status,404);
  assert.equal((await del(otherDevice,token,cookie)).status,404);
  assert.equal((await del(dev,token,cookie,'')).status,200);
  assert.equal((await del(dev,'bad',cookie)).status,403);
  assert.equal((await del(dev,token,cookie,'yes',{transport:'legacy'})).status,400);
  assert.equal((await del(dev,token,cookie,'yes',{transport:'reverse'})).status,303);
  assert.equal(r.store.db.prepare('SELECT COUNT(*) n FROM arc_reverse_devices WHERE user_id=?').get(other.id).n,1);
  const pending=await (await get(base,'/arc/manage',cookie)).text();assert.match(pending,/등록 해제 대기/);
  const removal=(action,auth,body)=>fetch(base+'/device/unregister/'+action,{method:'POST',headers:{authorization:'Bearer '+auth,'content-type':'application/json'},body:JSON.stringify(body)});
  const offer=await (await removal('status',registration.token,{kind:'arc'})).json();assert.equal(offer.state,'pending');
  assert.equal((await removal('ack',offer.receipt,{operation_id:offer.operation_id})).status,200);
  const final=await (await get(base,'/arc/manage',cookie)).text();assert.match(final,/등록된 기기 0대/);
 }finally{delete process.env.BRC_ARC_REVERSE;r.http.closeAllConnections();await r.close();}
});
