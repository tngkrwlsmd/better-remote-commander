import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {buildRelay} from '../../packages/relay/dist/app.js';
import {issueArcCode,redeemArcCode} from '../../packages/relay/dist/features/arc-owner.js';

test('ARC operator registration removal is private, CSRF-protected, confirmed and owner-safe',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'arc-admin-http-'));
 const publicUrl='https://relay.example.test',privateUrl=publicUrl+':8443';
 const pass=randomBytes(24).toString('hex'),otherPass=randomBytes(24).toString('hex');
 const previous=process.env.BRC_ARC_ADMIN;
 process.env.BRC_ARC_ADMIN='1';
 let relay;
 try{
  relay=buildRelay({port:0,host:'127.0.0.1',publicUrl,trustProxy:false,dbFile:join(dir,'relay.sqlite'),sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture-admin',adminPassword:pass,relayVersion:'test',privateAdminPort:0,privateAdminOrigin:privateUrl},()=>{});
  const db=relay.store.db;
  const admin=relay.store.getUserByName('fixture-admin'),other=relay.store.upsertUser('fixture-user',otherPass);
  const listen=s=>new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',()=>resolve('http://127.0.0.1:'+s.address().port));});
  const pub=await listen(relay.http),priv=await listen(relay.privateHttp);
  const request=(base,path,{cookie='',body,origin=base===priv?privateUrl:publicUrl}={})=>fetch(base+path,{method:body?'POST':'GET',redirect:'manual',headers:{...(cookie?{cookie}:{}),...(body?{'content-type':'application/x-www-form-urlencoded',origin}:{})},...(body?{body:new URLSearchParams(body)}:{})});
  async function login(name,password){
   const r=await request(pub,'/auth/login',{body:{username:name,password,returnTo:'/brc'}});
   assert.equal(r.status,302);
   const cookie=r.headers.get('set-cookie')?.split(';')[0];assert.ok(cookie);
   const state=await request(pub,'/api/session/status',{cookie});assert.equal(state.status,200);
   const {csrf}=await state.json();assert.ok(csrf);return {cookie,csrf};
  }
  const u=await login('fixture-user',otherPass),a=await login('fixture-admin',pass);
  const path='/admin/arc',del=path+'/delete';
  assert.equal((await request(pub,path,{cookie:a.cookie})).status,403);
  assert.equal((await request(priv,path)).status,302);
  assert.equal((await request(priv,path,{cookie:u.cookie})).status,403);
  const one=redeemArcCode(db,issueArcCode(db,admin.id,'Fixture & Android','phone'));
  const two=redeemArcCode(db,issueArcCode(db,other.id,'Other Android','phone'));
  assert.ok(one&&two);
  const page=await request(priv,path,{cookie:a.cookie});assert.equal(page.status,200);
  const html=await page.text();assert.match(html,/ARC 기기 관리/);assert.match(html,/Fixture &amp; Android/);assert.ok(!html.includes(one.token)&&!html.includes(two.token));
  const device=one.device_id;
  const get=await request(priv,del+'?device_id='+encodeURIComponent(device),{cookie:a.cookie});
  assert.equal(get.status,200);assert.match(await get.text(),/등록 해제/);
  const params={device_id:device,confirm:'yes'};
  assert.equal((await request(priv,del,{cookie:u.cookie,body:{...params,csrf:u.csrf}})).status,403);
  assert.equal((await request(pub,del,{cookie:a.cookie,body:{...params,csrf:a.csrf}})).status,403);
  assert.equal((await request(priv,del,{cookie:a.cookie,body:params})).status,403);
  assert.equal((await request(priv,del,{cookie:a.cookie,origin:'https://invalid.example.test',body:{...params,csrf:a.csrf}})).status,403);
  assert.equal((await request(priv,del,{cookie:a.cookie,body:{device_id:device,csrf:a.csrf}})).status,400);
  assert.equal((await request(priv,del,{cookie:a.cookie,body:{...params,device_id:'missing',csrf:a.csrf}})).status,404);
  assert.equal(db.prepare('SELECT count(*) n FROM arc_reverse_devices').get().n,2);
  assert.equal((await request(priv,del,{cookie:a.cookie,body:{...params,csrf:a.csrf}})).status,303);
  assert.equal(db.prepare('SELECT count(*) n FROM arc_reverse_devices WHERE device_id=?').get(device).n,0);
  assert.equal(db.prepare('SELECT count(*) n FROM arc_reverse_devices WHERE device_id=?').get(two.device_id).n,1);
  assert.equal(db.prepare('PRAGMA foreign_key_check').all().length,0);
  assert.ok(db.prepare("SELECT count(*) n FROM security_events WHERE event='arc_admin_reverse_delete' AND ok=1").get().n>=1);
 }finally{
  try{await relay?.close();}finally{
   if(previous===undefined)delete process.env.BRC_ARC_ADMIN;else process.env.BRC_ARC_ADMIN=previous;
   rmSync(dir,{recursive:true,force:true});
  }
 }
});
