import test from 'node:test';
import assert from 'node:assert/strict';
import {buildRelay} from '../dist/app.js';
import {layout} from '../dist/pages/html.js';
import {workspace} from '../dist/pages/workspace.js';

const listen=s=>new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',()=>resolve('http://127.0.0.1:'+s.address().port));});

test('BRC topbar points ARC switch to the public ARC origin when isolated',async()=>{
 const previous=process.env.BRC_ARC_ISOLATED;process.env.BRC_ARC_ISOLATED='1';
 let relay;
 try{
  const publicUrl='https://relay.example.test',privateUrl=publicUrl+':8443';
  relay=buildRelay({port:0,host:'127.0.0.1',publicUrl,trustProxy:false,dbFile:':memory:',sessionSecret:'fixture-session-secret',adminUser:'owner',adminPassword:'fixture-password',relayVersion:'test',privateAdminPort:0,privateAdminOrigin:privateUrl},()=>{});
  const pub=await listen(relay.http),priv=await listen(relay.privateHttp);
  const login=await fetch(pub+'/auth/login',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({username:'owner',password:'fixture-password',returnTo:'/brc'})});
  assert.equal(login.status,302);
  const cookie=(login.headers.get('set-cookie')??'').split(';')[0];
  const userHtml=await (await fetch(pub+'/brc',{headers:{cookie}})).text();
  assert.match(userHtml,/<a class="btn secondary" href="\/brc">BRC<\/a><a class="btn secondary" href="https:\/\/relay\.example\.test\/arc\/manage">ARC<\/a>/);
  assert.doesNotMatch(userHtml,/href="\/arc\/manage"/);
  const adminHtml=await (await fetch(priv+'/admin',{headers:{cookie}})).text();
  assert.match(adminHtml,/<a class="btn secondary" href="\/admin\/brc">BRC<\/a><a class="btn secondary" href="https:\/\/relay\.example\.test\/arc\/admin">ARC<\/a>/);
  assert.doesNotMatch(adminHtml,/href="\/admin\/arc"/);
  const brcDeviceHtml=await (await fetch(priv+'/admin/brc',{headers:{cookie}})).text();
  assert.match(brcDeviceHtml,/<a class="btn secondary" href="\/admin\/brc">BRC<\/a><a class="btn secondary" href="https:\/\/relay\.example\.test\/arc\/admin">ARC<\/a>/);
 }finally{
  try{await relay?.close();}finally{if(previous===undefined)delete process.env.BRC_ARC_ISOLATED;else process.env.BRC_ARC_ISOLATED=previous;}
 }
});

test('BRC topbar keeps internal ARC paths when not isolated',()=>{
 const ctx={username:'owner',operator:true,console:true,path:'/admin',publicOrigin:'https://relay.example.test',privateOrigin:'https://relay.example.test:8443',isolated:false};
 const operatorHtml=workspace.run(ctx,()=>layout('대시보드','x','wide'));
 assert.match(operatorHtml,/<a class="btn secondary" href="\/admin\/brc">BRC<\/a><a class="btn secondary" href="\/admin\/arc">ARC<\/a>/);
 const userHtml=workspace.run({...ctx,console:false,path:'/brc'},()=>layout('BRC · 내 컴퓨터','x','wide'));
 assert.match(userHtml,/<a class="btn secondary" href="\/brc">BRC<\/a><a class="btn secondary" href="\/arc\/manage">ARC<\/a>/);
});
