import test from 'node:test';
import assert from 'node:assert/strict';
import {buildRelay} from '../dist/app.js';
import {layout} from '../dist/pages/html.js';
import {workspace} from '../dist/pages/workspace.js';

const listen=s=>new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',()=>resolve('http://127.0.0.1:'+s.address().port));});

test('BRC topbar links the admin BRC button to the dashboard and ARC switch to the private ARC origin when isolated',async()=>{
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
  assert.match(adminHtml,/<a class="btn secondary" href="\/admin">BRC<\/a><a class="btn secondary" href="https:\/\/relay\.example\.test:8443\/arc\/admin">ARC<\/a>/);
  assert.doesNotMatch(adminHtml,/href="\/admin\/arc"|href="\/admin\/brc">BRC</);
  const brcDeviceHtml=await (await fetch(priv+'/admin/brc',{headers:{cookie}})).text();
  assert.match(brcDeviceHtml,/<a class="btn secondary" href="\/admin">BRC<\/a><a class="btn secondary" href="https:\/\/relay\.example\.test:8443\/arc\/admin">ARC<\/a>/);
  // Isolated BRC dashboard uses the same structure as the ARC dashboard.
  assert.match(adminHtml,/<div class="crumb">관리자 콘솔 \/ <strong>대시보드<\/strong><\/div>/);
  assert.match(adminHtml,/<h1>대시보드<\/h1>/);
  assert.match(adminHtml,/<div class="grid admin-stats section"><a class="panel stat" href="\/admin\/accounts"><span class="muted">사용자 계정<\/span><strong>1<\/strong><\/a><a class="panel stat" href="\/admin\/brc"><span class="muted">BRC 등록 기기<\/span><strong>0<\/strong><\/a><a class="panel stat" href="\/auth\/clients"><span class="muted">OAuth 클라이언트<\/span><strong>0<\/strong><\/a><a class="panel stat" href="\/admin\/apikeys"><span class="muted">전체 API 키<\/span><strong>0<\/strong><\/a><\/div>/);
  assert.match(adminHtml,/<div class="device-grid section"><div class="panel"><div class="section-head"><h2>BRC 기기 현황<\/h2><a href="\/admin\/brc">전체 보기<\/a><\/div><p>온라인 0대 · 오프라인 0대<\/p><p>등록 활성 0대 · 비활성 0대<\/p><\/div><div class="panel"><div class="section-head"><h2>보안 요약<\/h2><a href="\/auth\/security">전체 보기<\/a><\/div><p class="ok">최근 24시간 확인이 필요한 차단 \/ 실패 기록 0건<\/p><div class="table-wrap"><table><thead><tr><th>시간 \(KST\)<\/th><th>이벤트<\/th><th>IP<\/th><th>결과<\/th><\/tr><\/thead>/);
  assert.doesNotMatch(adminHtml,/ARC 등록 기기|ARC 기기 현황|href="\/admin\/arc"/);
  assert.match(adminHtml,/<a class="nav-link active" href="\/admin" aria-current="page">/);
 }finally{
  try{await relay?.close();}finally{if(previous===undefined)delete process.env.BRC_ARC_ISOLATED;else process.env.BRC_ARC_ISOLATED=previous;}
 }
});

test('BRC topbar keeps internal ARC paths when not isolated',()=>{
 const ctx={username:'owner',operator:true,console:true,path:'/admin',publicOrigin:'https://relay.example.test',privateOrigin:'https://relay.example.test:8443',isolated:false};
 const operatorHtml=workspace.run(ctx,()=>layout('대시보드','x','wide'));
 assert.match(operatorHtml,/<a class="btn secondary" href="\/admin">BRC<\/a><a class="btn secondary" href="\/admin\/arc">ARC<\/a>/);
 const userHtml=workspace.run({...ctx,console:false,path:'/brc'},()=>layout('BRC · 내 컴퓨터','x','wide'));
 assert.match(userHtml,/<a class="btn secondary" href="\/brc">BRC<\/a><a class="btn secondary" href="\/arc\/manage">ARC<\/a>/);
});
