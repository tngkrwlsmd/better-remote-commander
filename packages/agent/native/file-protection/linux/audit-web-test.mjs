import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {readFileAudit} from '/brc/packages/relay/dist/pages/file-access-audit.js';
import {buildRelay} from '/brc/packages/relay/dist/app.js';
if(process.argv[2]?.startsWith('collector-')){
 const fs=await import('node:fs/promises');
 const dir='/data/file-access-audit/collector';
 const s=readFileAudit(dir+'/status.json');assert.ok(s);assert.equal(s.schema,2);
 assert.ok(s.received>0);assert.ok(s.unaccounted>0);
 assert.equal(s.counts[2]+s.counts[3]+s.counts[4],s.received+s.lost+s.unaccounted);
 assert.equal((await fs.stat(dir+'/checkpoint')).mode&0o777,0o600);
 if(process.argv[2]==='collector-first')await fs.writeFile(dir+'/first.json',JSON.stringify(s),{mode:0o600,flag:'wx'});
 else{
  const old=JSON.parse(await fs.readFile(dir+'/first.json','utf8'));
  assert.ok(s.received>=old.received+5);assert.equal(s.unaccounted,old.unaccounted);
  assert.equal(s.lost,old.lost);assert.equal(s.records.length,100);
  await fs.unlink(dir+'/first.json');
 }
 process.exit(0);
}
const s=readFileAudit();assert.ok(s);assert.equal(s.mode,'fixture');assert.ok(s.counts[2]>0);assert.ok(s.lost>0);
assert.equal(s.received+s.lost,s.counts[2]+s.counts[3]+s.counts[4]);
assert.equal(s.records.length,100);
const password=randomBytes(24).toString('hex');
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
try{
 await new Promise((resolve,reject)=>{relay.http.once('error',reject);relay.http.listen(0,'127.0.0.1',resolve)});
 const base='http://127.0.0.1:'+relay.http.address().port;
 assert.notEqual((await fetch(base+'/auth/security/operations',{redirect:'manual'})).status,200);
 const login=await fetch(base+'/auth/login',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({username:'fixture',password,returnTo:'/brc'})});
 assert.equal(login.status,302);
 const cookie=login.headers.get('set-cookie').split(';')[0];
 const page=await fetch(base+'/auth/security/operations',{headers:{cookie}});
 assert.equal(page.status,200);assert.equal(page.headers.get('cache-control'),'no-store');
 const html=await page.text();
 assert.ok(html.includes('실제 파일 접근 정책 판정'));assert.ok(html.includes('격리 시험 수집본'));assert.ok(html.includes('커널 버퍼 누락 '+s.lost+'건'));assert.ok(html.includes('파일 ID'));
 console.log('BRC_ACTUAL_KERNEL_AUDIT_WEB_PASS');
}finally{relay.http.closeAllConnections();await relay.close();}
