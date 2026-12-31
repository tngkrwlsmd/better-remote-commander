import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import http from 'node:http';
import {SecurityAlerts} from '../dist/auth/alerts.js';
import {buildRelay} from '../dist/app.js';
test('webhook is opt-in, minimized, rate limited and redirect-safe',async()=>{
  const calls=[],logs=[];const fake=async(url,init)=>{calls.push({url:String(url),init});return new Response(null,{status:204});};
  const log=(level,msg)=>logs.push({level,msg});
  const off=new SecurityAlerts(undefined,log,fake);off.notify('login_failed');
  const invalid=new SecurityAlerts('http://example.invalid/secret',log,fake);invalid.notify('login_failed');
  const a=new SecurityAlerts('https://example.invalid/secret',log,fake);a.notify('login_failed',1000000);
  await new Promise(r=>setImmediate(r));a.notify('login_failed',1000001);a.notify('arbitrary sensitive string',1000001);
  assert.equal(calls.length,1);assert.equal(calls[0].init.redirect,'error');
  assert.deepEqual(Object.keys(JSON.parse(calls[0].init.body)).sort(),['event','source','time']);
  assert.equal(JSON.parse(calls[0].init.body).event,'login_failed');
  assert.ok(!JSON.stringify(logs).includes('secret'));
  a.notify('login_failed',1300001);await new Promise(r=>setImmediate(r));assert.equal(calls.length,2);
  a.close();a.notify('agent_auth_failed',1300002);assert.equal(calls.length,2);
});
test('isolated real MCP and WebSocket request budgets reject excessive requests',async()=>{
  const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:randomBytes(24).toString('hex'),relayVersion:'test'},()=>{});
  await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));const port=relay.http.address().port;
  const base='http://127.0.0.1:'+port;
  const request=async(i)=>{const r=await fetch(base+'/mcp',{headers:{'x-forwarded-for':'198.51.100.'+(i%250+1)},signal:AbortSignal.timeout(5000)});const result={status:r.status,retry:r.headers.get('retry-after')};await r.arrayBuffer();return result;};
  const upgrade=()=>new Promise((resolve,reject)=>{
    const q=http.request({host:'127.0.0.1',port,path:'/ws',headers:{Connection:'Upgrade',Upgrade:'websocket','Sec-WebSocket-Version':'13','Sec-WebSocket-Key':randomBytes(16).toString('base64')},timeout:5000},r=>{r.resume();r.once('end',()=>resolve({status:r.statusCode,retry:r.headers['retry-after']}));});
    q.on('error',reject);q.on('timeout',()=>q.destroy(Error('timeout')));q.on('upgrade',(_r,s)=>{s.destroy();reject(Error('unauthenticated upgrade'))});q.end();
  });
  try{
    for(let i=0;i<600;i++)assert.equal((await request(i)).status,401);
    assert.deepEqual(await request(601),{status:429,retry:'60'});
    for(let i=0;i<120;i++)assert.equal((await upgrade()).status,401);
    assert.deepEqual(await upgrade(),{status:429,retry:'60'});
    const events=relay.store.db.prepare("select event from security_events where event like 'rate_limit:%'").all().map(x=>x.event);
    assert.ok(events.includes('rate_limit:mcp'));assert.ok(events.includes('rate_limit:agent_ws'));
    assert.deepEqual(await (await fetch(base+'/health')).json(),{ok:true});
  }finally{relay.http.closeAllConnections();await relay.close();}
});

test('private patched agent download requires administrator session and returns the exact release artifact',async()=>{
 const {readFile}=await import('node:fs/promises');const {createHash}=await import('node:crypto');
 const artifact=await readFile(new URL('../dist/release/brc-agent-2.0.18-security.20261211.2.tgz',import.meta.url));
 const pw=randomBytes(24).toString('hex');
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:pw,relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+relay.http.address().port;
 try{
  const route='/device/download-security-agent';
  assert.equal((await fetch(base+route,{redirect:'manual'})).status,302);
  const login=await fetch(base+'/auth/login',{method:'POST',redirect:'manual',body:new URLSearchParams({username:'fixture',password:pw,returnTo:'/device/verify'})});
  assert.equal(login.status,302);const cookie=login.headers.get('set-cookie').split(';')[0];
  const page=await fetch(base+'/device/verify',{headers:{cookie}});assert.equal(page.status,200);const verifyHtml=await page.text();assert.match(verifyHtml,/install\.ps1/);assert.match(verifyHtml,/install\.sh/);assert.doesNotMatch(verifyHtml,/20261211|Node\.js|\bnpm\b|mai-rdc|duckdns|보안 에이전트 다운로드/i);
  const r=await fetch(base+route,{headers:{cookie}});assert.equal(r.status,200);assert.match(r.headers.get('content-disposition'),/brc-agent-2\.0\.18-security\.20261211\.2\.tgz/);assert.equal(r.headers.get('cache-control'),'no-store');
  assert.equal(createHash('sha256').update(Buffer.from(await r.arrayBuffer())).digest('hex'),createHash('sha256').update(artifact).digest('hex'));
 }finally{relay.http.closeAllConnections();await relay.close();}
});
