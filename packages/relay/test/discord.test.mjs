import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {DiscordAlerts,discordUrl} from '../dist/auth/discord.js';
import {buildRelay} from '../dist/app.js';
import {SecurityState,totp} from '../dist/auth/security.js';
const url='https://discord.com/api/webhooks/123456789012345678/'+ 'fixture_'.repeat(8);
test('Discord encrypted settings, opt-in delivery, thresholds, payload and backoff',async()=>{
 const db=new DatabaseSync(':memory:'),calls=[];let code=204;
 const send=async(u,init)=>{calls.push({url:String(u),init});return new Response(null,{status:code,headers:{'retry-after':'30'}})};
 const secret=randomBytes(32).toString('hex');
 let a=new DiscordAlerts(db,secret,send);
 for(const u of ['http://discord.com/api/webhooks/123/a','https://discord.com.evil.invalid/api/webhooks/123/a',url+'?wait=true',url+'#x','https://discord.com@evil.invalid/'])assert.throws(()=>discordUrl(u));
 a.save(url,false,['login','pair']);
 assert.ok(!JSON.stringify(db.prepare('select * from security_discord').get()).includes(url));
 assert.ok(!JSON.stringify(a.view()).includes(url));
 a.notify('device_pairing_approved');assert.equal(calls.length,0);
 assert.equal(await a.test(),true);assert.equal(calls.length,1);
 const payload=JSON.parse(calls[0].init.body);
 assert.deepEqual(payload.allowed_mentions,{parse:[]});assert.match(payload.embeds[0].title,/테스트/);assert.equal(calls[0].init.redirect,'error');assert.equal(calls[0].url,url+'?wait=true');assert.ok(!JSON.stringify(payload).includes(url));
 a.close();a=new DiscordAlerts(db,secret,send);a.save('',true,['login','pair']);
 a.notify('mcp_auth_failed');a.notify('login_failed');a.notify('login_failed');assert.equal(calls.length,1);
 a.notify('login_failed');await new Promise(r=>setImmediate(r));assert.equal(calls.length,2);
 a.notify('login_failed');a.notify('login_failed');a.notify('login_failed');assert.equal(calls.length,2);
 a.notify('device_pairing_approved');await new Promise(r=>setImmediate(r));assert.equal(calls.length,3);
 code=429;assert.equal(await a.test(),false);assert.equal(a.view().lastStatus,'limited');assert.equal(await a.test(),false);assert.equal(calls.length,4);
 a.remove();assert.equal(a.view().configured,false);a.close();db.close();
});
test('notification target changes preserve the saved address and auto-alert state; provider is hidden from UI',async()=>{
 const pw=randomBytes(24).toString('hex'),calls=[],secret=randomBytes(32).toString('hex');
 const realFetch=globalThis.fetch;globalThis.fetch=async(u,init)=>{
  if(String(u).startsWith('https://discord.com/api/webhooks/')){calls.push({url:String(u),init});return new Response(null,{status:204});}
  return realFetch(u,init);
 };
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:secret,adminUser:'fixture',adminPassword:pw,relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+relay.http.address().port,path='/auth/security/notifications';
 const get=(p,cookie)=>realFetch(base+p,{redirect:'manual',headers:cookie?{cookie}:{}});
 const post=(p,body,cookie,headers={})=>realFetch(base+p,{method:'POST',redirect:'manual',headers:{...(cookie?{cookie}:{}),...headers},body:new URLSearchParams(body)});
 try{
  assert.equal((await get(path)).status,302);
  const user=relay.store.getUserByName('fixture');
  const security=new SecurityState(relay.store.db,secret);
  const seed=randomBytes(20);
  const recovery=security.enable(user.id,seed,totp(seed,Math.floor(Date.now()/30000)));
  assert.equal(recovery.length,8);
  assert.equal((await post('/auth/login',{username:'fixture',password:pw,returnTo:'/auth/security'})).status,401);
  const login=await post('/auth/login',{username:'fixture',password:pw,factor:recovery[0],returnTo:'/auth/security'});assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0];
  const main=await (await get('/auth/security',cookie)).text();assert.match(main,/외부 보안 알림/);assert.match(main,/<div class="panel" role="status" aria-live="polite"><h2>외부 보안 알림<\/h2>/);assert.ok(!main.includes("border:0;box-shadow:none"));assert.match(main,/class="muted">수신 주소 미등록/);assert.match(main,/class="btn secondary" href="\/auth\/security\/notifications">알림 설정 열기/);assert.ok(!main.includes('사용 중</span>'));assert.ok(!/Discord/i.test(main));assert.equal((await get('/auth/security/discord',cookie)).status,302);
  const html=await (await get(path,cookie)).text(),csrf=html.match(/name="csrf" value="([^"]+)"/)[1];assert.ok(!/Discord/i.test(html));assert.match(html,/name="password"/);assert.doesNotMatch(html,/name="factor"/);
  const save={action:'save',webhook:url,password:pw,events:'pair',enabled:'yes'};
  assert.equal((await post(path,save,cookie)).status,403);
  assert.equal((await post(path,{...save,csrf},cookie,{origin:'https://evil.invalid'})).status,403);
  assert.equal((await post(path,{...save,csrf,password:'wrong'},cookie)).status,403);
  assert.equal((await post(path,{...save,csrf,webhook:'https://evil.invalid'},cookie)).status,400);
  assert.equal((await post(path,{...save,csrf},cookie)).status,302);
  assert.equal(calls.length,0);
  const afterSave=await (await get('/auth/security',cookie)).text();assert.ok(!/Discord/i.test(afterSave));assert.match(afterSave,/알림 설정 저장/);assert.match(afterSave,/class="ok">알림 연동 및 자동 전송 사용 중/);const saved=await (await get(path,cookie)).text();assert.match(saved,/알림 수신 주소 등록 완료/);assert.match(saved,/자동 보안 알림이 켜져 있습니다/);assert.match(saved,/실제 메시지 수신 여부는 아직 확인되지 않았습니다/);assert.ok(!saved.includes(url));assert.ok(!/Discord/i.test(saved));const targetStart=saved.indexOf('value="targets"'),targetEnd=saved.indexOf('</form>',targetStart),targetForm=saved.slice(targetStart,targetEnd);assert.ok(targetStart>=0);assert.ok(!targetForm.includes('name="password"'));
   const beforeTargets=relay.store.db.prepare('select sealed,enabled,selected from security_discord where id=1').get();
   assert.equal((await post(path,{action:'targets',csrf,events:'invalid'},cookie)).status,400);
   assert.equal((await post(path,{action:'targets',csrf,events:'mcp'},cookie)).status,302);
   const afterTargets=relay.store.db.prepare('select sealed,enabled,selected from security_discord where id=1').get();assert.equal(afterTargets.sealed,beforeTargets.sealed);assert.equal(afterTargets.enabled,beforeTargets.enabled);assert.deepEqual(JSON.parse(afterTargets.selected),['mcp']);
   const changedPage=await (await get(path+'?updated=targets',cookie)).text();assert.match(changedPage,/알림 대상이 변경되었습니다/);assert.match(changedPage,/기존 수신 주소와 자동 알림 상태는 유지됩니다/);
   const securityAfterTarget=await (await get('/auth/security',cookie)).text();assert.match(securityAfterTarget,/알림 대상 변경/);
   assert.equal((await post(path,{action:'save',csrf,password:pw,enabled:'yes'},cookie)).status,302);
   const afterSettingsSave=relay.store.db.prepare('select sealed,enabled,selected from security_discord where id=1').get();assert.equal(afterSettingsSave.sealed,beforeTargets.sealed);assert.deepEqual(JSON.parse(afterSettingsSave.selected),['mcp']);

  const result=await post(path,{action:'test',csrf},cookie);assert.equal(result.status,200);const tested=await result.text();assert.match(tested,/테스트 알림을 전송했습니다/);assert.match(tested,/최근 알림 전송 성공/);assert.ok(!/Discord/i.test(tested));assert.equal(calls.length,1);assert.ok(!/Discord/i.test(JSON.stringify(JSON.parse(calls[0].init.body))));
  assert.equal((await post(path,{action:'delete',csrf,password:pw},cookie)).status,302);
  assert.equal(relay.store.db.prepare('select count(*) n from security_discord').get().n,0);
  assert.equal(security.enabled(user.id),true);
  assert.equal(security.recoveryRemaining(user.id),7);
 }finally{globalThis.fetch=realFetch;relay.http.closeAllConnections();await relay.close();}
});

test('clearing all alert targets persists an empty selection without changing receiver or enabled status',async()=>{
 const pw=randomBytes(24).toString('hex');
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:pw,relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+relay.http.address().port;
 const post=(p,body,cookie='')=>fetch(base+p,{method:'POST',redirect:'manual',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(body)});
 try{
  const login=await post('/auth/login',{username:'fixture',password:pw,returnTo:'/auth/security'});assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0];
  const status=await (await fetch(base+'/api/session/status',{headers:{cookie}})).json();
  assert.equal((await post('/auth/security/notifications',{action:'save',webhook:url,password:pw,events:'mcp',enabled:'yes',csrf:status.csrf},cookie)).status,302);
  const before=relay.store.db.prepare('SELECT sealed,enabled,selected FROM security_discord WHERE id=1').get();
  assert.equal((await post('/auth/security/notifications',{action:'targets',csrf:status.csrf},cookie)).status,302);
  const after=relay.store.db.prepare('SELECT sealed,enabled,selected FROM security_discord WHERE id=1').get();
  assert.equal(after.sealed,before.sealed);assert.equal(after.enabled,before.enabled);assert.deepEqual(JSON.parse(after.selected),[]);
 }finally{relay.http.closeAllConnections();await relay.close();}
});

test('Discord alert link is derived from the configured public URL and omitted otherwise',async()=>{
 const db=new DatabaseSync(':memory:'),secret=randomBytes(32).toString('hex'),calls=[];
 const send=async(u,init)=>{calls.push({url:String(u),init});return new Response(null,{status:204});};
 let a=new DiscordAlerts(db,secret,send,{publicUrl:'https://relay.example'});
 a.save(url,false,['pair']);assert.equal(await a.test(),true);
 let fields=JSON.parse(calls.at(-1).init.body).embeds[0].fields;
 assert.deepEqual(fields.map(f=>f.name),['발생 시각 (KST)','보안 관리']);
 assert.equal(fields[1].value,'https://relay.example/auth/security');
 assert.ok(!/mai-rdc|duckdns/i.test(calls.at(-1).init.body));a.close();
 for(const options of [undefined,{publicUrl:''},{publicUrl:'http://127.0.0.1:3000'},{publicUrl:'http://localhost:3000'},{publicUrl:'not a url'},{publicUrl:'ftp://relay.example'}]){
  a=new DiscordAlerts(db,secret,send,options);a.save(url,false,['pair']);assert.equal(await a.test(),true);
  fields=JSON.parse(calls.at(-1).init.body).embeds[0].fields;
  assert.deepEqual(fields.map(f=>f.name),['발생 시각 (KST)'],JSON.stringify(options));a.close();
 }
 a.remove();db.close();
});

test('Discord delivery failures log safe diagnostics and honor Retry-After',async()=>{
 const db=new DatabaseSync(':memory:'),secret=randomBytes(32).toString('hex'),logs=[],calls=[];
 const log=(level,msg)=>logs.push({level,msg});
 let reply=()=>new Response(null,{status:404});
 const send=async(u,init)=>{calls.push({url:String(u),init});return reply();};
 const a=new DiscordAlerts(db,secret,send,{log});
 a.save(url,false,['pair']);
 assert.equal(await a.test(),false);assert.equal(a.view().lastStatus,'failed');
 assert.ok(logs.some(x=>x.level==='warn'&&/status=404/.test(x.msg)),JSON.stringify(logs));
 reply=()=>{const e=new Error('socket hang up');e.name='TimeoutError';throw e;};
 assert.equal(await a.test(),false);
 assert.ok(logs.some(x=>x.level==='warn'&&/error=TimeoutError/.test(x.msg)),JSON.stringify(logs));
 reply=()=>{const e=new TypeError('fetch failed');e.cause={code:'ENOTFOUND'};throw e;};
 assert.equal(await a.test(),false);
 assert.ok(logs.some(x=>x.level==='warn'&&/error=TypeError code=ENOTFOUND/.test(x.msg)),JSON.stringify(logs));
 reply=()=>new Response(null,{status:429,headers:{'retry-after':'30'}});
 const before=calls.length;
 assert.equal(await a.test(),false);assert.equal(a.view().lastStatus,'limited');
 assert.ok(logs.some(x=>x.level==='warn'&&/status=429/.test(x.msg)),JSON.stringify(logs));
 assert.equal(calls.length,before+1);
 assert.equal(await a.test(),false);assert.equal(calls.length,before+1);
 const serialized=JSON.stringify(logs);
 assert.ok(!serialized.includes('discord.com')&&!serialized.includes('fixture_')&&!serialized.includes('webhooks'));
 a.remove();a.close();db.close();
});

test('burst of MCP auth failures triggers a Discord alert while audit rows stay throttled',async()=>{
 const pw=randomBytes(24).toString('hex'),secret=randomBytes(32).toString('hex'),webhookCalls=[];
 const realFetch=globalThis.fetch;
 globalThis.fetch=async(u,init)=>{
  if(String(u).startsWith('https://discord.com/api/webhooks/')){webhookCalls.push({url:String(u),init});return new Response(null,{status:204});}
  return realFetch(u,init);
 };
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'https://relay.example',trustProxy:false,dbFile:':memory:',sessionSecret:secret,adminUser:'fixture',adminPassword:pw,relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
 const base='http://127.0.0.1:'+relay.http.address().port;
 try{
  const login=await realFetch(base+'/auth/login',{method:'POST',redirect:'manual',body:new URLSearchParams({username:'fixture',password:pw,returnTo:'/auth/security'})});
  assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0];
  const status=await (await realFetch(base+'/api/session/status',{headers:{cookie}})).json();
  const save=await realFetch(base+'/auth/security/notifications',{method:'POST',redirect:'manual',headers:{cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({action:'save',webhook:url,password:pw,events:'mcp',enabled:'yes',csrf:status.csrf})});
  assert.equal(save.status,302);
  for(let i=0;i<6;i++){const r=await realFetch(base+'/mcp',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});assert.equal(r.status,401);await r.arrayBuffer();}
  await new Promise(r=>setTimeout(r,50));
  assert.equal(webhookCalls.length,1);
  const payload=JSON.parse(webhookCalls[0].init.body);
  assert.match(payload.embeds[0].title,/MCP 인증 반복 실패/);
  assert.match(payload.embeds[0].description,/5건/);
  assert.deepEqual(payload.embeds[0].fields.map(f=>f.name),['발생 시각 (KST)','보안 관리']);
  assert.equal(payload.embeds[0].fields[1].value,'https://relay.example/auth/security');
  assert.ok(!/mai-rdc|duckdns/i.test(webhookCalls[0].init.body));
  const rows=relay.store.db.prepare("select count(*) n from security_events where event='mcp_auth_failed'").get().n;
  assert.equal(rows,1);
  for(let i=0;i<6;i++){const r=await realFetch(base+'/mcp',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});await r.arrayBuffer();}
  await new Promise(r=>setTimeout(r,50));
  assert.equal(webhookCalls.length,1);
 }finally{globalThis.fetch=realFetch;relay.http.closeAllConnections();await relay.close();}
});

test('repository source has no hardcoded stale relay domain',async()=>{
 const {readdir,readFile}=await import('node:fs/promises'),{join}=await import('node:path'),{fileURLToPath}=await import('node:url');
 const root=fileURLToPath(new URL('../../../',import.meta.url));
 const skipDirs=new Set(['node_modules','.git','dist','test','.agent-package','dist-pack']);
 const skipExt=/\.(?:tgz|gz|zip|png|jpe?g|gif|ico|pdf|exe|dll|woff2?)$/i;
 const stale=/mai-rdc\.duckdns\.org/i;
 let scanned=0;
 async function* walk(dir){
  for(const e of await readdir(dir,{withFileTypes:true})){
   if(e.isDirectory()){if(!skipDirs.has(e.name))yield* walk(join(dir,e.name));continue;}
   if(skipExt.test(e.name))continue;
   yield join(dir,e.name);
  }
 }
 for await(const file of walk(root)){const text=await readFile(file,'utf8');scanned++;assert.ok(!stale.test(text),file);}
 assert.ok(scanned>50,'scanned '+scanned);
});
