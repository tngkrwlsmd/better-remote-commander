import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHmac,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Sessions} from '../dist/auth/sessions.js';
import {SecurityState,totp} from '../dist/auth/security.js';
import {buildRelay} from '../dist/app.js';
import {UI_CLIENT_JS} from '../dist/features/ui-client.js';

test('session IDs are opaque and hashed, idle-only deadlines, unlimited policy and revocation apply, old cookies and revoked sessions fail closed',()=>{
 const db=new DatabaseSync(':memory:');let epoch='a';const s=new Sessions('fixture-secret',true,()=>epoch,db);
 const issue=(owner)=>{let cookie,options;s.issue({req:{ip:'127.0.0.1',get:()=> 'Chrome/100'},cookie:(n,v,o)=>{cookie=v;options=o;}},owner);return {req:{cookies:{brc_session:cookie}},cookie,options};};
 try{
  const a=issue('a'),b=issue('a'),c=issue('b');
  assert.match(a.cookie,/^v2\.[A-Za-z0-9_-]{43}$/);assert.equal(a.options.secure,true);assert.equal(a.options.httpOnly,true);assert.equal(a.options.sameSite,'lax');assert.ok(a.options.maxAge>24*3600000);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM browser_sessions WHERE token_hash=?').get(a.cookie).n,0);
  assert.equal(s.list(a.req).length,2);assert.equal(s.list(c.req).length,1);
  assert.equal(s.revoke(a.req,s.status(c.req).id),false);
  assert.equal(s.revokeOthers(a.req),1);assert.equal(s.userId(b.req),null);assert.equal(s.userId(c.req),'b');
  const old='a.'+(Date.now()+3600000);assert.equal(s.userId({cookies:{brc_session:old+'.'+createHmac('sha256','fixture-secret').update(old+'.a').digest('base64url')}}),null);
  assert.equal(s.setPolicy('a',999),false);assert.equal(s.setPolicy('a',15),true);
  db.prepare('UPDATE browser_sessions SET last_at=? WHERE user_id=?').run(Date.now()-14*60000,'a');
  const before=s.status(a.req).expiresAt;assert.ok(s.touch(a.req));assert.ok(s.status(a.req).expiresAt>before);
  db.prepare('UPDATE browser_sessions SET created_at=? WHERE user_id=?').run(Date.now()-4*3600000-1000,'a');
  assert.equal(s.touch(a.req),true);assert.equal(s.userId(a.req),'a'); // Old creation time is not a deadline.
  const x=issue('a');db.prepare('UPDATE browser_sessions SET last_at=? WHERE user_id=? AND id=?').run(Date.now()-16*60000,'a',s.status(x.req).id);assert.equal(s.userId(x.req),null);
  assert.equal(s.setPolicy('a',0),true);
  assert.equal(s.userId(x.req),null); // Do not revive an expired session.
  assert.deepEqual(s.policy('b'),{idle:30});
  db.prepare('UPDATE browser_sessions SET last_at=?,created_at=? WHERE user_id=?').run(Date.now()-365*86400000,Date.now()-365*86400000,'a');
  assert.equal(s.userId(a.req),'a');assert.equal(s.status(a.req).expiresAt,null);
  assert.equal(s.list(a.req)[0].expiresAt,null);assert.ok(!('absoluteAt' in s.status(a.req)));
  let renewed;s.touch(a.req,{cookie:(_n,v,o)=>{renewed={v,o};}});
  assert.equal(renewed.v,a.cookie);assert.equal(renewed.o.maxAge,a.options.maxAge);
  const next=issue('a');epoch='b';assert.equal(s.userId(next.req),null);
  const many=Array.from({length:11},()=>issue('a'));assert.equal(s.list(many.at(-1).req).length,10);assert.equal(s.userId(many[0].req),null);
  assert.equal(s.revokeAll(many.at(-1).req),10);assert.equal(s.userId(many.at(-1).req),null);
  s.prune();assert.equal(db.prepare('SELECT COUNT(*) n FROM browser_sessions').get().n,0);
 }finally{db.close();}
});

test('browser logout revokes server-side and SSE cannot continue', {timeout:60000}, async()=>{
 const password=randomBytes(18).toString('hex'),secret=randomBytes(32).toString('hex');
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:secret,adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+relay.http.address().port;
 const get=(p,c='',headers={})=>fetch(base+p,{redirect:'manual',headers:{cookie:c,...headers}});
 const post=(p,body,c='',headers={})=>fetch(base+p,{method:'POST',redirect:'manual',headers:{cookie:c,'content-type':'application/x-www-form-urlencoded',...headers},body:new URLSearchParams(body)});
 const owner=relay.store.getUserByName('fixture').id,db=relay.store.db;
 const security=new SecurityState(db,secret),seed=randomBytes(20);
 const recovery=security.enable(owner,seed,totp(seed,Math.floor(Date.now()/30000)));
 const login=async(factor)=>{const r=await post('/auth/login',{username:'fixture',password,factor,returnTo:'/brc'});assert.equal(r.status,302);return r.headers.get('set-cookie').split(';')[0]};
 let abort;
 try{
  assert.equal((await post('/auth/login',{username:'fixture',password,returnTo:'/brc'})).status,401);
  const a=await login(recovery[0]),b=await login(recovery[1]);
  assert.equal((await get('/api/session/status')).status,401);
  assert.equal((await get('/api/session/status',a,{'sec-fetch-site':'cross-site'})).status,403);
  const st=await (await get('/api/session/status',a)).json(),other=await (await get('/api/session/status',b)).json();
  assert.notEqual(st.id,other.id);assert.ok(st.csrf);
  db.prepare('UPDATE browser_sessions SET last_at=? WHERE id=?').run(Date.now()-20*60000,st.id);
  const old=(await (await get('/api/session/status',a)).json()).expiresAt;
  assert.equal((await post('/api/session/activity',{csrf:'bad'},a)).status,403);
  assert.equal((await (await get('/api/session/status',a)).json()).expiresAt,old);
  assert.equal((await post('/api/session/activity',{csrf:st.csrf},a)).status,200);
  assert.ok((await (await get('/api/session/status',a)).json()).expiresAt>old);
  assert.equal((await get('/api/activity/security')).status,401);
  db.prepare("INSERT INTO security_events(ts,event,ip,ok) VALUES(?,?,?,?)").run(Date.now(),'fixture_event','192.0.2.42',0);
  const snapshot=await (await get('/api/activity/security?q=192.0.2.42&status=failed',a)).json();
  assert.match(snapshot.rows,/192\.0\.2\.42/);assert.match(snapshot.rows,/auth\/security\/events\/review/);
  assert.doesNotMatch(snapshot.rows,/로그인 성공/);
  const legacy=await get('/auth/security/sessions',a);assert.equal(legacy.status,302);assert.equal(legacy.headers.get('location'),'/auth/security/personal#login-sessions');
  const page=await (await get('/auth/security/personal',a)).text();
  assert.ok(page.indexOf('<h2>이중 인증</h2>')<page.indexOf('id="login-sessions"')&&page.indexOf('id="login-sessions"')<page.indexOf('id="security-events"'));
  assert.doesNotMatch(page,/href="\/auth\/security\/sessions"|사용자 작업 공간/);
  assert.match(page,/현재 세션/);assert.match(page,/로그인 중인 세션 \(2개\)/);assert.ok(!page.includes(a.split('=')[1]));
  assert.match(page,/<option value="0">무제한<\/option>/);
  const sessionSection=page.match(/<section id="login-sessions"[\s\S]*?<\/section>/)[0];
  assert.doesNotMatch(sessionSection,/최대 로그인 유지 시간|name="max"|name="password"|name="factor"/);
  const policy='/auth/security/sessions';
  assert.equal((await post(policy,{action:'policy',idle:'0'},a)).status,403);
  assert.equal((await post(policy,{action:'policy',idle:'0',csrf:st.csrf},a,{origin:'https://evil.invalid'})).status,403);
  assert.equal((await post(policy,{action:'policy',idle:'',csrf:st.csrf},a)).status,400);
  const changed=await post(policy,{action:'policy',idle:'15',csrf:st.csrf},a);assert.equal(changed.status,200);const changedHtml=await changed.text();assert.match(changedHtml,/세션 유지 시간을 저장했습니다/);assert.match(changedHtml,/id="security-events"/);assert.match(changedHtml,/이중 인증/);
  assert.equal(db.prepare('SELECT idle_minutes FROM browser_session_policy WHERE user_id=?').get(owner).idle_minutes,15);
  assert.equal((await post(policy,{action:'policy',idle:'0',csrf:st.csrf},a)).status,200);
  const unlimited=await (await get('/api/session/status',a)).json();
  assert.equal(unlimited.expiresAt,null);assert.ok(!('absoluteAt' in unlimited));
  assert.match(await (await get('/auth/security/personal',a)).text(),/<option value="0" selected>무제한<\/option>/);
  assert.equal((await (await get('/api/session/status',b)).json()).expiresAt,null);
  assert.equal(security.enabled(owner),true);assert.equal(security.recoveryRemaining(owner),6);
  abort=new AbortController();const stream=await fetch(base+'/api/activity/stream?after='+relay.store.activityState(owner).latestId,{headers:{cookie:b},signal:abort.signal});assert.equal(stream.status,200);
  assert.equal((await post('/auth/security/sessions',{action:'revoke',id:other.id,csrf:st.csrf},a)).status,200);
  assert.equal((await get('/api/session/status',b)).status,401);
  const reader=stream.body.getReader(),decoder=new TextDecoder();let received='';
  for(let i=0;i<10;i++){const part=await reader.read();if(part.done)break;received+=decoder.decode(part.value,{stream:true});if(received.includes('event: auth_expired'))break;}
  assert.match(received,/event: auth_expired/);
  assert.equal((await get('/auth/logout',a)).status,200);
  assert.equal((await get('/api/session/status',a)).status,200);
  assert.equal((await post('/auth/logout',{csrf:'bad'},a)).status,403);
  assert.equal((await post('/auth/logout',{csrf:st.csrf},a)).status,302);
  assert.equal((await get('/api/session/status',a)).status,401);
  const script=await (await get('/assets/ui.js')).text();assert.equal(script,UI_CLIENT_JS);assert.doesNotThrow(()=>new Function(script));
 }finally{abort?.abort();relay.http.closeAllConnections();await relay.close();}
});

test('persistent session survives reopening the same SQLite database',()=>{
 const dir=mkdtempSync(join(tmpdir(),'brc-session-')),file=join(dir,'db.sqlite');
 let db=new DatabaseSync(file);let token;
 try{
  const s=new Sessions('fixture',true,()=> 'epoch',db);s.setPolicy('fixture',0);
  s.issue({req:{ip:'127.0.0.1',get:()=> 'Firefox/100'},cookie:(_n,v)=>{token=v}},'fixture');
  db.close();db=new DatabaseSync(file);
  const restored=new Sessions('fixture',true,()=> 'epoch',db);const req={cookies:{brc_session:token}};
  assert.equal(restored.userId(req),'fixture');assert.deepEqual(restored.policy('fixture'),{idle:0});assert.equal(restored.status(req).expiresAt,null);
  assert.equal(restored.revokeAll(req),1);assert.equal(restored.userId(req),null);
 }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});

test('legacy migration retains valid sessions but never resurrects expired sessions',()=>{
 const db=new DatabaseSync(':memory:');
 try{
  db.exec('CREATE TABLE browser_sessions (id TEXT PRIMARY KEY,user_id TEXT NOT NULL,token_hash TEXT UNIQUE NOT NULL,epoch TEXT NOT NULL,created_at INTEGER NOT NULL,last_at INTEGER NOT NULL,ip TEXT NOT NULL,browser TEXT NOT NULL);CREATE TABLE browser_session_policy (user_id TEXT PRIMARY KEY,idle_minutes INTEGER NOT NULL,max_hours INTEGER NOT NULL)');
  db.prepare('INSERT INTO browser_session_policy VALUES(?,?,?)').run('owner',60,4);
  const now=Date.now();
  function insert(id,owner,created,last){
   const token='v2.'+randomBytes(32).toString('base64url');
   db.prepare('INSERT INTO browser_sessions VALUES(?,?,?,?,?,?,?,?)').run(id,owner,createHash('sha256').update(token).digest('hex'),'epoch',created,last,'','');
   return {cookies:{brc_session:token}};
  }
  const valid=insert('valid','owner',now-3600000,now-1000);
  const absolute=insert('absolute','owner',now-5*3600000,now-1000);
  const idle=insert('idle','owner',now-3*3600000,now-61*60000);
  const defaultExpired=insert('default','other',now-13*3600000,now-1000);
  const s=new Sessions('fixture',true,()=> 'epoch',db);
  assert.deepEqual(s.policy('owner'),{idle:60});
  assert.equal(s.userId(valid),'owner');
  for(const req of [absolute,idle,defaultExpired])assert.equal(s.userId(req),null);
  assert.equal(db.prepare('SELECT count(*) n FROM browser_sessions').get().n,1);
  assert.equal(s.setPolicy('owner',0),true);
  db.prepare('UPDATE browser_sessions SET created_at=?,last_at=?').run(now-30*86400000,now-30*86400000);
  const reopened=new Sessions('fixture',true,()=> 'epoch',db);
  assert.equal(reopened.userId(valid),'owner');
  assert.equal(reopened.status(valid).expiresAt,null);
  assert.equal(reopened.setPolicy('owner',15),true);
  assert.equal(reopened.userId(valid),null);
 }finally{db.close();}
});
