import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHmac} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Sessions} from '../dist/auth/sessions.js';
import {buildRelay} from '../dist/app.js';
import {UI_CLIENT_JS} from '../dist/features/ui-client.js';

test('session IDs are opaque and hashed, idle/absolute deadlines and policy apply, old cookies and revoked sessions fail closed',()=>{
 const db=new DatabaseSync(':memory:');let epoch='a';const s=new Sessions('fixture-secret',true,()=>epoch,db);
 const issue=(owner)=>{let cookie,options;s.issue({req:{ip:'127.0.0.1',get:()=> 'Chrome/100'},cookie:(n,v,o)=>{cookie=v;options=o;}},owner);return {req:{cookies:{brc_session:cookie}},cookie,options};};
 try{
  const a=issue('a'),b=issue('a'),c=issue('b');
  assert.match(a.cookie,/^v2\.[A-Za-z0-9_-]{43}$/);assert.equal(a.options.secure,true);assert.equal(a.options.httpOnly,true);assert.equal(a.options.sameSite,'lax');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM browser_sessions WHERE token_hash=?').get(a.cookie).n,0);
  assert.equal(s.list(a.req).length,2);assert.equal(s.list(c.req).length,1);
  assert.equal(s.revoke(a.req,s.status(c.req).id),false);
  assert.equal(s.revokeOthers(a.req),1);assert.equal(s.userId(b.req),null);assert.equal(s.userId(c.req),'b');
  const old='a.'+(Date.now()+3600000);assert.equal(s.userId({cookies:{brc_session:old+'.'+createHmac('sha256','fixture-secret').update(old+'.a').digest('base64url')}}),null);
  assert.equal(s.setPolicy('a',0,999),false);assert.equal(s.setPolicy('a',15,4),true);
  db.prepare('UPDATE browser_sessions SET last_at=? WHERE user_id=?').run(Date.now()-14*60000,'a');
  const before=s.status(a.req).expiresAt;assert.ok(s.touch(a.req));assert.ok(s.status(a.req).expiresAt>before);
  db.prepare('UPDATE browser_sessions SET created_at=? WHERE user_id=?').run(Date.now()-4*3600000-1000,'a');
  assert.equal(s.touch(a.req),false);assert.equal(s.userId(a.req),null);
  const x=issue('a');db.prepare('UPDATE browser_sessions SET last_at=? WHERE user_id=?').run(Date.now()-16*60000,'a');assert.equal(s.userId(x.req),null);
  const next=issue('a');epoch='b';assert.equal(s.userId(next.req),null);
  const many=Array.from({length:11},()=>issue('a'));assert.equal(s.list(many.at(-1).req).length,10);assert.equal(s.userId(many[0].req),null);
  assert.equal(s.revokeAll(many.at(-1).req),10);assert.equal(s.userId(many.at(-1).req),null);
  s.prune();assert.equal(db.prepare('SELECT COUNT(*) n FROM browser_sessions').get().n,0);
 }finally{db.close();}
});

test('browser logout revokes server-side and SSE cannot continue', {timeout:15000}, async()=>{
 const password=randomBytes(18).toString('hex');
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
 await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+relay.http.address().port;
 const get=(p,c='',headers={})=>fetch(base+p,{redirect:'manual',headers:{cookie:c,...headers}});
 const post=(p,body,c='',headers={})=>fetch(base+p,{method:'POST',redirect:'manual',headers:{cookie:c,'content-type':'application/x-www-form-urlencoded',...headers},body:new URLSearchParams(body)});
 const login=async()=>{const r=await post('/auth/login',{username:'fixture',password,returnTo:'/admin'});assert.equal(r.status,302);return r.headers.get('set-cookie').split(';')[0]};
 let abort;
 try{
  const a=await login(),b=await login();
  assert.equal((await get('/api/session/status')).status,401);
  assert.equal((await get('/api/session/status',a,{'sec-fetch-site':'cross-site'})).status,403);
  const st=await (await get('/api/session/status',a)).json(),other=await (await get('/api/session/status',b)).json();
  assert.notEqual(st.id,other.id);assert.ok(st.csrf);
  const owner=relay.store.getUserByName('fixture').id,db=relay.store.db;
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
  const page=await (await get('/auth/security/sessions',a)).text();
  assert.match(page,/현재 세션/);assert.match(page,/로그인 중인 세션 \(2개\)/);assert.ok(!page.includes(a.split('=')[1]));
  assert.equal((await post('/auth/security/sessions',{action:'policy',idle:'15',max:'4',password:'wrong',csrf:st.csrf},a)).status,403);
  assert.equal((await post('/auth/security/sessions',{action:'policy',idle:'15',max:'4',password,csrf:st.csrf},a)).status,200);
  assert.equal(db.prepare('SELECT idle_minutes FROM browser_session_policy WHERE user_id=?').get(owner).idle_minutes,15);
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
 }finally{abort?.abort();await relay.close();}
});

test('persistent session survives reopening the same SQLite database',()=>{
 const dir=mkdtempSync(join(tmpdir(),'brc-session-')),file=join(dir,'db.sqlite');
 let db=new DatabaseSync(file);let token;
 try{
  const s=new Sessions('fixture',true,()=> 'epoch',db);s.setPolicy('fixture',60,24);
  s.issue({req:{ip:'127.0.0.1',get:()=> 'Firefox/100'},cookie:(_n,v)=>{token=v}},'fixture');
  db.close();db=new DatabaseSync(file);
  const restored=new Sessions('fixture',true,()=> 'epoch',db);const req={cookies:{brc_session:token}};
  assert.equal(restored.userId(req),'fixture');assert.deepEqual(restored.policy('fixture'),{idle:60,max:24});
  assert.equal(restored.revokeAll(req),1);assert.equal(restored.userId(req),null);
 }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});
