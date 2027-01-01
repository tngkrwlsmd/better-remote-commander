import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {WebSocketServer} from 'ws';
import {SqliteStore} from '../../packages/relay/dist/store/sqlite.js';
import {Sessions} from '../../packages/relay/dist/auth/sessions.js';
import {totp} from '../../packages/relay/dist/auth/security.js';
import {createArcWebAuthority} from '../../packages/relay/dist/arc-web.js';
import {createArcAuthority} from 'brc-shared/arc-authority';
import {issueArcCode,redeemArcCode} from '../../packages/relay/dist/features/arc-owner.js';
import {createArcRelay} from './arc-relay.mjs';
const publicBase='https://standalone.example.test';
const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url)));
const hash=s=>createHash('sha256').update(s).digest('hex');
test('single ARC ingress serves independent MFA login, registration, keys, OAuth, and rejects BRC routes',async()=>{
 const arc=new SqliteStore(':memory:'),brc=new SqliteStore(':memory:');
 const u=arc.createUser('owner','fixture-password'),other=arc.createUser('other','other-password');
 const web=createArcWebAuthority(arc,publicBase,'standalone-arc-test-session-secret-unique');
 const seed=randomBytes(20),counter=Math.floor(Date.now()/30000);
 const recovery=web.security.enable(u.id,seed,totp(seed,counter));
 assert.equal(recovery.length,8);
 const authority=createArcAuthority(arc.db,publicBase+'/arc/mcp');
 const relay=createArcRelay({publicBase,oauthIssuer:publicBase+'/arc',catalog,WebSocketServer,web:web.app,query:async(op,...args)=>authority({op,args}),unregisterEnabled:true});
 relay.server.listen(0,'127.0.0.1');await once(relay.server,'listening');
 const base='http://127.0.0.1:'+relay.server.address().port;
 const get=(path,cookie)=>fetch(base+path,{redirect:'manual',headers:cookie?{cookie}:{}});
 const post=(path,body,cookie,origin=publicBase)=>fetch(base+path,{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',origin,...cookie?{cookie}:{}},body:new URLSearchParams(body)});
 try{
  assert.equal((await get('/ready')).status,200);
  assert.equal((await get('/arc/manage','brc_session=v2.'+randomBytes(32).toString('base64url'))).status,302);
  assert.equal((await post('/arc/auth/login',{username:'owner',password:'fixture-password'})).status,401);
  assert.equal((await post('/arc/auth/login',{username:'owner',password:'fixture-password',factor:recovery[0]},undefined,'https://attacker.example')).status,403);
  const login=await post('/arc/auth/login',{username:'owner',password:'fixture-password',factor:recovery[0],returnTo:'/arc/manage'});
  assert.equal(login.status,302);assert.match(login.headers.get('set-cookie'),/^arc_session=.+Path=\/arc;.*HttpOnly.*Secure/);
  const cookie=login.headers.get('set-cookie').split(';')[0],manage=await (await get('/arc/manage?register=1',cookie)).text();
  assert.match(manage,/Android Remote Control \(ARC\)/);assert.doesNotMatch(manage,/Better Remote Commander|href="\/auth\//);
  const csrf=manage.match(/name="csrf" value="([^"]+)"/)[1];
  assert.equal((await post('/arc/manage',{action:'issue',name:'Phone',csrf:'invalid'},cookie)).status,403);
  const issued=await post('/arc/manage',{action:'issue',name:'Phone',csrf},cookie);
  assert.equal(issued.status,200);const html=await issued.text();
  const code=html.match(/id="arc-code" readonly value="([^"]+)"/)[1];
  const enroll=await fetch(base+'/arc/enroll',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code})});
  assert.equal(enroll.status,201);const device=await enroll.json();
  assert.equal(authority({op:'deviceToken',args:[hash(device.token)]}).user_id,u.id);
  assert.equal((await fetch(base+'/arc/enroll',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code})})).status,400);
  const keyPage=await (await get('/arc/auth/apikeys',cookie)).text();
  const keyCsrf=keyPage.match(/name="csrf" value="([^"]+)"/)[1];
  const key=await (await post('/arc/auth/apikeys',{action:'create',name:'fixture',csrf:keyCsrf},cookie)).text();
  const raw=key.match(/id="new-key" readonly value="([^"]+)"/)[1];
  assert.equal(authority({op:'apiKey',args:[hash(raw)]}).userId,u.id);
  assert.equal(brc.db.prepare('SELECT COUNT(*) n FROM api_keys').get().n,0);
  const as=await (await get('/.well-known/oauth-authorization-server/arc')).json();
  assert.equal(as.token_endpoint,publicBase+'/arc/token');
  const prm=await (await get('/.well-known/oauth-protected-resource/arc/mcp')).json();
  assert.deepEqual(prm.authorization_servers,[publicBase+'/arc']);
  for(const path of ['/','/auth/login','/admin','/mcp','/.well-known/oauth-authorization-server','/.well-known/oauth-protected-resource/mcp'])assert.equal((await get(path,cookie)).status,404,path);
  const otherLogin=await post('/arc/auth/login',{username:'other',password:'other-password'}),otherCookie=otherLogin.headers.get('set-cookie').split(';')[0];
  assert.doesNotMatch(await (await get('/arc/manage',otherCookie)).text(),new RegExp(device.device_id));
  const logout=await post('/arc/auth/logout',{csrf},cookie);
  assert.equal(logout.status,302);assert.equal((await get('/arc/manage',cookie)).status,302);
 }finally{await relay.close();arc.close();brc.close();}
});

const base32Decode=(s)=>{const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,value=0;const out=[];for(const c of s){value=(value<<5)|alphabet.indexOf(c);bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;}}return Buffer.from(out);};
test('standalone ARC shell UI ports BRC layout and user management pages without BRC routes',async()=>{
 const arc=new SqliteStore(':memory:');
 const owner=arc.createUser('owner','fixture-password');
 arc.createUser('other','other-password');
 const web=createArcWebAuthority(arc,publicBase,'standalone-arc-shell-test-session-secret');
 const server=web.app.listen(0,'127.0.0.1');await once(server,'listening');
 const base='http://127.0.0.1:'+server.address().port;
 let cookie='';
 const request=async(method,path,{body,c=undefined,headers={}}={})=>{
  const r=await fetch(base+path,{method,redirect:'manual',headers:{...(body?{'content-type':'application/x-www-form-urlencoded',origin:publicBase}:{}),...((c??cookie)?{cookie:c??cookie}:{}),...headers},...(body?{body:new URLSearchParams(body)}:{})});
  return {status:r.status,headers:r.headers,text:await r.text()};
 };
 const get=(path,headers={})=>request('GET',path,{headers});
 const post=(path,body,c=undefined)=>request('POST',path,{body,c});
 const csrfOf=html=>html.match(/name="csrf" value="([^"]+)"/)[1];
 const forbidden=html=>{
  assert.doesNotMatch(html,/Better Remote Commander/);
  assert.doesNotMatch(html,/href="\/auth\//);
  // The topbar switcher may point at the public BRC origin, but this service never serves BRC routes.
  assert.doesNotMatch(html,/href="\/brc(?:\b|\/)/);
  assert.doesNotMatch(html,/href="\/admin(?:\b|\/)/);
  assert.doesNotMatch(html,/\/device\/verify/);
  assert.doesNotMatch(html,/\/brc\/marketplace|\/brc\/skills|\/auth\/links/);
 };
 try{
  const loginPage=await get('/arc/auth/login');assert.equal(loginPage.status,200);
  assert.match(loginPage.text,/<main class="auth" id="main"><div class="auth-card"><div class="brand">Android Remote Control \(ARC\)<\/div>/);
  assert.doesNotMatch(loginPage.text,/class="sidebar"/);forbidden(loginPage.text);
  assert.equal((await post('/arc/auth/login',{username:'owner',password:'wrong-password'})).status,401);
  const login=await post('/arc/auth/login',{username:'owner',password:'fixture-password',returnTo:'/arc/manage'});
  assert.equal(login.status,302);assert.equal(login.headers.get('location'),'/arc/manage');
  cookie=login.headers.get('set-cookie').split(';')[0];
  const manage=await get('/arc/manage');assert.equal(manage.status,200);
  assert.match(manage.text,/<div class="shell" data-workspace="user">/);
  assert.match(manage.text,/class="sidebar"/);assert.match(manage.text,/class="topbar"/);assert.match(manage.text,/class="account-menu"/);
  const managePopover=manage.text.match(/<div class="account-popover">([\s\S]*?)<\/div>/)[1];
  assert.doesNotMatch(managePopover,/내 보안|security\/personal/);
  assert.equal(managePopover,'<a href="/arc/auth/logout">로그아웃</a>');
  assert.match(manage.text,/<summary class="btn secondary">owner<\/summary>/);
  assert.match(manage.text,/<a class="nav-link active" href="\/arc\/manage" aria-current="page">/);
  assert.match(manage.text,/href="\/arc\/auth\/apikeys"/);
  assert.match(manage.text,/href="\/arc\/auth\/connections"/);
  assert.match(manage.text,/href="\/arc\/auth\/security\/personal"/);
  assert.match(manage.text,/Android Remote Control \(ARC\)/);assert.match(manage.text,/ARC 릴레이/);forbidden(manage.text);
  assert.match(manage.text,/<div class="top-right"><a class="btn secondary" href="https:\/\/standalone\.example\.test\/brc">BRC<\/a><a class="btn secondary" href="\/arc\/manage">ARC<\/a>/);
  assert.doesNotMatch(manage.text,/관리자 콘솔/);
  const register=await get('/arc/manage?register=1');assert.equal(register.status,200);
  assert.match(register.text,/<main class="auth" id="main"><div class="auth-card">/);assert.doesNotMatch(register.text,/class="sidebar"/);forbidden(register.text);
  const logoutPage=await get('/arc/auth/logout');assert.equal(logoutPage.status,200);
  assert.match(logoutPage.text,/<main class="auth" id="main">/);assert.match(logoutPage.text,/href="\/arc\/manage">취소</);forbidden(logoutPage.text);
  const keysPage=await get('/arc/auth/apikeys');assert.equal(keysPage.status,200);
  assert.match(keysPage.text,/class="shell"/);assert.match(keysPage.text,/ARC API 키/);forbidden(keysPage.text);
  const kcsrf=csrfOf(keysPage.text);
  const created=await post('/arc/auth/apikeys',{action:'create',name:'shell-key',csrf:kcsrf,days:'30'});
  assert.equal(created.status,200);assert.match(created.text,/id="new-key" readonly value="arc_ak_[A-Za-z0-9_-]{43}"/);
  const raw=created.text.match(/id="new-key" readonly value="([^"]+)"/)[1];
  const listing=await get('/arc/auth/apikeys');assert.match(listing.text,/shell-key/);assert.match(listing.text,new RegExp(raw.slice(0,18)));
  const prefix=raw.slice(0,18);
  const revoked=await post('/arc/auth/apikeys',{action:'revoke',prefix,csrf:csrfOf(listing.text)});
  assert.equal(revoked.status,303);assert.equal(revoked.headers.get('location'),'/arc/auth/apikeys');
  const confirmDel=await get('/arc/auth/apikeys/delete?all=yes');assert.equal(confirmDel.status,200);
  assert.match(confirmDel.text,/class="content narrow"/);assert.match(confirmDel.text,/폐기된 API 키 기록 1개/);forbidden(confirmDel.text);
  const deleted=await post('/arc/auth/apikeys/delete',{all:'yes',confirm:'yes',csrf:csrfOf(confirmDel.text)});
  assert.equal(deleted.status,200);assert.match(deleted.text,/1개를 삭제했습니다/);
  assert.equal(arc.db.prepare('SELECT COUNT(*) n FROM api_keys WHERE prefix=?').get(prefix).n,0);
  const resource=publicBase+'/arc/mcp';
  arc.db.prepare('INSERT INTO oauth_clients(client_id,client_secret,metadata,created_at) VALUES(?,?,?,?)').run('shell-client',null,JSON.stringify({client_name:'Shell Client',redirect_uris:['https://client.example/cb']}),Date.now());
  arc.db.prepare('INSERT INTO oauth_grants(user_id,client_id,resource,first_connected,last_authenticated,last_used,revoked) VALUES(?,?,?,?,?,?,0)').run(owner.id,'shell-client',resource,Date.now(),Date.now(),null);
  const conns=await get('/arc/auth/connections');assert.equal(conns.status,200);
  assert.match(conns.text,/Shell Client/);assert.match(conns.text,/class="shell"/);forbidden(conns.text);
  const disc=await post('/arc/auth/connections/disconnect',{client_id:'shell-client',resource,csrf:csrfOf(conns.text)});
  assert.equal(disc.status,303);assert.equal(disc.headers.get('location'),'/arc/auth/connections');
  assert.equal(arc.db.prepare('SELECT revoked FROM oauth_grants WHERE user_id=? AND client_id=? AND resource=?').get(owner.id,'shell-client',resource).revoked,1);
  const personal=await get('/arc/auth/security/personal');assert.equal(personal.status,200);
  assert.match(personal.text,/class="shell"/);assert.match(personal.text,/id="login-sessions"/);assert.match(personal.text,/id="security-events"/);assert.match(personal.text,/이중 인증/);forbidden(personal.text);
  assert.match(personal.text,/<a class="nav-link active" href="\/arc\/auth\/security\/personal" aria-current="page">/);
  const pcsrf=csrfOf(personal.text);
  const redir=await get('/arc/auth/sessions');assert.equal(redir.status,302);assert.equal(redir.headers.get('location'),'/arc/auth/security/personal#login-sessions');
  const login2=await fetch(base+'/arc/auth/login',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',origin:publicBase},body:new URLSearchParams({username:'owner',password:'fixture-password'})});assert.equal(login2.status,302);
  const cookie2=login2.headers.get('set-cookie').split(';')[0];
  const policy=await post('/arc/auth/sessions',{action:'policy',idle:'60',csrf:pcsrf});assert.equal(policy.status,200);assert.match(policy.text,/세션 유지 시간을 저장했습니다/);
  assert.equal(arc.db.prepare('SELECT idle_minutes FROM browser_session_policy WHERE user_id=?').get(owner.id).idle_minutes,60);
  const others=await post('/arc/auth/sessions',{action:'others',csrf:pcsrf});assert.equal(others.status,200);
  assert.equal((await get('/arc/manage',{cookie:cookie2})).status,302);
  const enroll=await post('/arc/auth/security/personal/enroll',{csrf:pcsrf,password:'fixture-password'});assert.equal(enroll.status,200);
  assert.match(enroll.text,/<main class="auth" id="main">/);assert.match(enroll.text,/\/arc\/auth\/security\/personal\/confirm/);forbidden(enroll.text);
  const seed=enroll.text.match(/등록 키: <code>([A-Z2-7]{32})<\/code>/)[1];
  const code=totp(base32Decode(seed),Math.floor(Date.now()/30000));
  const confirm=await post('/arc/auth/security/personal/confirm',{csrf:pcsrf,factor:code});assert.equal(confirm.status,200);
  assert.match(confirm.text,/id="recovery-codes"/);assert.match(confirm.text,/이중 인증 활성화 완료/);forbidden(confirm.text);
  assert.equal(web.security.enabled(owner.id),true);assert.equal(web.security.recoveryRemaining(owner.id),8);
  const newCookie=confirm.headers.get('set-cookie').split(';')[0];
  const personal2=await get('/arc/auth/security/personal',{cookie:newCookie});assert.equal(personal2.status,200);
  assert.match(personal2.text,/활성화됨 · 남은 복구 코드 8개/);forbidden(personal2.text);
  const logout=await post('/arc/auth/logout',{csrf:csrfOf(personal2.text)},newCookie);assert.equal(logout.status,302);
  assert.equal((await get('/arc/manage',{cookie:newCookie})).status,302);
 }finally{server.closeAllConnections?.();await new Promise(r=>server.close(r));arc.close();}
});

test('ARC admin console is operator only and manages accounts, devices, clients, API keys, security and access policy',async()=>{
 const arc=new SqliteStore(':memory:');
 const admin=arc.createUser('admin','admin-password');
 const member=arc.createUser('member','member-password');
 const web=createArcWebAuthority(arc,publicBase,'standalone-arc-admin-test-session-secret');
 const server=web.app.listen(0,'127.0.0.1');await once(server,'listening');
 const base='http://127.0.0.1:'+server.address().port;
 const call=async(method,path,{body,cookie=''}={})=>{
  const r=await fetch(base+path,{method,redirect:'manual',headers:{...(body?{'content-type':'application/x-www-form-urlencoded',origin:publicBase}:{}),...(cookie?{cookie}:{})},...(body?{body:new URLSearchParams(body)}:{})});
  return {status:r.status,headers:r.headers,text:await r.text()};
 };
 const get=(path,cookie='')=>call('GET',path,{cookie});
 const post=(path,body,cookie='')=>call('POST',path,{body,cookie});
 const csrfOf=html=>html.match(/name="csrf" value="([^"]+)"/)[1];
 const forbidden=html=>{
  assert.doesNotMatch(html,/Better Remote Commander/);
  assert.doesNotMatch(html,/href="\/auth\//);
  assert.doesNotMatch(html,/href="\/brc(?:\b|\/)/);
  assert.doesNotMatch(html,/href="\/admin(?:\b|\/)/);
  assert.doesNotMatch(html,/\/device\/verify/);
  assert.doesNotMatch(html,/\/brc\/marketplace|\/brc\/skills|\/auth\/links/);
 };
 try{
  const adminPaths=['/arc/admin','/arc/admin/accounts','/arc/admin/devices','/arc/admin/clients','/arc/admin/apikeys','/arc/admin/security','/arc/admin/security/access'];
  for(const path of adminPaths){
   const anon=await get(path);assert.equal(anon.status,302,path);
   assert.ok((anon.headers.get('location')??'').startsWith('/arc/auth/login?returnTo='),path);
  }
  assert.equal((await get('/arc/auth/login?returnTo=%2Farc%2Fadmin')).status,200);
  const adminLogin=await post('/arc/auth/login',{username:'admin',password:'admin-password',returnTo:'/arc/admin'});
  assert.equal(adminLogin.status,302);assert.equal(adminLogin.headers.get('location'),'/arc/admin');
  const adminCookie=adminLogin.headers.get('set-cookie').split(';')[0];
  const memberLogin=await post('/arc/auth/login',{username:'member',password:'member-password',returnTo:'/arc/manage'});
  const memberCookie0=memberLogin.headers.get('set-cookie').split(';')[0];
  for(const path of adminPaths)assert.equal((await get(path,memberCookie0)).status,403,path);
  assert.equal((await post('/arc/admin/apikeys/revoke',{csrf:'x',user_id:member.id,prefix:'arc_ak_x',service:'arc'},memberCookie0)).status,403);
  const memberManage=await get('/arc/manage',memberCookie0);assert.equal(memberManage.status,200);
  assert.doesNotMatch(memberManage.text,/href="\/arc\/admin"/);
  const adminManage=await get('/arc/manage',adminCookie);assert.equal(adminManage.status,200);
  assert.match(adminManage.text,/<a class="btn secondary" href="https:\/\/standalone\.example\.test\/brc">BRC<\/a><a class="btn secondary" href="\/arc\/manage">ARC<\/a>/);
  assert.match(adminManage.text,/<a href="\/arc\/admin">관리자 콘솔<\/a>/);
  const adminManagePopover=adminManage.text.match(/<div class="account-popover">([\s\S]*?)<\/div>/)[1];
  assert.doesNotMatch(adminManagePopover,/내 보안|security\/personal/);
  assert.equal(adminManagePopover,'<a href="/arc/admin">관리자 콘솔</a><a href="/arc/auth/logout">로그아웃</a>');
  const dash=await get('/arc/admin',adminCookie);assert.equal(dash.status,200);
  assert.match(dash.text,/<div class="shell" data-workspace="operator">/);
  assert.match(dash.text,/<div class="crumb">관리자 콘솔 \/ <strong>대시보드<\/strong><\/div>/);
  assert.match(dash.text,/<a class="btn secondary" href="https:\/\/standalone\.example\.test\/admin">BRC<\/a><a class="btn secondary" href="\/arc\/admin">ARC<\/a>/);
  assert.match(dash.text,/<a href="\/arc\/manage">사용자 작업 공간<\/a>/);
  const dashPopover=dash.text.match(/<div class="account-popover">([\s\S]*?)<\/div>/)[1];
  assert.doesNotMatch(dashPopover,/내 보안|security\/personal/);
  assert.equal(dashPopover,'<a href="/arc/manage">사용자 작업 공간</a><a href="/arc/auth/logout">로그아웃</a>');
  assert.match(dash.text,/<summary class="btn secondary">admin <span class="pill ok">관리자<\/span><\/summary>/);
  for(const href of ['/arc/admin/accounts','/arc/admin/devices','/arc/admin/clients','/arc/admin/apikeys','/arc/admin/security'])assert.ok(dash.text.includes('href="'+href+'"'),href);
  assert.match(dash.text,/<h1>대시보드<\/h1>/);
  assert.match(dash.text,/<div class="grid admin-stats section"><a class="panel stat" href="\/arc\/admin\/accounts"><span class="muted">사용자 계정<\/span><strong>2<\/strong><\/a><a class="panel stat" href="\/arc\/admin\/devices"><span class="muted">ARC 등록 기기<\/span><strong>0<\/strong><\/a><a class="panel stat" href="\/arc\/admin\/clients"><span class="muted">OAuth 클라이언트<\/span><strong>0<\/strong><\/a><a class="panel stat" href="\/arc\/admin\/apikeys"><span class="muted">전체 API 키<\/span><strong>0<\/strong><\/a><\/div>/);
  assert.match(dash.text,/<div class="device-grid section"><div class="panel"><div class="section-head"><h2>ARC 기기 현황<\/h2><a href="\/arc\/admin\/devices">전체 보기<\/a><\/div><p>온라인 0대 · 오프라인 0대<\/p><p>등록 활성 0대 · 비활성 0대<\/p><\/div><div class="panel"><div class="section-head"><h2>보안 요약<\/h2><a href="\/arc\/admin\/security">전체 보기<\/a><\/div><p class="ok">최근 24시간 확인이 필요한 차단 \/ 실패 기록 0건<\/p><div class="table-wrap"><table><thead><tr><th>시간 \(KST\)<\/th><th>이벤트<\/th><th>IP<\/th><th>결과<\/th><\/tr><\/thead>/);
  assert.doesNotMatch(dash.text,/관리자 대시보드/);
  forbidden(dash.text);
  // accounts
  const accounts=await get('/arc/admin/accounts',adminCookie);assert.equal(accounts.status,200);
  assert.match(accounts.text,/member/);assert.match(accounts.text,/일반 사용자/);assert.match(accounts.text,/href="\/arc\/admin\/accounts\/confirm\?id=/);forbidden(accounts.text);
  const confirmDisable=await get('/arc/admin/accounts/confirm?id='+encodeURIComponent(member.id)+'&action=disable',adminCookie);
  assert.equal(confirmDisable.status,200);assert.match(confirmDisable.text,/계정 비활성화/);forbidden(confirmDisable.text);
  const disabled=await post('/arc/admin/accounts/confirm',{csrf:csrfOf(confirmDisable.text),id:member.id,action:'disable',confirm:'yes'},adminCookie);
  assert.equal(disabled.status,303);assert.equal(disabled.headers.get('location'),'/arc/admin/accounts');
  assert.equal(arc.db.prepare('SELECT state FROM account_restrictions WHERE user_id=?').get(member.id).state,'disabled');
  assert.equal((await get('/arc/manage',memberCookie0)).status,302);
  const confirmEnable=await get('/arc/admin/accounts/confirm?id='+encodeURIComponent(member.id)+'&action=enable',adminCookie);
  const enabled=await post('/arc/admin/accounts/confirm',{csrf:csrfOf(confirmEnable.text),id:member.id,action:'enable',confirm:'yes'},adminCookie);
  assert.equal(enabled.status,303);assert.equal(arc.db.prepare('SELECT state FROM account_restrictions WHERE user_id=?').get(member.id),undefined);
  const relogin=await post('/arc/auth/login',{username:'member',password:'member-password',returnTo:'/arc/manage'});
  assert.equal(relogin.status,302);const memberCookie=relogin.headers.get('set-cookie').split(';')[0];
  assert.equal((await get('/arc/admin/accounts/confirm?id='+encodeURIComponent(admin.id)+'&action=disable',adminCookie)).status,403);
  assert.equal((await post('/arc/admin/accounts/confirm',{csrf:csrfOf(confirmEnable.text),id:member.id,action:'disable',confirm:'no'},adminCookie)).status,400);
  // devices
  const phone=redeemArcCode(arc.db,issueArcCode(arc.db,member.id,'Test Phone','phone'));assert.ok(phone);
  const devices=await get('/arc/admin/devices',adminCookie);assert.equal(devices.status,200);
  assert.match(devices.text,/Test Phone/);assert.match(devices.text,/member/);assert.match(devices.text,/미확인/);forbidden(devices.text);
  const delConfirm=await get('/arc/admin/devices/delete?device_id='+encodeURIComponent(phone.device_id),adminCookie);
  assert.equal(delConfirm.status,200);assert.match(delConfirm.text,/ARC 기기 등록 해제/);assert.match(delConfirm.text,/Test Phone/);forbidden(delConfirm.text);
  assert.equal((await post('/arc/admin/devices/delete',{csrf:csrfOf(delConfirm.text),device_id:phone.device_id,confirm:'yes'},adminCookie)).status,303);
  assert.equal(arc.db.prepare('SELECT 1 FROM arc_reverse_devices WHERE device_id=?').get(phone.device_id),undefined);
  // OAuth clients
  const resource=publicBase+'/arc/mcp';
  arc.db.prepare('INSERT INTO oauth_clients(client_id,client_secret,metadata,created_at) VALUES(?,?,?,?)').run('admin-client',null,JSON.stringify({client_name:'Admin Client',redirect_uris:['https://client.example/cb']}),Date.now());
  arc.db.prepare('INSERT INTO oauth_grants(user_id,client_id,resource,first_connected,last_authenticated,last_used,revoked) VALUES(?,?,?,?,?,?,0)').run(member.id,'admin-client',resource,Date.now(),Date.now(),null);
  const clients=await get('/arc/admin/clients',adminCookie);assert.equal(clients.status,200);
  assert.match(clients.text,/Admin Client/);assert.match(clients.text,/admin-client/);assert.match(clients.text,/member/);assert.match(clients.text,/\/arc\/admin\/clients\/disconnect/);forbidden(clients.text);
  const cc=csrfOf(clients.text);
  assert.equal((await post('/arc/admin/clients/status',{csrf:cc,client_id:'admin-client',status:'disable'},adminCookie)).status,303);
  assert.equal(arc.oauthClientDisabled('admin-client'),true);
  assert.equal((await post('/arc/admin/clients/status',{csrf:cc,client_id:'admin-client',status:'enable'},adminCookie)).status,303);
  assert.equal(arc.oauthClientDisabled('admin-client'),false);
  arc.db.prepare('UPDATE oauth_grants SET revoked=0 WHERE user_id=? AND client_id=?').run(member.id,'admin-client');
  assert.equal((await post('/arc/admin/clients/disconnect',{csrf:cc,user_id:member.id,client_id:'admin-client',resource},adminCookie)).status,303);
  assert.equal(arc.db.prepare('SELECT revoked FROM oauth_grants WHERE user_id=? AND client_id=?').get(member.id,'admin-client').revoked,1);
  const verifier=randomBytes(32).toString('base64url'),challenge=createHash('sha256').update(verifier).digest('base64url');
  const authorizeUrl=publicBase+'/arc/authorize?'+new URLSearchParams({response_type:'code',client_id:'recovered-client',redirect_uri:'https://new.example/cb',code_challenge:challenge,code_challenge_method:'S256',resource});
  const review=await get('/arc/admin/clients?authorize='+encodeURIComponent(authorizeUrl),adminCookie);
  assert.equal(review.status,200);assert.match(review.text,/이 콜백 주소를 승인하시겠습니까/);forbidden(review.text);
  const importCsrf=csrfOf(review.text);
  assert.equal((await post('/arc/admin/clients/import',{csrf:importCsrf,authorization_url:authorizeUrl,client_name:'Recovered',password:'wrong',trust:'yes'},adminCookie)).status,403);
  const imported=await post('/arc/admin/clients/import',{csrf:importCsrf,authorization_url:authorizeUrl,client_name:'Recovered',password:'admin-password',trust:'yes'},adminCookie);
  assert.equal(imported.status,303);assert.equal(imported.headers.get('location'),authorizeUrl);
  assert.ok(arc.getClient('recovered-client'));assert.match(arc.getClient('recovered-client').metadata,/new\.example\/cb/);
  assert.equal((await post('/arc/admin/clients/delete',{csrf:cc,client_id:'recovered-client'},adminCookie)).status,303);
  assert.equal(arc.getClient('recovered-client'),undefined);
  // all API keys
  const key=arc.createApiKey(member.id,'admin-test-key','arc',Date.now()+86400000);
  const keyPage=await get('/arc/admin/apikeys',adminCookie);assert.equal(keyPage.status,200);
  assert.match(keyPage.text,/admin-test-key/);assert.match(keyPage.text,/member/);assert.match(keyPage.text,/\/arc\/admin\/apikeys\/revoke/);forbidden(keyPage.text);
  const kcsrf=csrfOf(keyPage.text);
  assert.equal((await post('/arc/admin/apikeys/revoke',{csrf:kcsrf,user_id:member.id,prefix:key.prefix,service:'arc'},adminCookie)).status,303);
  assert.equal(arc.db.prepare('SELECT revoked FROM api_keys WHERE prefix=?').get(key.prefix).revoked,1);
  const keyDeleteConfirm=await get('/arc/admin/apikeys/delete?all=yes',adminCookie);
  assert.equal(keyDeleteConfirm.status,200);assert.match(keyDeleteConfirm.text,/폐기된 API 키 기록 1개/);forbidden(keyDeleteConfirm.text);
  assert.equal((await post('/arc/admin/apikeys/delete',{csrf:csrfOf(keyDeleteConfirm.text),all:'yes',confirm:'yes'},adminCookie)).status,303);
  assert.equal(arc.db.prepare('SELECT COUNT(*) n FROM api_keys WHERE prefix=?').get(key.prefix).n,0);
  assert.equal((await get('/arc/admin/apikeys/delete',adminCookie)).status,400);
  // security and access policy
  await post('/arc/auth/login',{username:'member',password:'wrong-password'});
  const sec=await get('/arc/admin/security',adminCookie);assert.equal(sec.status,200);
  assert.match(sec.text,/서버 보안 관리/);assert.match(sec.text,/보안 이벤트/);assert.match(sec.text,/로그인 실패/);assert.match(sec.text,/\/arc\/admin\/security\/access/);forbidden(sec.text);
  const eventRow=arc.db.prepare("SELECT id FROM security_events WHERE event='login_failed' ORDER BY id DESC LIMIT 1").get();assert.ok(eventRow);
  const reviewed=await post('/arc/admin/security/events/review',{csrf:csrfOf(sec.text),event_id:String(eventRow.id),review:'check',return_to:'/arc/admin/security?status=failed'},adminCookie);
  assert.equal(reviewed.status,303);assert.equal(reviewed.headers.get('location'),'/arc/admin/security?status=failed');
  assert.equal(arc.db.prepare('SELECT review FROM security_events WHERE id=?').get(eventRow.id).review,'check');
  const accessDevice=redeemArcCode(arc.db,issueArcCode(arc.db,member.id,'Access Phone','phone'));assert.ok(accessDevice);
  const access=await get('/arc/admin/security/access',adminCookie);assert.equal(access.status,200);
  assert.match(access.text,/OAuth 클라이언트 접근 권한/);assert.match(access.text,/Admin Client/);assert.ok(access.text.includes('value="arc:'+accessDevice.device_id+'"'));forbidden(access.text);
  const acsrf=csrfOf(access.text);
  assert.equal((await post('/arc/admin/security/access',{csrf:acsrf,client_id:'admin-client',mode:'read',password:'wrong',device_ids:'arc:'+accessDevice.device_id},adminCookie)).status,403);
  const saved=await post('/arc/admin/security/access',{csrf:acsrf,client_id:'admin-client',mode:'read',password:'admin-password',device_ids:'arc:'+accessDevice.device_id},adminCookie);
  assert.equal(saved.status,200);assert.match(saved.text,/접근 정책을 저장했습니다/);
  const policy=arc.db.prepare("SELECT mode,device_ids FROM security_service_access WHERE client_id='admin-client' AND service='arc'").get();
  assert.equal(policy.mode,'read');assert.deepEqual(JSON.parse(policy.device_ids),['arc:'+accessDevice.device_id]);
 }finally{server.closeAllConnections?.();await new Promise(r=>server.close(r));arc.close();}
});

test('ARC admin topbar uses the configured BRC admin origin',async()=>{
 const previous=process.env.ARC_BRC_ADMIN_ORIGIN;
 process.env.ARC_BRC_ADMIN_ORIGIN='https://admin.example.test:8443/ignored';
 try{
  const arc=new SqliteStore(':memory:');arc.createUser('admin','admin-password');
  const web=createArcWebAuthority(arc,publicBase,'standalone-arc-admin-origin-test-secret');
  const server=web.app.listen(0,'127.0.0.1');await once(server,'listening');
  const base='http://127.0.0.1:'+server.address().port;
  const login=await fetch(base+'/arc/auth/login',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',origin:publicBase},body:new URLSearchParams({username:'admin',password:'admin-password',returnTo:'/arc/admin'})});
  const cookie=login.headers.get('set-cookie').split(';')[0];
  const html=await (await fetch(base+'/arc/admin',{headers:{cookie}})).text();
  assert.match(html,/<a class="btn secondary" href="https:\/\/admin\.example\.test:8443\/admin">BRC<\/a><a class="btn secondary" href="\/arc\/admin">ARC<\/a>/);
  server.closeAllConnections?.();await new Promise(r=>server.close(r));arc.close();
 }finally{if(previous===undefined)delete process.env.ARC_BRC_ADMIN_ORIGIN;else process.env.ARC_BRC_ADMIN_ORIGIN=previous;}
});

test('ARC user connection access management uses the shared UI, stays within the user own grants and devices, and updates enforced policy', async () => {
 const arc = new SqliteStore(':memory:');
 const owner = arc.createUser('owner', 'fixture-password'), other = arc.createUser('other', 'other-password');
 const web = createArcWebAuthority(arc, publicBase, 'standalone-arc-connections-test-secret');
 const server = web.app.listen(0, '127.0.0.1'); await once(server, 'listening');
 const base = 'http://127.0.0.1:' + server.address().port;
 const call = async (method, path, { body, cookie = '', headers = {} } = {}) => {
  const r = await fetch(base + path, { method, redirect: 'manual', headers: { ...(body ? { 'content-type': 'application/x-www-form-urlencoded', origin: publicBase } : {}), ...(cookie ? { cookie } : {}), ...headers }, ...(body ? { body: new URLSearchParams(body) } : {}) });
  return { status: r.status, headers: r.headers, text: await r.text() };
 };
 const get = (path, cookie = '') => call('GET', path, { cookie });
 const post = (path, body, cookie = '', headers = {}) => call('POST', path, { body, cookie, headers });
 const csrfOf = (html) => html.match(/name="csrf" value="([^"]+)"/)[1];
 const rowFor = (html, id) => html.split('<tr>').find((row) => row.includes(id));
 try {
  const login = await post('/arc/auth/login', { username: 'owner', password: 'fixture-password', returnTo: '/arc/auth/connections' });
  assert.equal(login.status, 302);
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const otherLogin = await post('/arc/auth/login', { username: 'other', password: 'other-password', returnTo: '/arc/manage' });
  const otherCookie = otherLogin.headers.get('set-cookie').split(';')[0];
  const phone = redeemArcCode(arc.db, issueArcCode(arc.db, owner.id, 'Owner Phone', 'phone'));
  const tablet = redeemArcCode(arc.db, issueArcCode(arc.db, owner.id, 'Owner Tablet', 'tablet'));
  const foreign = redeemArcCode(arc.db, issueArcCode(arc.db, other.id, 'Other Phone', 'phone'));
  const resource = publicBase + '/arc/mcp';
  const add = (id, name, restricted = true) => arc.insertClient({ client_id: id, client_secret: null, metadata: JSON.stringify({ client_name: name, redirect_uris: ['https://client.example/cb'] }), created_at: Date.now() }, restricted);
  add('arc-own', 'ARC Own'); arc.recordOAuthConnection(owner.id, 'arc-own', resource);
  add('arc-other', 'ARC Other'); arc.recordOAuthConnection(other.id, 'arc-other', resource);
  add('arc-shared', 'ARC Shared'); arc.recordOAuthConnection(owner.id, 'arc-shared', resource); arc.recordOAuthConnection(other.id, 'arc-shared', resource);
  add('arc-legacy', 'ARC Legacy', false); arc.recordOAuthConnection(owner.id, 'arc-legacy', resource);
  const rawToken = 'arc_at_' + randomBytes(32).toString('base64url');
  arc.db.prepare("INSERT INTO tokens(token_hash,kind,client_id,user_id,scopes,resource,expires_at,created_at,revoked) VALUES(?,'access',?,?,'mcp:tools',?,?,?,0)").run(hash(rawToken), 'arc-own', owner.id, resource, Date.now() + 3600000, Date.now());

  const conns = await get('/arc/auth/connections', cookie);
  assert.equal(conns.status, 200);
  assert.match(conns.text, /접근 권한/);
  assert.match(conns.text, /action="\/arc\/auth\/connections\/access"/);
  assert.match(conns.text, /name="mode" aria-label="접근 수준"/);
  assert.match(conns.text, /data-device-selection="all"[^>]*>전체 선택/);
  assert.match(conns.text, /data-device-selection="none"[^>]*>전체 해제/);
  assert.ok(conns.text.includes('value="arc:' + phone.device_id + '"'));
  assert.ok(conns.text.includes('value="arc:' + tablet.device_id + '"'));
  assert.ok(!conns.text.includes('value="arc:' + foreign.device_id + '"'));
  assert.match(rowFor(conns.text, 'arc-own'), /action="\/arc\/auth\/connections\/access"/);
  assert.match(rowFor(conns.text, 'arc-legacy'), /기존 설정이 없는 클라이언트입니다/);
  assert.match(rowFor(conns.text, 'arc-shared'), /다른 사용자와 공유된 클라이언트는 관리자만 변경 가능합니다\./);
  assert.doesNotMatch(rowFor(conns.text, 'arc-shared'), /action="\/arc\/auth\/connections\/access"/);
  assert.equal(rowFor(conns.text, 'arc-other'), undefined);
  assert.equal((await call('POST', '/auth/connections/access', { body: { csrf: 'x' }, cookie })).status, 404);
  const csrf = csrfOf(conns.text);

  let r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-other', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 403);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-shared', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 403); assert.match(r.text, /다른 사용자와 공유된 클라이언트는 관리자만 변경 가능합니다\./);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', device_ids: 'arc:' + foreign.device_id }, cookie);
  assert.equal(r.status, 400);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', device_ids: phone.device_id }, cookie);
  assert.equal(r.status, 400);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', service: 'brc', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 400);
  r = await post('/arc/auth/connections/access', { csrf: 'invalid', client_id: 'arc-own', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 403);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie, { origin: 'https://evil.example' });
  assert.equal(r.status, 403);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie, { 'sec-fetch-site': 'cross-site' });
  assert.equal(r.status, 403);
  r = await post('/arc/auth/connections/access', { csrf: 'x', client_id: 'arc-own', mode: 'read' }, otherCookie);
  assert.equal(r.status, 403);
  assert.equal(arc.db.prepare("SELECT COUNT(*) AS n FROM security_service_access WHERE client_id IN ('arc-own','arc-other','arc-shared')").get().n, 0);

  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 303); assert.equal(r.headers.get('location'), '/arc/auth/connections?saved=1');
  const saved = arc.db.prepare("SELECT mode,device_ids FROM security_service_access WHERE client_id='arc-own' AND service='arc'").get();
  assert.equal(saved.mode, 'read'); assert.deepEqual(JSON.parse(saved.device_ids), ['arc:' + phone.device_id]);
  assert.ok(Number(arc.db.prepare("SELECT COUNT(*) AS n FROM security_events WHERE event='oauth_access_policy_changed' AND ok=1").get().n) >= 1);
  const authority = createArcAuthority(arc.db, resource);
  let access = authority({ op: 'access', args: [hash(rawToken)] });
  assert.equal(access.policy.mode, 'read'); assert.deepEqual(JSON.parse(access.policy.device_ids), ['arc:' + phone.device_id]);
  assert.match((await get('/arc/auth/connections?saved=1', cookie)).text, /접근 권한을 저장했습니다\./);

  const fullForm = new URLSearchParams({ csrf, client_id: 'arc-own', mode: 'full' });
  fullForm.append('device_ids', 'arc:' + phone.device_id); fullForm.append('device_ids', 'arc:' + tablet.device_id);
  const widened = await fetch(base + '/arc/auth/connections/access', { method: 'POST', redirect: 'manual', headers: { cookie, 'content-type': 'application/x-www-form-urlencoded', origin: publicBase }, body: fullForm });
  assert.equal(widened.status, 303);
  access = authority({ op: 'access', args: [hash(rawToken)] });
  assert.equal(access.policy.mode, 'full'); assert.deepEqual(JSON.parse(access.policy.device_ids), ['arc:' + phone.device_id, 'arc:' + tablet.device_id]);

  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-legacy', mode: 'full', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 303);
  const legacy = arc.db.prepare("SELECT mode,device_ids FROM security_service_access WHERE client_id='arc-legacy' AND service='arc'").get();
  assert.equal(legacy.mode, 'full'); assert.deepEqual(JSON.parse(legacy.device_ids), ['arc:' + phone.device_id]);

  arc.revokeOAuthGrant(owner.id, 'arc-own', resource);
  const revoked = await get('/arc/auth/connections', cookie);
  assert.match(rowFor(revoked.text, 'arc-own'), /연결 해제/);
  assert.doesNotMatch(rowFor(revoked.text, 'arc-own'), /action="\/arc\/auth\/connections\/access"/);
  r = await post('/arc/auth/connections/access', { csrf, client_id: 'arc-own', mode: 'read', device_ids: 'arc:' + phone.device_id }, cookie);
  assert.equal(r.status, 400);
 } finally { server.closeAllConnections?.(); await new Promise((resolve) => server.close(resolve)); arc.close(); }
});


test('ARC private listener isolates management, keeps operator checks and validates the submitting origin',async()=>{
 const store=new SqliteStore(':memory:');
 const privateOrigin=publicBase+':8443';
 const web=createArcWebAuthority(store,publicBase,randomBytes(32).toString('hex'),privateOrigin);
 const pass=randomBytes(18).toString('hex');
 store.createUser('admin',pass);
 store.createUser('member',pass);
 const relay=createArcRelay({publicBase,oauthIssuer:publicBase+'/arc',catalog,WebSocketServer,web:web.app,privateWeb:web.privateApp,query:async()=>true});
 const listen=async server=>{server.listen(0,'127.0.0.1');await once(server,'listening');return 'http://127.0.0.1:'+server.address().port;};
 try{
  const pub=await listen(relay.server),priv=await listen(relay.privateServer);
  const request=(url,path,cookie='',body,origin=privateOrigin)=>fetch(url+path,{redirect:'manual',method:body?'POST':'GET',headers:{cookie,origin,...(body?{'content-type':'application/x-www-form-urlencoded'}:{})},body:body?new URLSearchParams(body):undefined});
  const login=async (username)=>{
   const r=await request(priv,'/arc/auth/login','',{username,password:pass,returnTo:'/arc/admin'});
   assert.equal(r.status,302);assert.equal(r.headers.get('location'),'/arc/admin');
   return r.headers.get('set-cookie').split(';')[0];
  };
  assert.equal((await request(priv,'/arc/admin')).status,302);
  assert.equal((await request(priv,'/arc/assets/ui.js')).status,200);
  for(const path of ['/arc/mcp','/arc/enroll','/arc/connect','/arc/token'])assert.equal((await request(priv,path)).status,404);
  const member=await login('member'),admin=await login('admin');
  assert.equal((await request(priv,'/arc/admin',member)).status,403);
  for(const path of ['/arc/admin','/arc/admin/','/arc/admin/accounts','/arc/admin/security/access','/arc/admin/clients','/arc/admin/devices','/arc/admin/apikeys']){
   assert.equal((await request(pub,path,admin)).status,403);
   assert.equal((await request(pub,path,'')).status,403);
   assert.equal((await request(priv,path,admin)).status,200);
  }
  const page=await (await request(priv,'/arc/admin/security/access',admin)).text();
  assert.ok(page.includes('href="'+publicBase+'/arc/manage"'));
  assert.ok((await (await request(pub,'/arc/manage',admin)).text()).includes('href="'+privateOrigin+'/arc/admin"'));
  const logout=await (await request(priv,'/arc/auth/logout',admin)).text();
  const csrf=logout.match(/name="csrf" value="([^"]+)"/)?.[1];assert.ok(csrf);
  assert.equal((await request(pub,'/arc/admin/clients/status',admin,{csrf},publicBase)).status,403);
  assert.equal((await request(priv,'/arc/admin/clients/status',admin,{csrf},publicBase)).status,403);
  assert.equal((await request(priv,'/arc/admin/clients/status',admin,{})).status,403);
  assert.equal((await request(priv,'/arc/auth/logout',admin,{csrf})).status,302);
  assert.equal((await request(priv,'/arc/admin',admin)).status,302);
 }finally{await relay.close();store.close();}
});
