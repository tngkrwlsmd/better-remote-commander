import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync,rmSync,readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { WebSocket,WebSocketServer } from 'ws';
import { buildRelay } from '../dist/app.js';
import { startArcAuth } from '../dist/features/arc-auth.js';
import { arcAuthClient } from 'brc-shared/arc-auth-rpc';
import { issueArcCode,redeemArcCode } from '../dist/features/arc-owner.js';
import { createReverseHub } from '../../../deploy/arc-gateway/reverse-hub.mjs';
import { createArcRelay } from '../../../deploy/arc-gateway/arc-relay.mjs';
const listen=async s=>{s.listen(0,'127.0.0.1');await once(s,'listening');return 'http://127.0.0.1:'+s.address().port;};
const hash=s=>createHash('sha256').update(s).digest('hex');
const form=(p,fields,cookie,origin,extra={})=>fetch(p,{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{}),...(origin?{origin}:{}),...extra},body:new URLSearchParams(fields)});
const get=(p,cookie,extra={})=>fetch(p,{redirect:'manual',headers:{...(cookie?{cookie}:{}),...extra}});
const csrf=async(base,cookie)=>{const r=await get(base+'/api/session/status',cookie);assert.equal(r.status,200);return (await r.json()).csrf;};
const login=async(base,name,pw)=>{const r=await form(base+'/auth/login',{username:name,password:pw,returnTo:'/brc'});assert.equal(r.status,302);return r.headers.get('set-cookie').split(';')[0];};
const publicUrl='https://relay.example.test',privateUrl='https://relay.example.test:8443';
const cat=JSON.parse(readFileSync(new URL('../../../deploy/arc-gateway/android-tools.json',import.meta.url),'utf8'));
test('private operator ingress, BRC and ARC account ownership, one-use registration and reverse transport',async()=>{
  process.env.BRC_ARC_REVERSE='1'; process.env.BRC_ARC_ADMIN='1';
  const dir=mkdtempSync(join(tmpdir(),'multiuser-'));
  const dbPath=join(dir,'relay.sqlite');
  const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl,trustProxy:false,dbFile:dbPath,sessionSecret:'isolated-test-session-secret',adminUser:'owner',adminPassword:'owner-test-password',relayVersion:'test',privateAdminPort:0,privateAdminOrigin:privateUrl},()=>{});
  let gateway,hub,wa,wb,auth;
  try{
    const a=relay.store.getUserByName('owner');
    const b=relay.store.createUser('second','second-test-password');
    assert.throws(()=>relay.store.createUser('second','different-password'));
    const pub=await listen(relay.http),priv=await listen(relay.privateHttp);
    // Secure cookies are manually passed in this loopback fixture, not browser TLS.
    const ca=await login(pub,'owner','owner-test-password'),cb=await login(pub,'second','second-test-password');
    const fa=await csrf(pub,ca),fb=await csrf(pub,cb);
    relay.store.issueDeviceToken('owned-by-a',a.id,'ALPHA_ONLY','linux');
    relay.store.issueDeviceToken('owned-by-b',b.id,'BETA_ONLY','win32');
    for(const [route,cookie] of [['/admin',ca],['/admin/arc',ca],['/auth/clients',ca],['/auth/security',ca],['/api/activity/security',ca],['/admin',cb],['/ADMIN',ca]]){
      assert.equal((await get(pub+route,cookie,{'host':'relay.example.test:8443','tailscale-user-login':'owner','x-forwarded-for':'192.0.2.42'})).status,403,route);
    }
    assert.equal((await get(priv+'/admin',ca)).status,200);
    assert.equal((await get(priv+'/admin',cb)).status,403);
    assert.equal((await get(priv+'/admin')).status,302);
    assert.equal((await form(priv+'/admin/accounts',{csrf:fa,username:'never-created',new_password:'strong-test-password',password:'owner-test-password'},ca,publicUrl,{'sec-fetch-site':'same-site'})).status,403);
    assert.equal((await form(priv+'/admin/accounts',{csrf:fa,username:'pilot-user',new_password:'strong-test-password',password:'owner-test-password'},ca,privateUrl)).status,410);
    assert.ok(!relay.store.getUserByName('pilot-user'));
    const ba=await (await get(pub+'/brc',ca)).text(),bb=await (await get(pub+'/brc',cb)).text();
    assert.match(ba,/data-workspace="user"/);assert.match(ba,/href="https:\/\/relay.example.test:8443\/admin">관리자 콘솔/);assert.doesNotMatch(bb,/href="https:\/\/relay.example.test:8443\/admin"/);
    // The user workspace has one personal-security entry, in the sidebar only.
    const assertSingleSecurityEntry=html=>{
      assert.equal([...html.matchAll(/<a\b[^>]*href="(?:https:\/\/relay\.example\.test)?\/auth\/security\/personal"/g)].length,1);
      assert.doesNotMatch(html,/내 로그인 세션/);
      assert.match(html,/<a[^>]*class="nav-link[^"]*"[^>]*href="\/auth\/security\/personal"/);
    };
    for(const html of [ba,bb])assertSingleSecurityEntry(html);
    for(const cookie of [ca,cb]){
      for(const path of ['/arc/manage','/auth/security/sessions']){
        const response=await get(pub+path,cookie);
        if(path.endsWith('/sessions')){assert.equal(response.status,302);assert.equal(response.headers.get('location'),'/auth/security/personal#login-sessions');}
        else {assert.equal(response.status,200);assertSingleSecurityEntry(await response.text());}
        const personal=await (await get(pub+'/auth/security/personal',cookie)).text();
        assert.match(personal,/id="login-sessions"/);assert.match(personal,/id="security-events"/);assert.doesNotMatch(personal,/href="\/auth\/security\/sessions"|사용자 작업 공간/);
      }
    }
    const consoleHtml=await (await get(priv+'/admin',ca)).text();assert.match(consoleHtml,/data-workspace="operator"/);assert.match(consoleHtml,/사용자 작업 공간/);assert.doesNotMatch(consoleHtml,/계정 생성/);
    assert.doesNotMatch(consoleHtml,/내 로그인 세션/);
    assert.match(consoleHtml, /<div class="crumb">관리자 콘솔 \/ <strong>대시보드<\/strong><\/div>/);
    assert.match(consoleHtml, /<h1>대시보드<\/h1>/);
    assert.match(consoleHtml, /href="\/admin" aria-current="page"/);
    const securityResponse=await get(priv+'/auth/security',ca);
    assert.equal(securityResponse.status,200);
    const securityHtml=await securityResponse.text();
    assert.doesNotMatch(securityHtml,/내 로그인 세션|관리자 개인 로그인 세션/);
    assert.doesNotMatch(securityHtml,/<a\b[^>]*href="(?:https:\/\/relay\.example\.test)?\/auth\/security\/sessions"/);
    assert.match(securityHtml,/서버 보안 관리/);
    assert.match(consoleHtml,/href="\/auth\/security"/);
    const brcAll=await(await get(priv+'/admin/brc',ca)).text();assert.match(brcAll,/ALPHA_ONLY/);assert.match(brcAll,/BETA_ONLY/);assert.equal((await get(priv+'/admin/brc',cb)).status,403);
    assert.match(ba,/ALPHA_ONLY/);assert.doesNotMatch(ba,/BETA_ONLY/);assert.match(bb,/BETA_ONLY/);assert.doesNotMatch(bb,/ALPHA_ONLY/);
    assert.equal((await form(pub+'/brc/device',{csrf:fb,device_id:'owned-by-a',action:'rename',name:'STOLEN'},cb,publicUrl)).status,404);
    const removePath='/brc/device/unregister';
    assert.equal((await get(pub+removePath+'?device_id=owned-by-a',cb)).status,404);
    assert.equal((await form(pub+removePath,{csrf:fb,device_id:'owned-by-a',action:'request',confirm:'yes'},cb,publicUrl)).status,404);
    assert.equal((await form(pub+removePath,{csrf:fa,device_id:'owned-by-a',action:'request',confirm:'yes'},ca,'https://evil.invalid')).status,403);
    assert.ok(relay.store.getDevice('owned-by-a'));
    assert.equal(relay.store.getDevice('owned-by-a').paused,0);

    assert.equal(relay.store.getDevice('owned-by-a').name,'ALPHA_ONLY');
    const pairing=relay.store.createDeviceCode('fixture',60000);
    assert.equal(relay.store.approveDeviceCode(pairing.device_code,a.id,''),true);
    assert.equal(relay.store.approveDeviceCode(pairing.device_code,b.id,''),false);
    assert.equal(relay.store.getDeviceCode(pairing.device_code).user_id,a.id);
    const codeA=issueArcCode(relay.store.db,a.id,'ARC_ALPHA','phone');
    const codeB=issueArcCode(relay.store.db,b.id,'ARC_BETA','emulator');
    const expired=issueArcCode(relay.store.db,b.id,'expired','phone',Date.now()-301000);
    assert.equal(redeemArcCode(relay.store.db,expired),null);
    async function enroll(code){const r=await fetch(pub+'/arc/enroll',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code})});return {status:r.status,body:await r.json()};}
    const ea=await enroll(codeA),eb=await enroll(codeB);
    assert.equal(ea.status,201);assert.equal(eb.status,201);assert.equal((await enroll(codeA)).status,400);
    assert.equal(relay.store.db.prepare('SELECT token_hash FROM arc_reverse_devices WHERE device_id=?').get(ea.body.device_id).token_hash,hash(ea.body.token));
    const aa=await (await get(pub+'/arc/manage',ca)).text(),ab=await (await get(pub+'/arc/manage',cb)).text();
    assert.match(aa,/ARC_ALPHA/);assert.doesNotMatch(aa,/ARC_BETA/);assert.match(ab,/ARC_BETA/);assert.doesNotMatch(ab,/ARC_ALPHA/);assert.ok(!aa.includes(ea.body.token));
    const all=await(await get(priv+'/admin/arc',ca)).text();assert.match(all,/ARC_ALPHA/);assert.match(all,/ARC_BETA/);assert.doesNotMatch(all,/장치 등록<\/button>/);assert.ok(!all.includes(ea.body.token));assert.equal((await get(priv+'/admin/arc',cb)).status,403);
    assert.equal((await form(pub+'/arc/manage',{csrf:fb,device_id:ea.body.device_id,action:'revoke',confirm:'yes'},cb,publicUrl)).status,404);
    // Isolated, genuine websocket clients and real MCP HTTP dispatch.
    const socket=join(dir,"auth.sock");auth=startArcAuth(relay.store.db,socket,publicUrl+"/arc/mcp");await once(auth,"listening");
    const query=arcAuthClient(socket);
    hub=createReverseHub({query,WebSocketServer,publicBase:publicUrl,authCheckMs:100,heartbeatMs:1000,callTimeoutMs:3000});
    gateway=createArcRelay({query,publicBase:publicUrl,catalog:cat,reverseHub:hub}).server;
    const g=await listen(gateway);
    const wurl=g.replace('http:','ws:')+'/arc/connect';
    const wsReject=async(token,path=wurl)=>new Promise((resolve,reject)=>{const w=new WebSocket(path,{headers:{authorization:'Bearer '+token}});w.once('unexpected-response',(_q,r)=>{r.resume();resolve(r.statusCode);});w.once('error',()=>{});w.once('open',()=>{w.terminate();reject(Error('unexpected open'));});});
    assert.equal(await wsReject('bad-token'),401);
    const connect=async(token,label)=>{const w=new WebSocket(wurl,{headers:{authorization:'Bearer '+token}});await once(w,'open');w.on('message',raw=>{const req=JSON.parse(raw);assert.equal(req.type,'call');w.send(JSON.stringify({type:'result',id:req.id,result:{content:[{type:'text',text:label}]}}));});return w;};
    wa=await connect(ea.body.token,'A');wb=await connect(eb.body.token,'B');
    assert.equal(await wsReject(ea.body.token),409);
    assert.equal(await wsReject(ea.body.token,wurl+'?token=bad'),404);
    const token=(owner,ch,resource='/arc/mcp')=>{
      const raw='brc_at_'+ch.repeat(43);
      relay.store.db.prepare('INSERT INTO tokens(token_hash,kind,client_id,user_id,scopes,resource,expires_at,created_at,revoked) VALUES(?,?,?,?,?,?,?,?,0)').run(hash(raw),'access','fixture',owner,'mcp:tools',publicUrl+resource,Date.now()+60000,Date.now());
      return raw;
    };
    const ta=token(a.id,'a'),tb=token(b.id,'b'),wrong=token(a.id,'c','/mcp');
    const old=token(a.id,'d','/arc-emulator/mcp');
    assert.equal((await get(g+'/arc-emulator/mcp')).status,404);
    assert.equal((await get(g+'/.well-known/oauth-protected-resource/arc-emulator/mcp')).status,404);
    const metadata=await (await get(g+'/.well-known/oauth-protected-resource/arc/mcp')).json();
    assert.equal(metadata.resource,publicUrl+'/arc/mcp');

    const call=async(t,name,args={})=>{const r=await fetch(g+'/arc/mcp',{method:'POST',headers:{authorization:'Bearer '+t,'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});return {status:r.status,body:await r.json()};};
    const value=r=>r.body.result.content[0].text;
    const idA=ea.body.device_id,idB=eb.body.device_id;
    assert.equal(value(await call(ta,'android_list_apps',{device_id:idA})),'A');
    assert.equal(value(await call(tb,'android_list_apps',{device_id:idB})),'B');
    assert.equal((await call(ta,'android_list_apps',{device_id:idB})).body.result.isError,true);
    assert.equal((await call(tb,'android_list_apps',{device_id:idA})).body.result.isError,true);
    assert.equal((await call(wrong,'arc_list_devices')).status,401);
    assert.equal((await call(old,'arc_list_devices')).status,401);
    assert.equal((await call(ta,'android_list_apps',{})).body.result.isError,true);
    assert.deepEqual(JSON.parse(value(await call(ta,'arc_list_devices'))).devices.map(d=>d.device_id),[idA]);
    // Generate static keys through the actual owner-only HTTP form; never expose
    // the original secret again in either user or private operator listings.
    const keyAResponse=await form(pub+'/auth/apikeys',{csrf:fa,name:'ARC_A_ONLY',service:'arc',days:'30'},ca,publicUrl);
    assert.equal(keyAResponse.status,200);
    assert.equal(keyAResponse.headers.get('cache-control'),'no-store');
    const keyA=(await keyAResponse.text()).match(/arc_ak_[A-Za-z0-9_-]{43}/)[0];
    const unlimited=await form(pub+'/auth/apikeys',{csrf:fb,name:'UNLIMITED_ARC',service:'arc',days:'0'},cb,publicUrl);
    assert.equal(unlimited.status,200);
    const unlimitedArc=(await unlimited.text()).match(/arc_ak_[A-Za-z0-9_-]{43}/)[0];
    assert.equal(relay.store.managedApiKeys(b.id).find(k=>k.prefix===unlimitedArc.slice(0,18)).expires_at,null);
    assert.equal(value(await call(unlimitedArc,'android_list_apps',{device_id:idB})),'B');
    assert.equal((await form(pub+'/auth/apikeys/revoke',{csrf:fb,prefix:unlimitedArc.slice(0,18),service:'arc'},cb,publicUrl)).status,303);
    assert.equal((await call(unlimitedArc,'arc_list_devices')).status,401);
    assert.equal((await form(pub+'/auth/apikeys',{csrf:fb,name:'INVALID_PERIOD',service:'arc',days:'-1'},cb,publicUrl)).status,400);
    const unlimitedBrcResponse=await form(pub+'/auth/apikeys',{csrf:fa,name:'UNLIMITED_BRC',service:'brc',days:'0'},ca,publicUrl);
    assert.equal(unlimitedBrcResponse.status,200);
    const unlimitedBrc=(await unlimitedBrcResponse.text()).match(/brc_ak_[A-Za-z0-9_-]{43}/)[0];
    assert.equal(relay.store.managedApiKeys(a.id).find(k=>k.prefix===unlimitedBrc.slice(0,18)).expires_at,null);
    assert.equal(relay.store.getApiKey(unlimitedBrc).user_id,a.id);
    assert.equal((await form(pub+'/auth/apikeys/revoke',{csrf:fa,prefix:unlimitedBrc.slice(0,18),service:'brc'},ca,publicUrl)).status,303);
    assert.equal(relay.store.getApiKey(unlimitedBrc),undefined);
    const beforeKey=Date.now();
    const keyBResponse=await form(pub+'/auth/apikeys',{csrf:fb,name:'ARC_B_ONLY',service:'arc'},cb,publicUrl);
    assert.equal(keyBResponse.status,200);
    const keyB=(await keyBResponse.text()).match(/arc_ak_[A-Za-z0-9_-]{43}/)[0];
    const keyBRow=relay.store.managedApiKeys(b.id).find(k=>k.prefix===keyB.slice(0,18));
    assert.ok(keyBRow.expires_at>=beforeKey+30*86400000 && keyBRow.expires_at<=Date.now()+30*86400000);
    assert.ok(!relay.store.managedApiKeys(b.id).some(k=>k.name==='INVALID_PERIOD'));
    const brcKey=relay.store.createApiKey(a.id,'BRC_ONLY').raw;
    const ownKeys=await(await get(pub+'/auth/apikeys',ca)).text();
    assert.match(ownKeys,/무기한\(교체 권장\)/);assert.match(ownKeys,/<option value="0">무기한\(교체 권장\)<\/option>/);assert.match(ownKeys,/ARC_A_ONLY/);assert.doesNotMatch(ownKeys,/ARC_B_ONLY/);assert.ok(!ownKeys.includes(keyA));
    const operatorKeys=await(await get(priv+'/admin/apikeys',ca)).text();
    assert.match(operatorKeys,/ARC_A_ONLY/);assert.match(operatorKeys,/ARC_B_ONLY/);assert.ok(!operatorKeys.includes(keyA)&&!operatorKeys.includes(keyB));
    assert.equal((await get(pub+'/admin/apikeys',ca)).status,403);
    assert.equal((await get(priv+'/admin/apikeys',cb)).status,403);
    assert.equal((await form(pub+'/auth/apikeys/revoke',{csrf:fb,prefix:keyA.slice(0,18),service:'arc',user_id:a.id},cb,publicUrl)).status,404);
    assert.equal(value(await call(keyA,'android_list_apps',{device_id:idA})),'A');
    assert.equal(value(await call(keyB,'android_list_apps',{device_id:idB})),'B');
    assert.equal((await call(keyA,'android_list_apps',{device_id:idB})).body.result.isError,true);
    assert.equal((await call(brcKey,'arc_list_devices')).status,401);
    assert.equal((await call(ea.body.token,'arc_list_devices')).status,401);
    assert.equal((await fetch(pub+'/mcp',{method:'POST',headers:{authorization:'Bearer '+keyA,'content-type':'application/json',accept:'application/json, text/event-stream'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'})})).status,401);
    assert.ok(relay.store.managedApiKeys(a.id).find(k=>k.prefix===keyA.slice(0,18)).last_used);
    const init=await fetch(g+'/arc/mcp',{method:'POST',headers:{authorization:'Bearer '+keyA,'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-03-26',capabilities:{},clientInfo:{name:'test',version:'1'}}})});
    assert.equal(init.status,200);const sid=init.headers.get('mcp-session-id');assert.ok(sid);
    const sessionList=async()=>fetch(g+'/arc/mcp',{method:'POST',headers:{authorization:'Bearer '+keyA,'mcp-session-id':sid,'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/list'})});
    assert.equal((await sessionList()).status,200);
    assert.equal((await form(pub+'/auth/apikeys/revoke',{csrf:fa,prefix:keyA.slice(0,18),service:'arc'},ca,publicUrl)).status,303);
    assert.equal((await sessionList()).status,401);
    assert.equal((await call(keyA,'arc_list_devices')).status,401);
    relay.store.db.prepare('UPDATE api_keys SET expires_at=? WHERE key_hash=?').run(Date.now()-1,hash(keyB));
    assert.equal((await call(keyB,'arc_list_devices')).status,401);
    assert.match(await(await get(pub+'/auth/apikeys',cb)).text(),/만료/);
    const del='/admin/apikeys/delete';
    const deleteFields={csrf:fa,user_id:a.id,service:'brc',prefix:unlimitedBrc.slice(0,18),confirm:'yes'};
    const deleteQuery=new URLSearchParams({user_id:a.id,service:'brc',prefix:deleteFields.prefix});
    const deleteList=await(await get(priv+'/admin/apikeys',ca)).text();
    assert.match(deleteList,/폐기 기록 전체 삭제/);assert.match(deleteList,/기록 삭제/);
    assert.equal((await get(priv+del+'?'+deleteQuery,ca)).status,200);
    assert.equal((await get(priv+del+'?'+deleteQuery,cb)).status,403);
    assert.equal((await form(pub+del,deleteFields,ca,publicUrl)).status,403);
    assert.equal((await form(priv+del,{...deleteFields,csrf:fb},cb,privateUrl)).status,403);
    assert.equal((await form(priv+del,{...deleteFields,csrf:''},ca,privateUrl)).status,403);
    assert.equal((await form(priv+del,{...deleteFields,confirm:''},ca,privateUrl)).status,400);
    assert.equal((await form(priv+del,{...deleteFields,all:'yes'},ca,privateUrl)).status,400);
    assert.equal((await form(priv+del,{...deleteFields,prefix:brcKey.slice(0,18)},ca,privateUrl)).status,404);
    assert.equal((await form(priv+del,deleteFields,ca,privateUrl)).status,303);
    assert.equal(relay.store.db.prepare('SELECT 1 FROM api_keys WHERE key_hash=?').get(hash(unlimitedBrc)),undefined);
    assert.equal(relay.store.getApiKey(unlimitedBrc),undefined);
    assert.equal((await get(priv+del+'?all=yes',ca)).status,200);
    assert.equal((await form(priv+del,{csrf:fa,all:'yes',confirm:'yes'},ca,privateUrl)).status,303);
    for(const key of [keyA,unlimitedArc]){
     assert.equal(relay.store.db.prepare('SELECT 1 FROM api_keys WHERE key_hash=?').get(hash(key)),undefined);
     assert.equal((await call(key,'arc_list_devices')).status,401);
    }
    assert.ok(relay.store.getApiKey(brcKey));assert.ok(relay.store.db.prepare('SELECT 1 FROM api_keys WHERE key_hash=?').get(hash(keyB)));
    assert.equal(relay.store.db.prepare("SELECT COUNT(*) n FROM security_events WHERE event='api_key_history_deleted'").get().n,2);
    assert.ok(relay.store.db.prepare("SELECT COUNT(*) n FROM security_events WHERE event LIKE 'api_key_revoked_%'").get().n>=3);
    // Distinct owner and resource OAuth grants, including the same client.
    relay.store.insertClient({client_id:'fixture',client_secret:null,metadata:JSON.stringify({client_name:'SHARED_CLIENT'}),created_at:Date.now()});
    for(const [owner,resource] of [[a.id,'/arc/mcp'],[b.id,'/arc/mcp'],[a.id,'/mcp']])relay.store.recordOAuthConnection(owner,'fixture',publicUrl+resource);
    const refresh='brc_rt_'+'r'.repeat(43);
    relay.store.insertToken({token_hash:hash(refresh),kind:'refresh',client_id:'fixture',user_id:a.id,scopes:'mcp:tools',resource:publicUrl+'/arc/mcp',expires_at:Date.now()+60000,created_at:Date.now(),revoked:0});
    assert.ok(relay.store.oauthGrants(a.id).every(row=>row.active&&row.first_connected));
    assert.equal(value(await call(ta,'android_list_apps',{device_id:idA})),'A');
    assert.ok(relay.store.oauthGrants(a.id).find(row=>row.resource.endsWith('/arc/mcp')).last_used);
    const ownConnections=await(await get(pub+'/auth/connections',cb)).text();
    assert.match(ownConnections,/SHARED_CLIENT/);assert.match(ownConnections,/활성/);assert.doesNotMatch(ownConnections,/owner-test-password/);
    assert.equal((await get(pub+'/auth/clients',cb)).status,403);
    const opConnections=await(await get(priv+'/auth/clients',ca)).text();
    assert.match(opConnections,/SHARED_CLIENT/);assert.match(opConnections,/second/);
    assert.equal((await form(pub+'/auth/connections/disconnect',{csrf:fa,client_id:'fixture',resource:publicUrl+'/arc/mcp',user_id:b.id},ca,publicUrl)).status,303);
    assert.equal((await call(ta,'arc_list_devices')).status,401);
    assert.equal(relay.store.getToken(refresh,'refresh'),undefined);
    assert.ok(relay.store.getToken(wrong,'access'));
    assert.ok(relay.store.getToken(tb,'access'));
    assert.equal((await call(tb,'arc_list_devices')).status,200);
    assert.match(await(await get(pub+'/auth/connections',ca)).text(),/연결 해제/);
    assert.equal((await form(priv+'/auth/clients/status',{csrf:fa,client_id:'fixture',status:'disable'},ca,privateUrl)).status,303);
    assert.equal((await call(tb,'arc_list_devices')).status,401);
    assert.equal((await form(priv+'/auth/clients/status',{csrf:fa,client_id:'fixture',status:'enable'},ca,privateUrl)).status,303);
    assert.equal((await call(tb,'arc_list_devices')).status,401,'enabling does not restore revoked tokens');
    // Confirmed administrator removal uses only the isolated fixture device.
    const fixture=redeemArcCode(relay.store.db,issueArcCode(relay.store.db,a.id,'DELETE_FIXTURE','phone'));
    const route='/admin/arc/delete', confirmation=route+'?device_id='+fixture.device_id;
    const confirm=await get(priv+confirmation,ca);
    assert.equal(confirm.status,200);
    const html=await confirm.text();
    assert.match(html,/DELETE_FIXTURE/);
    assert.match(html,/정말 등록 해제하시겠습니까/);assert.match(html,/name="confirm" value="yes" required/);assert.doesNotMatch(html,/등록 삭제/);
    assert.doesNotMatch(html,/name="password"|name="factor"/);
    assert.equal((await get(priv+confirmation,cb)).status,403);
    assert.equal((await get(pub+confirmation,ca)).status,403);
    const fields={csrf:fa,device_id:fixture.device_id,confirm:'yes'};
    assert.equal((await form(priv+route,{...fields,csrf:fb},cb,privateUrl)).status,403);
    assert.equal((await form(priv+route,{...fields,csrf:''},ca,privateUrl)).status,403);
    assert.equal((await form(priv+route,{...fields,confirm:''},ca,privateUrl)).status,400);
    assert.equal((await form(priv+route,fields,ca,'https://evil.invalid')).status,403);
    const lookup=relay.store.db.prepare('SELECT device_id FROM arc_reverse_devices WHERE device_id=?');
    assert.ok(lookup.get(fixture.device_id));
    assert.equal((await form(priv+route,fields,ca,privateUrl)).status,303);
    assert.equal(lookup.get(fixture.device_id),undefined);
    assert.ok(lookup.get(idA));assert.ok(lookup.get(idB));
    assert.equal(await wsReject(fixture.token),401);
    assert.equal((await get(priv+confirmation,ca)).status,404);
    // Existing unregister checks still need valid OAuth tokens, emulate fresh
    // explicit authorization after the above global disable.
    relay.store.db.prepare('UPDATE tokens SET revoked=0 WHERE token_hash IN (?,?)').run(hash(ta),hash(tb));
    relay.store.recordOAuthConnection(a.id,'fixture',publicUrl+'/arc/mcp');
    relay.store.recordOAuthConnection(b.id,'fixture',publicUrl+'/arc/mcp');
    const closed=once(wa,'close');
    assert.equal((await form(pub+'/arc/manage',{csrf:fa,device_id:idA,action:'revoke',confirm:'yes'},ca,publicUrl)).status,303);
    await closed;
    assert.equal(await wsReject(ea.body.token),401);
    assert.equal((await call(ta,'android_list_apps',{device_id:idA})).body.result.isError,true);
    assert.equal(value(await call(tb,'android_list_apps',{device_id:idB})),'B');
  }finally{
    wa?.terminate();wb?.terminate();hub?.close();
    if(gateway)await new Promise(r=>{gateway.close(r);gateway.closeAllConnections();});
    if(auth)await new Promise(r=>{auth.close(r);auth.closeAllConnections();});
    relay.http.closeAllConnections();relay.privateHttp?.closeAllConnections();await relay.close();
    delete process.env.BRC_ARC_REVERSE;delete process.env.BRC_ARC_ADMIN;
    rmSync(dir,{recursive:true,force:true});
  }
});
