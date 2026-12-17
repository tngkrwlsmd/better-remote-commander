import test from 'node:test';
import assert from 'node:assert/strict';
import {formatKst} from '../dist/pages/time.js';
import {when,accountTable,inventoryTable} from '../dist/pages/console.js';
import {renderAuditRows,allAuditPage,adminPage} from '../dist/pages/admin.js';
import {connectionsPage,managedKeysPage} from '../dist/pages/credentials.js';
import {securityEventSnapshot} from '../dist/pages/security.js';
import {sessionsPanel} from '../dist/pages/sessions.js';
import {CSS} from '../dist/pages/theme.js';
import {UI_CLIENT_JS} from '../dist/features/ui-client.js';
import {runInNewContext} from 'node:vm';

const ts=Date.parse('2026-12-14T12:40:52Z');
const stamp='2026-12-14 21:40:52';
const grant={client_id:'cl_fixture_long_identifier_1234567890',metadata:JSON.stringify({client_name:'Example Assistant'}),resource:'https://fixture.example/arc/mcp',username:'example',user_id:'example',first_connected:null,last_authenticated:ts,last_used:ts,access_expires:ts+3600000,scopes:'mcp:tools',active:1,revoked:0,disabled:0};
const call={ts,service:'ARC',owner:'example',device:'Android emulator',auth:'OAuth',tool:'android_get_screen_state',ok:1,ms:123,error:null};
test('KST formatter has a full year, padded seconds and 00:00 at midnight',()=>{
 assert.equal(formatKst(ts),stamp);
 assert.equal(formatKst(Date.parse('2026-12-14T15:00:00Z')),'2026-12-15 00:00:00');
 assert.equal(formatKst(Date.parse('2026-01-01T00:02:03Z')),'2026-01-01 09:02:03');
 for(const value of [null,undefined,NaN,Infinity,1e20])assert.equal(formatKst(value),'기록 없음');
 assert.equal(when(ts),stamp);
});
test('initial MCP audit and live snapshot rows use the same timestamp format',()=>{
 const rows=renderAuditRows([call]);
 assert.match(rows,/<td title="2026-12-14 21:40:52 \(KST\)">2026-12-14 21:40:52<\/td>/);
 assert.ok(adminPage('https://fixture.example',[],[call],{total:1,failed:0,last24h:1}).includes(rows));
 assert.ok(allAuditPage([call],{},[]).includes(renderAuditRows([call],true)));
});
test('OAuth and API keys retain complete IDs, action labels and timestamps',()=>{
 const oauth=connectionsPage([grant],'https://fixture.example');
 assert.ok(oauth.includes(grant.client_id));
 assert.match(oauth,/<td>기록 없음<\/td><td>2026-12-14 21:40:52<\/td>/);
 assert.match(oauth,/<button[^>]+>연결 해제<\/button>/);
 assert.ok(oauth.includes('2026-12-14 22:40:52'));
 const keys=managedKeysPage([{name:'Example',service:'arc',prefix:'arc_ak_fixture',username:'example',created_at:ts,last_used:null,expires_at:null,revoked:0}],'https://fixture.example');
 assert.ok(keys.includes(stamp));
 assert.match(keys,/<td>기록 없음<\/td><td>무기한\(교체 권장\)<\/td>/);
});
test('device, account, security and session pages share KST format',()=>{
 assert.ok(accountTable([{username:'example',created_at:ts,operator:false}]).includes(stamp));
 assert.ok(inventoryTable([{name:'PC',username:'example',platform:'win32/x64',online:true,paused:0,last_seen:ts}]).includes(stamp));
 const security=securityEventSnapshot([{id:1,ts,event:'login_success',ip:'127.0.0.1',ok:true,review:'unreviewed'}],'fixture',{q:'',status:'all',review:'all',period:'all',page:1},0);
 assert.ok(security.rows.includes(stamp));
 assert.ok(sessionsPanel([{id:'fixture',browser:'Chrome Linux',ip:'127.0.0.1',current:true,createdAt:ts,lastAt:ts,expiresAt:ts+3600000}],{idle:30},'fixture').includes(stamp));
});
test('shared table rules keep timestamps, identifiers and buttons intact',()=>{
 assert.match(CSS,/\.table-wrap\{[^}]*overflow-x:auto/);
 assert.match(CSS,/\.table-wrap th,\.table-wrap td\{white-space:nowrap;overflow-wrap:normal;word-break:normal\}/);
 assert.match(CSS,/\.table-wrap button,\.table-wrap \.btn\{min-width:max-content;flex-shrink:0\}/);
 assert.doesNotMatch(CSS,/\.mcp-audit table\{table-layout:fixed/);
 assert.doesNotMatch(CSS,/\.admin-table td\{overflow-wrap:anywhere/);
});


test('client cards use responsive two columns and selection buttons affect only their own form',()=>{
 assert.match(CSS,/\.device-grid\{display:grid;grid-template-columns:repeat\(2,minmax\(0,1fr\)\)/);
 assert.match(CSS,/@media\(max-width:900px\)\{[^\n]*\.device-grid\{grid-template-columns:1fr\}/);
 class ElementFixture {}
 const selected=[{checked:false},{checked:true}],other=[{checked:false}],unrelated={checked:true};
 const form={querySelectorAll(selector){
  assert.equal(selector,'input[type="checkbox"][name="device_ids"]:not(:disabled)');
  return selected;
 }};
 const button=Object.assign(new ElementFixture(),{dataset:{deviceSelection:'all'},closest(selector){return selector==='form'?form:this;}});
 const listeners=[];
 const doc={addEventListener(type,fn){if(type==='click')listeners.push(fn);},querySelector(){return null;},createElement(){return {setAttribute(){}};}};
 runInNewContext(UI_CLIENT_JS,{document:doc,Element:ElementFixture,location:{pathname:'/'}});
 const click=()=>listeners.forEach(fn=>{if(fn.constructor.name!=='AsyncFunction')fn({target:button});});
 // Only the selection handler receives this button; other click handlers do not match it.
 button.closest=function(selector){if(selector==='form')return form;return selector==='button[data-device-selection]'?this:null;};
 click();assert.ok(selected.every(x=>x.checked));assert.equal(other[0].checked,false);assert.equal(unrelated.checked,true);
 button.dataset.deviceSelection='none';click();assert.ok(selected.every(x=>!x.checked));
});

test('BRC unregister action uses the common danger button style',()=>{
 const html=inventoryTable([{device_id:'fixture',name:'PC',username:'example',platform:'win32/x64',online:true,paused:0,last_seen:ts}]);
 assert.match(html,/<a class="btn secondary danger" href="\/admin\/brc\/confirm\?id=fixture&amp;action=remove">등록 해제<\/a>/);
 assert.doesNotMatch(html,/등록 삭제/);
});
