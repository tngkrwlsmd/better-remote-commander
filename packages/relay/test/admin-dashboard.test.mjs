import test from 'node:test';
import assert from 'node:assert/strict';
import { dashboard } from '../dist/pages/console.js';
import { arcAdminDashboardPage } from '../dist/pages/arc.js';

const mainOf=html=>html.match(/<main class="content wide" id="main">([\s\S]*?)<\/main>/)[1];
const brcFromArc=main=>main
 .replaceAll('/arc/admin/accounts','/admin/accounts')
 .replaceAll('/arc/admin/devices','/admin/brc')
 .replaceAll('/arc/admin/clients','/auth/clients')
 .replaceAll('/arc/admin/apikeys','/admin/apikeys')
 .replaceAll('/arc/admin/security','/auth/security')
 .replaceAll('ARC 등록 기기','BRC 등록 기기')
 .replaceAll('ARC 기기 현황','BRC 기기 현황');

const ts=Date.parse('2026-12-18T12:00:00Z');
const event={id:1,ts,event:'login_failed',ip:'203.0.113.7',ok:false,review:'unreviewed'};
const devices=[
 {device_id:'d1',name:'PC1',username:'owner',platform:'win32',online:true,paused:0,last_seen:ts},
 {device_id:'d2',name:'PC2',username:'owner',platform:'linux',online:false,paused:1,last_seen:null},
];

test('isolated BRC and ARC admin dashboards share one structure',()=>{
 const brc=mainOf(dashboard(1,[],[],0,true,0,0,[]));
 const arc=brcFromArc(mainOf(arcAdminDashboardPage({users:1,clients:0,keys:0,devices:0,online:0,offline:0,unknown:0,enabled:0,failures:0,events:[]})));
 assert.equal(brc,arc);
 for(const s of ['<h1>대시보드</h1>','<span class="muted">사용자 계정</span>','<span class="muted">BRC 등록 기기</span>','<span class="muted">OAuth 클라이언트</span>','<span class="muted">전체 API 키</span>','<h2>BRC 기기 현황</h2>','<h2>보안 요약</h2>','최근 24시간 확인이 필요한 차단 / 실패 기록 0건'])assert.ok(brc.includes(s),s);
 const populatedBrc=mainOf(dashboard(2,devices,[],3,true,4,1,[event]));
 const populatedArc=brcFromArc(mainOf(arcAdminDashboardPage({users:2,clients:3,keys:4,devices:2,online:1,offline:1,unknown:0,enabled:1,failures:1,events:[event]})));
 assert.equal(populatedBrc,populatedArc);
 assert.ok(populatedBrc.includes('온라인 1대 · 오프라인 1대'));
 assert.ok(populatedBrc.includes('등록 활성 1대 · 비활성 1대'));
 assert.ok(populatedBrc.includes('로그인 실패'));
});

test('isolated BRC dashboard omits ARC cards and panels',()=>{
 const html=mainOf(dashboard(1,devices,[],0,true,2,0,[]));
 assert.doesNotMatch(html,/ARC 등록 기기|ARC 기기 현황|\/admin\/arc/);
 assert.match(html,/href="\/admin\/apikeys"><span class="muted">전체 API 키<\/span><strong>2<\/strong><\/a>/);
});

test('non-isolated BRC dashboard still lists ARC devices alongside BRC',()=>{
 const arc=[{device_id:'a1',name:'Phone',username:'owner',enabled:1,created_at:ts,online:true,lastSeen:ts}];
 const html=mainOf(dashboard(1,devices,arc,0,false,1,0,[]));
 assert.match(html,/href="\/admin\/arc"><span class="muted">ARC 등록 기기<\/span><strong>1<\/strong><\/a>/);
 assert.match(html,/<h2>ARC 기기 현황<\/h2><a href="\/admin\/arc">전체 보기<\/a><\/div><p>온라인 1대 · 오프라인 0대<\/p><p>등록 활성 1대 · 비활성 0대<\/p>/);
});
