import {test} from 'node:test';
import assert from 'node:assert/strict';
import {SqliteStore} from '../dist/store/sqlite.js';
test('legacy classifications are retained only until expiration',()=>{
 const store=new SqliteStore(':memory:');const u=store.upsertUser('fixture','pw');store.issueDeviceToken('fixture-device',u.id,'PC','linux');
 const o=store.operationRisk;assert.ok(o.initialized);
 store.db.prepare('INSERT INTO operation_risk(ts,user_id,device_id,tool,level,reasons,policy,outcome) VALUES(?,?,?,?,?,?,?,?)').run(Date.now(),u.id,'fixture-device','run_command',4,'[]',2,1);
 assert.equal(o.recent().length,1);
 o.prune(Date.now()+8*86400000);assert.equal(o.recent().length,0);
 store.db.close();
});

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {parseFileAudit,readFileAudit,fileAuditPanel} from '../dist/pages/file-access-audit.js';
const now=Date.now()/1000|0;
const fixture={schema:1,mode:'fixture',time:now,counts:[10,20,1,2,0],received:2,lost:1,records:[{generation:'18446744073709551615',ino:'0',dev:0,rights:1,verdict:2,level:3},{generation:'42',ino:'9007199254740993',dev:1,rights:1,verdict:1,level:4}]};
test('kernel audit data validates exact 64-bit identities, loss and bounds',()=>{
 const s=parseFileAudit(fixture,now);assert.ok(s);assert.equal(s.records[1].ino,'9007199254740993');
 for(const x of [{...fixture,lost:0},{...fixture,time:now+1},{...fixture,mode:'active'},{...fixture,records:[{...fixture.records[0],generation:'18446744073709551616'},fixture.records[1]]},{...fixture,records:[{...fixture.records[0],ino:'<script>'},fixture.records[1]]}])assert.equal(parseFileAudit(x,now),null);
 const html=fileAuditPanel(s,now);assert.match(html,/격리 시험 수집본/);assert.match(html,/커널 버퍼 누락 1건/);assert.match(html,/9007199254740993/);assert.match(fileAuditPanel(null,now),/수집본 없음/);assert.match(fileAuditPanel(s,now+181),/오래된 기록/);
});
test('kernel audit reader rejects malformed and oversized files',t=>{
 const d=fs.mkdtempSync(path.join(os.tmpdir(),'brc-kernel-audit-test-'));t.after(()=>fs.rmSync(d,{recursive:true,force:true}));
 const p=path.join(d,'status.json');
 assert.equal(readFileAudit(p,now),null);fs.writeFileSync(p,JSON.stringify(fixture));assert.deepEqual(readFileAudit(p,now),fixture);
 fs.writeFileSync(p,'{');assert.equal(readFileAudit(p,now),null);
 fs.writeFileSync(p,' '.repeat(32769));assert.equal(readFileAudit(p,now),null);
});

test('collector snapshot accounts for historical collection gaps separately',()=>{
 const s=parseFileAudit({...fixture,schema:2,counts:[10,20,1,4,0],unaccounted:2},now);
 assert.ok(s);assert.equal(s.unaccounted,2);assert.match(fileAuditPanel(s,now),/수집 이력 미확인 2건/);
 assert.equal(parseFileAudit({...fixture,schema:2,unaccounted:2},now),null);
});
