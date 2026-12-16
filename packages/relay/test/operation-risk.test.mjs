import {test} from 'node:test';
import assert from 'node:assert/strict';
import {SqliteStore} from '../dist/store/sqlite.js';
import {assess,OperationObserver} from '../dist/mcp/operation-risk.js';
test('risk categories are advisory, bounded and do not expose input',()=>{
 assert.equal(assess('read_files',{path:'/home/work',files:[{path:'README.md'}]}).level,0);
 assert.equal(assess('run_command',{command:'echo hello'}).level,1);
 assert.equal(assess('run_command',{command:'echo service restart'}).level,1);
 assert.equal(assess('run_command',{command:'systemctl status ssh.service'}).level,1);
 assert.equal(assess('run_command',{command:'cat /etc/os-release'}).level,2);
 assert.equal(assess('run_command',{program:'mkfs.ext4',argv:['/dev/test-fixture']}).level,5);
 assert.equal(assess('jobs',{action:'start',steps:[{command:'sudo systemctl restart example.service'}]}).level,4);
 assert.ok(assess('read_files',{path:'/home/test/.ssh',files:[]}).reasons.includes('credential_path'));
 assert.ok(assess('run_command',{command:'x'.repeat(17000)}).reasons.includes('analysis_incomplete'));
 assert.ok(!JSON.stringify(assess('run_command',{command:'echo PRIVATE_FIXTURE_SECRET'})).includes('PRIVATE_FIXTURE_SECRET'));
});
test('observer stores only categories and outcome, expires, and survives DB failure',()=>{
 const store=new SqliteStore(':memory:');const u=store.upsertUser('fixture','pw');store.issueDeviceToken('fixture-device',u.id,'PC','linux');
 const o=store.operationRisk;assert.ok(o.initialized);
 const id=o.start(u.id,'fixture-device','run_command',{command:'sudo echo PRIVATE_FIXTURE_SECRET'});
 assert.ok(id);o.finish(id,true);const rows=o.recent();assert.equal(rows.length,1);assert.equal(rows[0].outcome,1);assert.ok(!JSON.stringify(rows).includes('PRIVATE_FIXTURE_SECRET'));
 o.prune(Date.now()+8*86400000);assert.equal(o.recent().length,0);
 store.db.exec('DROP TABLE operation_risk');assert.equal(o.start(u.id,'fixture-device','run_command',{command:'echo test'}),undefined);assert.ok(o.errors>0);store.db.close();
});
