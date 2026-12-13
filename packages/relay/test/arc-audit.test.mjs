import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {SqliteStore} from '../dist/store/sqlite.js';
import {createArcAudit} from '../../../deploy/arc-gateway/audit.mjs';
test('ARC audit is durable, merged without duplicates and isolated by owner',()=>{
 const dir=mkdtempSync(join(tmpdir(),'arc-audit-fixture-')),path=join(dir,'audit.sqlite');
 const prev=process.env.BRC_ARC_AUDIT_DB;process.env.BRC_ARC_AUDIT_DB=path;
 const store=new SqliteStore(':memory:');
 let sink;
 try{
  assert.equal(store.auditStats('A').arcAvailable,false);
  sink=createArcAudit(path);
  sink.begin({userId:'A',clientId:'client'},'phone','android_list_apps')(true);
  sink.begin({userId:'A',clientId:'client'},'phone','android_tap');
  sink.begin({userId:'B',clientId:'client'},'other','android_list_apps')(true);
  store.audit({ts:Date.now(),user_id:'A',device_id:'pc',client:'client',tool:'read_files',args_hash:null,ok:1,ms:5,error:null});
  sink.close();sink=createArcAudit(path);
  assert.equal(store.recentAudit('A').length,3);
  assert.equal(store.recentAudit('A').filter(r=>r.error==='execution_pending_or_unknown').length,1);
  assert.equal(store.recentAudit('A').filter(r=>r.device_id==='arc:phone').length,2);
  assert.equal(store.recentAudit('B').length,1);
  assert.deepEqual(store.auditStats('A'),{total:3,failed:1,last24h:3,arcAvailable:true});
  assert.equal(store.recentAudit('A').length,3);
 }finally{sink?.close();store.close();if(prev===undefined)delete process.env.BRC_ARC_AUDIT_DB;else process.env.BRC_ARC_AUDIT_DB=prev;rmSync(dir,{recursive:true,force:true});}
});
