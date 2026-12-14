import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {buildRelay} from '../dist/app.js';
import {createArcAudit} from '../../../deploy/arc-gateway/audit.mjs';
test('authenticated ARC audit refresh signals and owner-scoped snapshots', {timeout:30000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),'arc-audit-live-')),path=join(dir,'audit.sqlite'),prev=process.env.BRC_ARC_AUDIT_DB;
 process.env.BRC_ARC_AUDIT_DB=path;
 const audit=createArcAudit(path),password=randomBytes(24).toString('hex'),controller=new AbortController();
 const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
 try{
  await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
  const base='http://127.0.0.1:'+relay.http.address().port;
  const login=await fetch(base+'/auth/login',{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({username:'fixture',password,returnTo:'/brc'})});
  assert.equal(login.status,302);
  const cookie=login.headers.get('set-cookie').split(';')[0],id=relay.store.getUserByName('fixture').id;
  const other=relay.store.upsertUser('other','fixture-other');
  const get=(path,headers={})=>fetch(base+path,{headers:{cookie,...headers}});
  assert.equal((await fetch(base+'/api/activity/audit')).status,401);
  assert.equal((await get('/api/activity/audit',{origin:'https://evil.invalid'})).status,403);
  assert.match(await (await get('/brc')).text(),/data-audit-snapshot="1"/);
  const stream=await fetch(base+'/api/activity/stream?audit=1&after='+relay.store.activityState(id).latestId,{headers:{cookie},signal:controller.signal});
  assert.equal(stream.status,200);
  const reader=stream.body.getReader(),decoder=new TextDecoder();let pending='';
  async function refresh(){for(;;){const end=pending.indexOf('\n\n');if(end>=0){const frame=pending.slice(0,end);pending=pending.slice(end+2);if(frame.includes('event: audit_refresh'))return;continue;}const chunk=await reader.read();assert.equal(chunk.done,false);pending+=decoder.decode(chunk.value,{stream:true});}}
  await refresh();
  const finish=audit.begin({userId:id,clientId:'fixture'},'phone','android_list_apps');
  audit.begin({userId:other.id,clientId:'other'},'other','android_write_file')(true);
  await refresh();
  const filter=await (await get('/api/activity/audit?service=brc')).json();
  assert.doesNotMatch(filter.rows,/android_list_apps/);
  const onlyArc=await (await get('/api/activity/audit?service=arc&q=android_list_apps')).json();
  assert.match(onlyArc.rows,/android_list_apps/);
  assert.doesNotMatch(onlyArc.rows,/android_write_file/);
  let snapshot=await (await get('/api/activity/audit')).json();
  assert.match(snapshot.rows,/android_list_apps/);assert.doesNotMatch(snapshot.rows,/android_write_file/);assert.equal(snapshot.stats.total,1);assert.equal(snapshot.stats.failed,1);
  finish(true);
  await refresh();
  snapshot=await (await get('/api/activity/audit')).json();
  assert.equal(snapshot.stats.total,1);assert.equal(snapshot.stats.failed,0);assert.equal(snapshot.stats.arcAvailable,true);
 }finally{controller.abort();await relay.close();audit.close();if(prev===undefined)delete process.env.BRC_ARC_AUDIT_DB;else process.env.BRC_ARC_AUDIT_DB=prev;rmSync(dir,{recursive:true,force:true});}
});
