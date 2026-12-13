import {test} from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {connect} from 'node:net';
import {buildRelay} from '../dist/app.js';
import {DeviceHub} from '../dist/device-hub.js';
import {installMaintenanceControl} from '../dist/maintenance.js';
import {BRC_PROTOCOL_VERSION} from 'brc-shared';
class FakeSocket extends EventEmitter {
 OPEN=1;readyState=1;bufferedAmount=0;sent=[];
 send(raw){const m=JSON.parse(raw);this.sent.push(m);if(m.type==='call'&&m.tool==='jobs')queueMicrotask(()=>this.emit('message',Buffer.from(JSON.stringify({type:'result',id:m.id,result:{content:[{type:'text',text:this.jobText}]}}))));}
 close(){this.readyState=3;this.emit('close');} terminate(){this.close();}
}
const tool=name=>({name,description:'fixture',inputSchema:{type:'object'}});
function online(h,text){const s=new FakeSocket();s.jobText=text;h.attach(s,'fixture');s.emit('message',Buffer.from(JSON.stringify({type:'hello',protocol:BRC_PROTOCOL_VERSION,device:{deviceId:'fixture',name:'Fixture',platform:'linux',arch:'x64',hostname:'fixture',agentVersion:'1',coreVersion:'1'},tools:[tool('jobs'),tool('echo')]})));return s;}
test('deployment preflight rejects active jobs and unknown status, blocks new calls',async()=>{
 const h=new DeviceHub('fixture',()=>{});const s=online(h,'2 job(s), showing 1:');
 try{
  let p=await h.deploymentCheck();assert.equal(p.ready,false);assert.equal(p.activeJobs,2);
  await assert.rejects(h.call('fixture','echo',{}),/RELAY_DRAINING/);
  h.resume();s.jobText='unrecognized';p=await h.deploymentCheck();assert.equal(p.unknownDevices,1);assert.equal(p.ready,false);
  h.resume();s.jobText='No jobs.';p=await h.deploymentCheck();assert.equal(p.ready,true);
 }finally{h.close();}
});
test('pending operation is never automatically repeated or cancelled by shutdown',async()=>{
 const h=new DeviceHub('fixture',()=>{});const s=online(h,'No jobs.');
 const r=h.call('fixture','echo',{});const caught=assert.rejects(r,/RELAY_SHUTDOWN.*unknown/);
 assert.equal((await h.deploymentCheck()).pending,1);
 h.close();await caught;
 assert.equal(s.sent.filter(x=>x.type==='call').length,1);assert.equal(s.sent.filter(x=>x.type==='cancel').length,0);
});
const listen=server=>new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',()=>r(server.address().port));});
test('HTTP maintenance admission and bounded close with upgraded/idle sockets',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'relay-life-'));const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1',trustProxy:false,dbFile:join(dir,'db.sqlite'),sessionSecret:'fixture-secret-'.repeat(4),adminUser:'fixture',adminPassword:'fixture-test-password',relayVersion:'test'},()=>{});
 try{
  const port=await listen(relay.http);const base='http://127.0.0.1:'+port;
  assert.equal((await fetch(base+'/health')).status,200);
  const user=relay.store.getUserByName('fixture');relay.store.issueDeviceToken('offline-fixture',user.id,'Offline fixture','linux');
  const preflight=await relay.prepareDeploy();assert.equal(preflight.ready,true);assert.equal(preflight.offlineDevices,1);
  assert.equal((await fetch(base+'/health')).status,200);
  assert.equal((await fetch(base+'/ready')).status,503);
  const denied=await fetch(base+'/mcp');assert.equal(denied.status,503);assert.equal(denied.headers.get('retry-after'),'5');
  relay.resume();assert.equal((await fetch(base+'/ready')).status,200);
  const hanging=connect(port,'127.0.0.1');await new Promise(r=>hanging.once('connect',r));hanging.write('GET /health HTTP/1.1\r\nHost: ');
  const start=Date.now();await relay.close();assert.ok(Date.now()-start<9000);await relay.close();
 }finally{await relay.close();rmSync(dir,{recursive:true,force:true});}
});
test('local maintenance control fails closed and resumes on a refused deployment',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'maint-'));const p=join(dir,'socket');let resumed=0;
 const stop=installMaintenanceControl({prepareDeploy:async()=>({ready:false,pending:1,activeJobs:0,unknownDevices:0}),resume:()=>resumed++},()=>{},p);
 try{
  await new Promise(r=>setTimeout(r,100));
  const result=await new Promise((r,j)=>{const s=connect(p);let text='';s.once('error',j);s.on('data',c=>text+=c);s.on('end',()=>r(JSON.parse(text)));s.on('connect',()=>s.write('prepare\n'));});
  assert.equal(result.ready,false);assert.equal(resumed,1);
 }finally{stop();rmSync(dir,{recursive:true,force:true});}
});
