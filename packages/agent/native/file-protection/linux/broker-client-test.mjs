// Real unprivileged control peer and separate BRC dispatcher worker.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import net from 'node:net';
import readline from 'node:readline';
import {once} from 'node:events';
import {compileDraft} from '/brc-policy-compiler.mjs';
assert.equal(process.getuid(),10002);
const socket='/brc-broker-socket/control.sock',work='/fixture/live-worker';
await assert.rejects(fs.access('/control/broker-test'),{code:'EACCES'});
async function connection(){
 const s=net.createConnection(socket);
 s.setTimeout(20000,()=>s.destroy(Error('broker timeout')));
 await once(s,'connect');return s;
}
async function request(header,payload=''){
 const s=await connection();const chunks=[];let size=0;
 try{
  s.end(header+'\n'+payload);
  for await(const chunk of s){size+=chunk.length;assert.ok(size<=128);chunks.push(chunk);}
  return Buffer.concat(chunks).toString().trim();
 }finally{s.destroy();}
}
assert.match(await request('execute 1'),/^ERROR /);
assert.match(await request('apply 1 33554433'),/^ERROR /);
assert.match(await request('status 0'),/^ERROR /);
const file=work+'/one',st=await fs.lstat(file,{bigint:true});
const plan=await compileDraft({rules:[{path:file,kind:'file',identity:st.dev+':'+st.ino+':'+st.birthtimeNs,rights:{read:false,write:true,create:true,delete:true}}]});
const generation='8101';
assert.equal(await request('apply '+generation+' '+Buffer.byteLength(plan.text),plan.text),'RESULT 0');
assert.equal(await request('status '+generation),'RESULT 0');
const worker=await connection(),closed=new Promise(r=>worker.once('close',r));
const lines=readline.createInterface({input:worker,crlfDelay:Infinity})[Symbol.asyncIterator]();
async function nextRpc(){
 for(;;){
  const r=await lines.next();assert.equal(r.done,false,'worker closed before reply');
  if(r.value.startsWith('BRC_RPC '))return JSON.parse(r.value.slice(8));
 }
}
try{
 worker.write('run '+generation+'\n');
 assert.equal((await nextRpc()).ready,true);
 for(const [id,name,denied] of [[1,'one',true],[2,'two',false]]){
  worker.write(JSON.stringify({id,name:'read_files',args:{path:work,files:[{path:name}]}})+'\n');
  const r=await nextRpc();assert.equal(r.id,id);
  if(denied){assert.equal(r.result.isError,true);assert.match(JSON.stringify(r),/EACCES|Permission denied/i);}
  else{assert.ok(!r.result.isError);assert.match(JSON.stringify(r),/two-fixture/);}
 }
 assert.equal(await request('status '+generation),'RESULT 0');
 assert.equal(await request('drain'),'RESULT 0');
 await closed;
 assert.equal(await request('remove '+generation),'RESULT 0');
 console.log('BRC_PRIVILEGED_BROKER_REAL_AGENT_PASS');
}finally{worker.destroy();}
