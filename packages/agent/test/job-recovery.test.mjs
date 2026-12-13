import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readdirSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
const moduleUrl=new URL('../dist/tools/jobs.js',import.meta.url).href;
const imports='const j=await import('+JSON.stringify(moduleUrl)+');';
const fixture=()=>mkdtempSync(join(tmpdir(),'brc-durable-'));
function run(dir,code){const r=spawnSync(process.execPath,['--input-type=module','-e',imports+code],{env:{...process.env,BRC_HOME:dir},encoding:'utf8',timeout:15000});assert.equal(r.status,0,r.stderr);return r.stdout.trim();}
const record=(dir,id)=>JSON.parse(readFileSync(join(dir,'jobs',id+'.json'),'utf8'));
test('completed job can be recovered after a process restart with its original output',()=>{
 const dir=fixture();
 try{
  const id=run(dir,"j.setJobToolExecutor(async()=>({content:[{type:'text',text:'fixture result'}]}));const r=await j.handleSpawnJob({steps:[{tool:'read_files',args:{}}]});const id=r.structuredContent.id;await j.handleWaitJobs({ids:[id],timeout_ms:10000});console.log(id);");
  assert.equal(record(dir,id).status,'succeeded');
  const out=run(dir,"const r=await j.handleGetJob({id:"+JSON.stringify(id)+"});console.log(r.content[0].text);");
  assert.match(out,/SUCCEEDED/);assert.match(out,/fixture result/);
 }finally{rmSync(dir,{recursive:true,force:true});}
});
test('interrupted job preserves completed steps, marks uncertain outcome and never replays',async()=>{
 const dir=fixture();
 const code=imports+"let n=0;j.setJobToolExecutor(async()=>{if(++n===1)return {content:[{type:'text',text:'first checkpoint'}]};return new Promise(()=>{});});const r=await j.handleSpawnJob({steps:[{tool:'read_files',args:{}},{tool:'read_files',args:{}}]});console.log(r.structuredContent.id);";
 const child=spawn(process.execPath,['--input-type=module','-e',code],{env:{...process.env,BRC_HOME:dir},stdio:['ignore','pipe','ignore']});
 try{
  const [data]=await once(child.stdout,'data');const id=data.toString().trim();
  const deadline=Date.now()+8000;
  while(record(dir,id).results.length!==1&&Date.now()<deadline)await new Promise(r=>setTimeout(r,25));
  assert.equal(record(dir,id).results.length,1);assert.equal(record(dir,id).status,'running');
  const exited=once(child,'exit');child.kill('SIGKILL');await exited;
  const out=run(dir,"j.setJobToolExecutor(async()=>{throw Error('unexpected replay')});const r=await j.handleGetJob({id:"+JSON.stringify(id)+"});console.log(r.content[0].text);");
  assert.match(out,/FAILED/);assert.match(out,/first checkpoint/);assert.match(out,/execution outcome is unknown/);assert.equal(record(dir,id).status,'failed');assert.equal(record(dir,id).results.length,1);
 }finally{if(child.exitCode===null&&child.signalCode===null)child.kill();rmSync(dir,{recursive:true,force:true});}
});
