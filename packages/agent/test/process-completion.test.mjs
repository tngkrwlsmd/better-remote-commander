import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const dir=mkdtempSync(join(tmpdir(),'brc-pipe-test-'));
process.env.BRC_HOME=dir;
const {runCommandCore}=await import('../dist/tools/brc-tools.js');
const {handleSpawnJob,handleWaitJobs,handleGetJob,handleCancelJob}=await import('../dist/tools/jobs.js');
const cmd='node -e "const c=require(\'child_process\').spawn(process.execPath,[\'-e\',\'setTimeout(()=>{},8000)\'],{stdio:[\'ignore\',\'inherit\',\'inherit\'],windowsHide:true,detached:true});c.unref();console.log(\'parent done\')"';
test('inherited handles return bounded uncertain outcome',async()=>{
 const r=await runCommandCore({command:cmd,timeout_ms:2500},{maxTimeoutMs:10000,failOnNonZero:true});
 assert.equal(r.isError,true);
 assert.equal(r.structuredContent.completionUnconfirmed,true);
 assert.ok(r.structuredContent.durationMs<6500,JSON.stringify(r.structuredContent));
 assert.match(r.content[0].text,/parent done/);
 assert.match(r.content[0].text,/could not be confirmed/);
});
test('ordinary command retains true exit code',async()=>{
 const r=await runCommandCore({command:'node -e "console.log(123);process.exit(7)"',timeout_ms:5000},{maxTimeoutMs:10000,failOnNonZero:true});
 assert.equal(r.structuredContent.exitCode,7);
 assert.equal(r.structuredContent.completionUnconfirmed,false);
 assert.match(r.content[0].text,/123/);
});
test('timed out job releases lock and subsequent job completes',async()=>{
 const r=await handleSpawnJob({command:'node -e "setTimeout(()=>{},8000)"',timeout_ms:1200});
 const id=r.structuredContent.id;
 const w=await handleWaitJobs({ids:[id],timeout_ms:8000});
 assert.match(w.content[0].text,/TIMED_OUT/);
 const g=await handleGetJob({id});
 assert.match(g.content[0].text,/TIMED_OUT/);
 const r2=await handleSpawnJob({command:'node -e "console.log(42)"',timeout_ms:5000});
 const w2=await handleWaitJobs({ids:[r2.structuredContent.id],timeout_ms:8000});
 assert.match(w2.content[0].text,/SUCCEEDED/);
 assert.match(w2.content[0].text,/42/);
});
test('cancelled job reaches terminal state',async()=>{
 const r=await handleSpawnJob({command:'node -e "setTimeout(()=>{},8000)"',timeout_ms:10000});
 await new Promise(resolve=>setTimeout(resolve,500));
 await handleCancelJob({ids:[r.structuredContent.id]});
 const g=await handleGetJob({id:r.structuredContent.id});
 assert.match(g.content[0].text,/CANCELLED/);
});
process.on('exit',()=>{try{rmSync(dir,{recursive:true,force:true})}catch{}});
