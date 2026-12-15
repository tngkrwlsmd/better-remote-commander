import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('protected jobs require individual approval, keep checkpoints private and release only locally reviewed output',async()=>{
  const home=await mkdtemp(join(tmpdir(),'brc-protected-jobs-'));
  const previous=process.env.BRC_HOME;
  process.env.BRC_HOME=home;
  let approved;
  try {
    const {ApprovedCommand}=await import('../dist/runtime/approved-command.js');
    const {handleSpawnJob,handleGetJob,handleWaitJobs}=await import('../dist/tools/jobs.js');
    const signal=new AbortController().signal;
    const secret='synthetic-private-fixture';
    const start={action:'start',command:'echo '+secret,cwd:process.cwd(),timeout_ms:180000};
    const denied=new ApprovedCommand(async()=>false);
    assert.equal((await denied.callJob(start,signal)).structuredContent.error.code,'LOCAL_APPROVAL_REQUIRED');
    assert.equal((await denied.callJob({...start,steps:[{command:'echo invalid'}]},signal)).structuredContent.error.code,'INVALID_ARGUMENT');
    let share=false,approvalCount=0,reviewCount=0;
    approved=new ApprovedCommand(async(message)=>{approvalCount++;assert.match(message,/180000/);return true},
      async(message)=>{reviewCount++;assert.doesNotMatch(message,new RegExp(secret));assert.match(message,/REDACTED/);return share},
      async(text)=>text.replaceAll(secret,'REDACTED'));
    const created=await approved.callJob(start,signal);
    const id=created.structuredContent.id;
    assert.ok(id,JSON.stringify(created));
    assert.doesNotMatch(JSON.stringify(created),new RegExp(secret));
    const checkpoint=()=>readFile(join(home,'jobs',id+'.json'),'utf8');
    assert.doesNotMatch(await checkpoint(),new RegExp(secret));
    const waited=await approved.callJob({action:'wait',ids:[id],timeout_ms:30000},signal);
    assert.equal(waited.structuredContent.jobs[0].status,'succeeded',JSON.stringify(waited));
    assert.doesNotMatch(JSON.stringify(waited),new RegExp(secret));
    assert.doesNotMatch(await checkpoint(),new RegExp(secret));
    const deniedOutput=await approved.callJob({action:'get',id},signal);
    assert.equal(deniedOutput.structuredContent.outputWithheld,true);
    assert.doesNotMatch(JSON.stringify(deniedOutput),new RegExp(secret));
    share=true;
    const released=await approved.callJob({action:'get',id},signal);
    assert.equal(released.structuredContent.outputWithheld,false);
    assert.match(JSON.stringify(released),/REDACTED/);
    assert.doesNotMatch(JSON.stringify(released),new RegExp(secret));
    assert.equal(approvalCount,1);
    assert.equal(reviewCount,2);
    assert.doesNotMatch(JSON.stringify(await handleGetJob({id})),new RegExp(secret));
    const ordinary=await handleSpawnJob({command:'echo normal-history-fixture',cwd:process.cwd(),timeout_ms:10000});
    const ordinaryId=ordinary.structuredContent.id;
    assert.equal((await approved.callJob({action:'get',id:ordinaryId},signal)).isError,true);
    assert.equal((await approved.callJob({action:'cancel',ids:[ordinaryId]},signal)).isError,true);
    assert.doesNotMatch(JSON.stringify(await approved.callJob({action:'list'},signal)),/normal-history-fixture/);
    await handleWaitJobs({ids:[ordinaryId],timeout_ms:10000});
    approved.stopJobs();
    const afterStop=await approved.callJob({action:'get',id},signal);
    assert.equal(afterStop.structuredContent.outputWithheld,true);
    assert.equal(reviewCount,2);
    assert.doesNotMatch(await checkpoint(),new RegExp(secret));
    const long=await approved.callJob({...start,command:'node -e "setTimeout(()=>console.log(123),60000)"'},signal);
    const longId=long.structuredContent.id;
    assert.ok(longId,JSON.stringify(long));
    await new Promise(r=>setTimeout(r,150));
    const active=await approved.callJob({action:'list',status:'active'},signal);
    assert.ok(active.structuredContent.count>=1);
    await approved.callJob({action:'cancel',ids:[longId]},signal);
    const cancelled=await approved.callJob({action:'wait',ids:[longId],timeout_ms:10000},signal);
    assert.equal(cancelled.structuredContent.jobs[0].status,'cancelled',JSON.stringify(cancelled));
    assert.equal(cancelled.structuredContent.jobs[0].success,false);
  }finally{
    approved?.stopJobs();
    if(previous===undefined)delete process.env.BRC_HOME;else process.env.BRC_HOME=previous;
    await rm(home,{recursive:true,force:true});
  }
});

test('version query prints a version and exits without pairing or connecting',async()=>{
  const home=await mkdtemp(join(tmpdir(),'brc-version-'));
  try{
    const cli=fileURLToPath(new URL('../dist/cli.js',import.meta.url));
    const r=spawnSync(process.execPath,[cli,'--version'],{env:{...process.env,BRC_HOME:home},encoding:'utf8',timeout:20000});
    assert.equal(r.status,0,JSON.stringify(r));
    assert.match(r.stdout,/^brc-agent \d+\.\d+\.\d+ \(core [^)]*\)\s*$/);
    assert.doesNotMatch(r.stdout+r.stderr,/connecting|pairing/i);
  }finally{await rm(home,{recursive:true,force:true});}
});
