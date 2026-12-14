import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm, symlink, link, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { ProtectedMaintenance } from '../dist/runtime/protected-maintenance.js';
import { PrivacyLock } from '../dist/runtime/privacy-lock.js';
import { WsClient } from '../dist/transport/ws-client.js';

async function fixture(fn) {
  const tmp=await realpath(await mkdtemp(path.join(os.tmpdir(),'brc-maintenance-')));
  const root=path.join(tmp,'synthetic-private-root');
  const outside=path.join(tmp,'outside');
  await mkdir(root); await mkdir(outside);
  await mkdir(path.join(root,'empty'));
  await mkdir(path.join(root,'nested'));
  await writeFile(path.join(root,'private-portfolio.pdf'),'secret-fixture-portfolio');
  await writeFile(path.join(root,'nested','personal-image.jpg'),'image-fixture');
  await writeFile(path.join(root,'zero.tmp'),'');
  await writeFile(path.join(outside,'outside.txt'),'outside-fixture');
  let links=0;
  try { await symlink(outside,path.join(root,'junction'),'junction'); links++; } catch {}
  try { await link(path.join(root,'private-portfolio.pdf'),path.join(root,'duplicate.pdf')); } catch {}
  const file=path.join(tmp,'policy.json');
  const program=await realpath(process.execPath);
  const task={id:'fixture',program,argv:['-e','console.log("synthetic-private-output")'],cwd:tmp,timeout_ms:5000};
  await writeFile(file,JSON.stringify({roots:[{id:'test',path:root}],tasks:[task]}));
  const maintenance=await ProtectedMaintenance.load(file);
  const call=(argv,invoke=async()=>{throw Error('Unexpected dispatch');},extra={})=>maintenance.call({program:'brc-maintenance',argv,...extra},invoke);
  try { await fn({tmp,root,outside,maintenance,call,task,links,file}); }
  finally { await maintenance.close(); await rm(tmp,{recursive:true,force:true}); }
}

test('metadata-only inventory does not return filenames, paths or contents, reports links and empty files',()=>fixture(async({call,links})=>{
  const status=await call(['status']);
  assert.equal(status.isError,false);
  assert.deepEqual(status.structuredContent.roots,['test']);
  const volume=await call(['volumes']);
  assert.equal(volume.structuredContent.volumes[0].id,'test');
  const start=await call(['scan-start','test','entries']);
  const id=start.structuredContent.scanId;
  assert.ok(id);
  const entries=[];
  let result;
  for(let i=0;i<50;i++){
    result=await call(['scan-next',id]);
    assert.equal(result.isError,false);
    entries.push(...result.structuredContent.entries);
    if(result.structuredContent.done)break;
  }
  assert.equal(result.structuredContent.complete,true);
  assert.equal(result.structuredContent.totals.zeroBytes,1);
  assert.equal(result.structuredContent.totals.emptyDirectories,1);
  assert.equal(result.structuredContent.totals.directories,2);
  assert.equal(result.structuredContent.totals.links,links);
  assert.ok(entries.some(e=>e.kind==='media'));
  assert.ok(entries.some(e=>e.kind==='document'));
  assert.equal(new Set(entries.map(e=>e.id)).size,entries.length);
  assert.doesNotMatch(JSON.stringify({status,volume,start,entries,result}),/private-portfolio|personal-image|synthetic-private-root|outside\.txt|secret-fixture|image-fixture/);
  assert.equal((await call(['scan-close',id])).isError,false);
}));
test('rejects raw commands, path injection, unknown actions and remote extra arguments',()=>fixture(async({maintenance,call})=>{
  for(const args of [
    {command:'cat /private'},
    {program:'node',argv:['-e','arbitrary']},
    {program:'brc-maintenance',argv:['scan-start','../private']},
    {program:'brc-maintenance',argv:['task-run','fixture','arbitrary']},
    {program:'brc-maintenance',argv:['status'],cwd:'/private'},
    {program:'brc-maintenance',argv:['task-run','unknown']},
  ]) assert.equal((await maintenance.call(args,async()=>{throw Error('Unexpected dispatch')})).structuredContent.error.code,'PRIVACY_LOCKED');
}));
test('only fixed locally configured task runs and output or errors are withheld',()=>fixture(async({call,task})=>{
  let invoked;
  const result=await call(['task-run','fixture'],async(name,args)=>{
    invoked={name,args};
    return {structuredContent:{exitCode:0,stdout:'synthetic-private-output',commandExecuted:true},content:[{type:'text',text:'synthetic-private-output'}]};
  });
  assert.deepEqual(invoked,{name:'run_command',args:{program:task.program,argv:task.argv,cwd:task.cwd,timeout_ms:5000,maxOutputChars:1000}});
  assert.equal(result.structuredContent.success,true);
  assert.doesNotMatch(JSON.stringify(result),/synthetic-private-output/);
  const bad=await call(['task-run','fixture'],async()=>({structuredContent:{exitCode:0,completionUnconfirmed:true},content:[]}));
  assert.equal(bad.isError,true);
  const fail=await call(['task-run','fixture'],async()=>{throw Error('private-path');});
  assert.doesNotMatch(JSON.stringify(fail),/private-path/);
}));
test('protected transport retains maintenance, blocks ordinary dispatch and plugin installs',()=>fixture(async({maintenance})=>{
  let ordinary=0;
  const client=new WsClient({relayUrl:'https://example.invalid',token:'fixture',deviceId:'fixture',name:'fixture',agentVersion:'test',coreVersion:'test',tools:[],callTool:async()=>{ordinary++;throw Error('unexpected');},privacyLock:new PrivacyLock(),protectedMaintenance:maintenance});
  const frames=[]; client.send=frame=>frames.push(frame);
  for(const [id,tool,args] of [
    ['status','run_command',{program:'brc-maintenance',argv:['status']}],
    ['raw','run_command',{command:'echo fixture'}],
    ['read','read_files',{path:'/private',files:[{path:'private.txt'}]}],
    ['jobs','jobs',{action:'start',command:'echo fixture'}],
  ]) await client.onMessage(Buffer.from(JSON.stringify({type:'call',id,tool,args})));
  await client.onMessage(Buffer.from(JSON.stringify({type:'plugin_admin',id:'plugin',action:'install'})));
  assert.equal(ordinary,0);
  assert.equal(frames.find(x=>x.id==='status').result.isError,false);
  for(const id of ['raw','read','jobs']) assert.equal(frames.find(x=>x.id===id).result.structuredContent.error.code,'PRIVACY_LOCKED');
  assert.equal(frames.find(x=>x.id==='plugin').error,'PRIVACY_LOCKED');
}));
