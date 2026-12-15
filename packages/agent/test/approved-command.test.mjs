import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ApprovedCommand } from '../dist/runtime/approved-command.js';
import { WsClient } from '../dist/transport/ws-client.js';
import { PrivacyLock } from '../dist/runtime/privacy-lock.js';
const args={program:process.execPath,argv:['-e','console.log("fixture")'],cwd:process.cwd(),timeout_ms:3000};
const output={structuredContent:{exitCode:0,commandExecuted:true,stdout:'fixture-personal-content',stderr:''},content:[]};
test('denial or invalid approval input never invokes dispatcher',async()=>{
  let runs=0;
  const a=new ApprovedCommand(async()=>false);
  const invoke=async()=>{runs++;return output};
  assert.equal((await a.call(args,invoke,new AbortController().signal)).structuredContent.error.code,'LOCAL_APPROVAL_REQUIRED');
  for(const raw of [{...args,approval:true},{...args,action:'start_session'},{...args,command:'test'},{...args,cwd:'.'}])
    assert.equal((await a.call(raw,invoke,new AbortController().signal)).structuredContent.error.code,'INVALID_ARGUMENT');
  assert.equal(runs,0);
});
test('one exact approval, no silent output disclosure or reuse',async()=>{
  const approvals=[],calls=[];
  const a=new ApprovedCommand(async(message,challenge)=>{approvals.push({message,challenge});return true},async()=>false);
  for(let i=0;i<2;i++){
    const r=await a.call(args,async(name,params)=>{calls.push({name,params});return output},new AbortController().signal);
    assert.equal(r.structuredContent.success,true);
    assert.equal(r.structuredContent.outputWithheld,true);
    assert.doesNotMatch(JSON.stringify(r),/fixture-personal-content/);
  }
  assert.equal(calls.length,2);
  assert.deepEqual(calls[0],{name:'run_command',params:{...args,maxOutputChars:8000}});
  assert.equal(approvals.length,2);
  assert.notEqual(approvals[0].challenge,approvals[1].challenge);
  assert.match(approvals[0].message,/console.log/);
});
test('separate local confirmation releases bounded exact stdout and stderr',async()=>{
  let count=0;
  const a=new ApprovedCommand(async()=>true,async(message)=>{count++;assert.match(message,/fixture-personal-content/);return true});
  const r=await a.call(args,async()=>output,new AbortController().signal);
  assert.equal(count,1);assert.equal(r.structuredContent.outputWithheld,false);assert.equal(r.structuredContent.stdout,'fixture-personal-content');
});
test('cancellation during approval prevents execution',async()=>{
  let runs=0;const controller=new AbortController();
  const a=new ApprovedCommand(async()=>{controller.abort();return true});
  const r=await a.call(args,async()=>{runs++;return output},controller.signal);
  assert.equal(r.structuredContent.error.code,'CANCELLED');assert.equal(runs,0);
});
test('protected transport denies other tools and routes approved commands',async()=>{
  let runs=0;
  const client=new WsClient({relayUrl:'https://example.invalid',token:'fixture',deviceId:'fixture',name:'fixture',agentVersion:'test',coreVersion:'test',tools:[],callTool:async()=>{runs++;return output},privacyLock:new PrivacyLock(),approvedCommand:new ApprovedCommand(async()=>true)});
  const frames=[];client.send=f=>frames.push(f);
  for(const [id,tool,a] of [['exec','run_command',args],['read','read_files',{path:'/private',files:[{path:'secret.txt'}]}],['job','jobs',{action:'start',command:'fixture'}]])
    await client.onMessage(Buffer.from(JSON.stringify({type:'call',id,tool,args:a})));
  assert.equal(runs,1);
  assert.equal(frames.find(f=>f.id==='exec').result.structuredContent.success,true);
  assert.equal(frames.find(f=>f.id==='read').result.structuredContent.error.code,'PRIVACY_LOCKED');
  assert.equal(frames.find(f=>f.id==='job').result.structuredContent.error.code,'INVALID_ARGUMENT');
});

test('shell text result can be reviewed and withheld without leaking it',async()=>{
  const shellOutput={structuredContent:{exitCode:0,commandExecuted:true},content:[{type:'text',text:'fixture-shell-output'}]};
  const shellArgs={command:'echo fixture',cwd:process.cwd(),timeout_ms:3000};
  const no=new ApprovedCommand(async()=>true,async()=>false);
  assert.doesNotMatch(JSON.stringify(await no.call(shellArgs,async()=>shellOutput,new AbortController().signal)),/fixture-shell-output/);
  const yes=new ApprovedCommand(async()=>true,async(message)=>{assert.match(message,/fixture-shell-output/);return true});
  const r=await yes.call(shellArgs,async()=>shellOutput,new AbortController().signal);
  assert.equal(r.structuredContent.text,'fixture-shell-output');
});
test('actual dispatcher performs a newly approved synthetic management command, withholds output until separately approved',async()=>{
  const fs=await import('node:fs/promises');
  const os=await import('node:os');
  const path=await import('node:path');
  const temp=await fs.mkdtemp(path.join(os.tmpdir(),'brc-approved-real-'));
  const previous=process.env.BRC_HOME;
  process.env.BRC_HOME=path.join(temp,'config');
  try {
    const {callTool}=await import('../dist/dispatcher.js');
    const marker=path.join(temp,'synthetic.txt');
    const cmd={program:process.execPath,argv:['-e','require("node:fs").writeFileSync(process.argv[1],"approved-fixture"); console.log("private-fixture-output")',marker],cwd:temp,timeout_ms:10000};
    const deny=new ApprovedCommand(async()=>false);
    const no=await deny.call(cmd,callTool,new AbortController().signal);
    assert.equal(no.structuredContent.error.code,'LOCAL_APPROVAL_REQUIRED');
    await assert.rejects(fs.stat(marker));
    const yes=new ApprovedCommand(async()=>true,async()=>false);
    const r=await yes.call(cmd,callTool,new AbortController().signal);
    assert.equal(r.structuredContent.success,true,JSON.stringify(r));
    assert.equal(await fs.readFile(marker,'utf8'),'approved-fixture');
    assert.equal(r.structuredContent.outputWithheld,true);
    assert.doesNotMatch(JSON.stringify(r),/private-fixture-output/);
  } finally {
    if(previous===undefined) delete process.env.BRC_HOME;else process.env.BRC_HOME=previous;
    await fs.rm(temp,{recursive:true,force:true});
  }
});
