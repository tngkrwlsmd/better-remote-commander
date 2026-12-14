import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, writeFile, readFile, stat, rm, realpath} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {maskSpans,activateVerifiedProfile,PROFILE} from '../dist/runtime/privacy-model.js';
import {ApprovedCommand} from '../dist/runtime/approved-command.js';
import {sanitizePrivacyStatus} from 'brc-shared';
test('Korean rules cover missed values without touching ordinary build output',()=>{
  const values=['990101-1000000','010-0000-1234','000-000-000000','00-00-000000-00','840217','FixtureOnly!92','구하늘','fixture@example.org','서울특별시 가상구 예시로 123'];
  const text='주민등록번호: '+values[0]+'\n전화: '+values[1]+'\n계좌번호: '+values[2]+'\n운전면허번호: '+values[3]+'\n인증번호: '+values[4]+'\n비밀번호: '+values[5]+'\n이름: '+values[6]+'\nEmail: '+values[7]+'\n주소: '+values[8];
  const masked=maskSpans(text,[]);
  for(const v of values)assert.ok(!masked.includes(v),v);
  assert.equal(maskSpans('Build 2.0.18 port 8788',[]),'Build 2.0.18 port 8788');
  assert.equal(maskSpans('a🙂b',[{start:2,end:3}]),'a**b');
});
test('privacy status accepts only known combinations and no arbitrary strings',()=>{
  assert.deepEqual(sanitizePrivacyStatus({mode:'maintenance',model:'large',state:'ready',secret:'ignored'}),{mode:'maintenance',model:'large',state:'ready'});
  assert.equal(sanitizePrivacyStatus({mode:'normal',model:'large',state:'ready'}),undefined);
  assert.equal(sanitizePrivacyStatus({mode:'locked',model:'off',state:'ready'}),undefined);
});
test('previous registered model removed after activation; unknown files preserved',async()=>{
  const tmp=await realpath(await mkdtemp(path.join(os.tmpdir(),'brc-model-fixture-')));
  try{
    const prior='newmean-large-v1.0.0-q4',dir=path.join(tmp,prior);
    await mkdir(dir);await writeFile(path.join(dir,'model_q4.onnx'),'fixture');await writeFile(path.join(dir,'tokenizer.web.json'),'fixture');await writeFile(path.join(dir,'user-file.txt'),'preserve');
    await writeFile(path.join(tmp,'active.json'),JSON.stringify(prior));
    assert.equal(await activateVerifiedProfile(tmp),true);
    await assert.rejects(stat(path.join(dir,'model_q4.onnx')));
    assert.equal(await readFile(path.join(dir,'user-file.txt'),'utf8'),'preserve');
    assert.equal(JSON.parse(await readFile(path.join(tmp,'active.json'),'utf8')),PROFILE);
    assert.equal(await activateVerifiedProfile(tmp),true);
  }finally{await rm(tmp,{recursive:true,force:true});}
});
test('model failure withholds all output even when local approval callback allows sharing',async()=>{
  let review=0;
  const a=new ApprovedCommand(async()=>true,async()=>{review++;return true},async()=>{throw Error('model failed');});
  const r=await a.call({program:process.execPath,cwd:process.cwd()},async()=>({structuredContent:{exitCode:0,stdout:'private fixture'},content:[]}),new AbortController().signal);
  assert.equal(r.structuredContent.outputWithheld,true);
  assert.equal(r.structuredContent.privacyAnalysisFailed,true);
  assert.equal(review,0);
  assert.doesNotMatch(JSON.stringify(r),/private fixture/);
});
test('model choice persists independently for two device installations',async()=>{
  const {loadModelChoice,saveModelChoice}=await import('../dist/runtime/privacy-preference.js');
  const root=await mkdtemp(path.join(os.tmpdir(),'brc-model-settings-'));
  try{
    const a=path.join(root,'device-a'),b=path.join(root,'device-b');
    assert.equal(await loadModelChoice(a),'off');
    await saveModelChoice(a,'large');
    assert.equal(await loadModelChoice(a),'large');
    assert.equal(await loadModelChoice(b),'off');
    await saveModelChoice(a,'off');
    assert.equal(await loadModelChoice(a),'off');
    await writeFile(path.join(a,'privacy-model-choice.json'),'invalid');
    await assert.rejects(loadModelChoice(a));
  }finally{await rm(root,{recursive:true,force:true});}
});
test('privacy admin request requires local handler; pauses calls until completion',async()=>{
  const {WsClient}=await import('../dist/transport/ws-client.js');
  const {PrivacyLock}=await import('../dist/runtime/privacy-lock.js');
  const status={mode:'maintenance',model:'off',state:'disabled',canChange:true};
  let finish;
  const frames=[];
  const client=new WsClient({relayUrl:'https://example.invalid',token:'fixture',deviceId:'fixture',name:'fixture',agentVersion:'test',coreVersion:'test',tools:[],privacyLock:new PrivacyLock(),privacyStatus:status,callTool:async()=>{throw Error('not allowed');},changePrivacyModel:async(choice)=>{
    await new Promise(resolve=>{finish=resolve;});
    status.model=choice;status.state='ready';return 'applied';
  }});
  client.send=f=>frames.push(f);
  const change=client.onMessage(Buffer.from(JSON.stringify({type:'privacy_request',id:'one',model:'large'})));
  while(!finish)await new Promise(resolve=>setImmediate(resolve));
  await client.onMessage(Buffer.from(JSON.stringify({type:'call',id:'blocked',tool:'read_files',args:{}})));
  assert.equal(frames.find(f=>f.id==='blocked').result.structuredContent.error.code,'SETTINGS_OPEN');
  await client.onMessage(Buffer.from(JSON.stringify({type:'privacy_request',id:'two',model:'off'})));
  assert.equal(frames.find(f=>f.id==='two').outcome,'denied');
  finish();await change;
  assert.equal(frames.find(f=>f.id==='one').outcome,'applied');
  assert.equal(status.model,'large');
  assert.equal(status.state,'ready');
});
