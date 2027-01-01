import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PrivacyManager } from '../dist/transport/privacy.js';
import { WsClient } from '../dist/transport/ws-client.js';
import { WebSocketServer } from 'ws';

function fixture(t) {
  const root=mkdtempSync(path.join(tmpdir(),'brc-privacy-test-'));
  const statuses=[];
  const m=new PrivacyManager(s=>statuses.push(s),root);
  m.start();
  t.after(()=>{m.stop();rmSync(root,{recursive:true,force:true});});
  return {root,m,statuses};
}
const textResult=text=>({content:[{type:'text',text}]});
test('privacy initially off, cannot enable without a model', async t=>{
  const {m}=fixture(t);
  assert.equal(m.status().enabled,false);
  assert.equal(m.status().installed,false);
  assert.equal(await m.action('enable'),false);
  assert.equal(await m.action('unknown'),false);
  assert.equal(m.needsProtection(m.stamp(),false),false);
});
test('corrupt persisted settings fail closed', async t=>{
  const root=mkdtempSync(path.join(tmpdir(),'brc-privacy-test-'));
  writeFileSync(path.join(root,'privacy.json'),'{invalid');
  const m=new PrivacyManager(()=>{},root);
  t.after(()=>{m.stop();rmSync(root,{recursive:true,force:true});});
  assert.equal(m.status().enabled,true);
  const unavailable=await m.protect({
    ...textResult('fixture@example.org'),
    structuredContent:{exitCode:0,stdout:'fixture@example.org',secret:'synthetic-secret'},
    _meta:{private:'synthetic-meta'}
  });
  assert.equal(unavailable.isError,true);
  assert.equal(unavailable.structuredContent.error.code,'PRIVACY_BLOCKED');
  assert.equal(unavailable.structuredContent.error.retryable,false);
  assert.equal(unavailable.structuredContent.redactionIncomplete,true);
  assert.equal(unavailable.structuredContent.partialResult,undefined);
  assert.equal(unavailable.content[0].text,'[SECRET]');
  assert.doesNotMatch(JSON.stringify(unavailable),/fixture@example\.org|synthetic-secret|synthetic-meta|exitCode/);
  assert.equal(await m.action('disable'),true);
  assert.equal(m.status().enabled,false);
});
test('unverified download is rejected and temporary files are removed', async t=>{
  const {root,m,statuses}=fixture(t);
  const original=globalThis.fetch;
  globalThis.fetch=async()=>new Response(new Uint8Array([1,2,3]));
  t.after(()=>{globalThis.fetch=original;});
  assert.equal(await m.action('download'),false);
  assert.equal(m.status().installed,false);
  assert.equal(m.status().error,true);
  assert.equal(statuses.some(s=>s.busy==='download'),true);
  assert.equal(existsSync(path.join(root,'privacy-model')),false);
  assert.equal(existsSync(path.join(root,'.privacy-model-download')),false);
  assert.equal(await m.action('remove'),true);
  assert.equal(m.status().error,false);
});
test('real pinned Newmean model: download, local inference, restart, disable, remove',
  {skip:process.env.BRC_PRIVACY_REAL_MODEL!=='1',timeout:240000},async t=>{
    const {root,m,statuses}=fixture(t);
    assert.equal(await m.action('download'),true,JSON.stringify(m.status()));
    assert.equal(m.status().installed,true);
    assert.equal(statuses.some(s=>s.progress===100),true);
    assert.equal(await m.action('enable'),true,JSON.stringify(m.status()));
    const r=await m.protect({content:[{type:'text',text:'Email: fixture@example.org. 이름: 김민지. 전화번호: 010-1234-5678.'}],structuredContent:{email:'fixture@example.org',count:42}});
    assert.equal(r.isError,undefined,JSON.stringify(r));
    assert.doesNotMatch(JSON.stringify(r),/fixture@example\.org|010-1234-5678|김민지/);
    assert.equal(r.structuredContent.count,42);
    const blocked=await m.protect({content:[{type:'image',mimeType:'image/png',data:'AA=='}]});
    assert.equal(blocked.structuredContent.error.code,'PRIVACY_BLOCKED');
    assert.equal(blocked.structuredContent.redactionIncomplete,true);
    assert.equal(blocked.content[0].text,'[SECRET]');
    assert.equal(blocked.isError,true);
    assert.doesNotMatch(JSON.stringify(blocked),/AA==|image\/png/);
    const mixed=await m.protect({
      content:[
        {type:'text',text:'Email: fixture@example.org'},
        {type:'image',mimeType:'image/png',data:'AA=='},
        {type:'text',text:'data:text/plain;base64,c3ludGhldGlj'},
        {type:'text',text:'A '.repeat(16_500)+'synthetic-oversize'},
      ],
      structuredContent:{
        count:42,email:'fixture@example.org',
        output:'data:text/plain;base64,c3ludGhldGlj',
      },
      _meta:{private:'synthetic-meta'}
    });
    assert.equal(mixed.isError,true);
    assert.equal(mixed.structuredContent.redactionIncomplete,true);
    assert.equal(mixed.structuredContent.error.retryable,false);
    assert.equal(mixed.structuredContent.partialResult.count,42);
    assert.equal(mixed.structuredContent.partialResult.output,'[SECRET]');
    assert.deepEqual(mixed.content.slice(1,4).map(c=>c.text),['[SECRET]','[SECRET]','[SECRET]']);
    assert.match(mixed.content[0].text,/\[EMAIL\]/);
    assert.doesNotMatch(JSON.stringify(mixed),/fixture@example\.org|AA==|c3ludGhldGlj|synthetic-oversize|synthetic-meta|image\/png/);
    const oversized=await m.protect(textResult('synthetic-global-overflow '.repeat(30_000)));
    assert.equal(oversized.isError,true);
    assert.equal(oversized.structuredContent.redactionIncomplete,true);
    assert.equal(oversized.structuredContent.partialResult,undefined);
    assert.equal(oversized.content[0].text,'[SECRET]');
    assert.doesNotMatch(JSON.stringify(oversized),/synthetic-global-overflow/);
    const stamp=m.stamp();
    assert.equal(await m.action('disable'),true);
    assert.equal(m.needsProtection(stamp,true),true);
    assert.equal(m.needsProtection(m.stamp(),false),false);
    assert.equal(await m.action('enable'),true);
    m.stop();
    const restarted=new PrivacyManager(()=>{},root);
    t.after(()=>restarted.stop());
    restarted.start();
    assert.equal(restarted.status().enabled,true);
    for(let i=0;i<100&&restarted.status().error;i++) await new Promise(r=>setTimeout(r,100));
    assert.equal(restarted.status().error,false);
    assert.equal(await restarted.action('disable'),true);
    restarted.stop();
    await exerciseTransport(root);
    assert.equal(existsSync(path.join(root,'privacy-model')),false);
  });

test('privacy worker crash fails closed and recovers automatically with bounded backoff', async t => {
  const root=mkdtempSync(path.join(tmpdir(),'brc-privacy-crash-test-'));
  const modelDir=path.join(root,'privacy-model');
  mkdirSync(modelDir);
  writeFileSync(path.join(modelDir,'crash-once.flag'),'1');
  writeFileSync(path.join(root,'privacy.json'),JSON.stringify({enabled:true}));
  const statuses=[];
  const m=new PrivacyManager(s=>statuses.push(s),root,{
    hasModel:()=>true,
    workerScript:new URL('./fixtures/privacy-worker-crash.mjs',import.meta.url),
    restartBaseDelayMs:20,
    restartMaxDelayMs:80,
  });
  m.start();
  t.after(()=>{m.stop();rmSync(root,{recursive:true,force:true});});
  for(let i=0;i<300&&m.status().error;i++) await new Promise(r=>setTimeout(r,10));
  assert.equal(m.status().enabled,true);
  assert.equal(m.status().error,false);
  const blocked=await m.protect(textResult('Email: fixture@example.org'));
  assert.equal(blocked.isError,true);
  assert.equal(blocked.structuredContent.error.code,'PRIVACY_BLOCKED');
  assert.equal(blocked.structuredContent.redactionIncomplete,true);
  assert.doesNotMatch(JSON.stringify(blocked),/fixture@example\.org/);
  // While the worker is down, protection stays fail-closed.
  const whileDown=await m.protect(textResult('Email: fixture@example.org'));
  assert.equal(whileDown.isError,true);
  assert.equal(whileDown.structuredContent.error.code,'PRIVACY_BLOCKED');
  assert.doesNotMatch(JSON.stringify(whileDown),/fixture@example\.org/);
  for(let i=0;i<400&&m.status().error;i++) await new Promise(r=>setTimeout(r,10));
  assert.equal(m.status().error,false);
  const recovered=await m.protect(textResult('Email: fixture@example.org'));
  assert.equal(recovered.isError,undefined,JSON.stringify(recovered));
  assert.doesNotMatch(JSON.stringify(recovered),/fixture@example\.org/);
  assert.match(JSON.stringify(recovered),/\[EMAIL\]/);
  assert.equal(statuses.some(s=>s.error===true),true);
  assert.equal(statuses.at(-1).error,false);
});

async function exerciseTransport(root){
  const previous=process.env.BRC_HOME;process.env.BRC_HOME=root;
  const server=new WebSocketServer({host:'127.0.0.1',port:0});
  await new Promise(resolve=>server.once('listening',resolve));
  let socket;
  const frames=[];
  server.on('connection',ws=>{
    socket=ws;
    ws.on('message',raw=>{
      const m=JSON.parse(String(raw));frames.push(m);
      if(m.type==='hello')ws.send(JSON.stringify({type:'welcome',protocol:1,relayVersion:'test',serverTime:Date.now()}));
    });
  });
  const client=new WsClient({
    relayUrl:'http://127.0.0.1:'+server.address().port,token:'fixture',deviceId:'fixture',
    name:'fixture',agentVersion:'test',coreVersion:'test',tools:[],
    callTool:async(name)=>name==='binary'?{content:[{type:'image',data:'AA==',mimeType:'image/png'}]}:
      {content:[{type:'text',text:'Email: fixture@example.org'}],structuredContent:{email:'fixture@example.org',count:42,optional:undefined}}
  });
  const wait=async(predicate)=>{
    for(let i=0;i<1200;i++){const m=frames.find(predicate);if(m)return m;await new Promise(r=>setTimeout(r,50));}
    throw Error('Expected transport frame not received');
  };
  const send=message=>socket.send(JSON.stringify(message));
  const action=async(action,predicate)=>{
    const before=frames.length;send({type:'privacy_admin',action});
    return wait(m=>frames.indexOf(m)>=before&&m.type==='privacy_status'&&m.status.busy===null&&predicate(m.status));
  };
  const call=async(id,tool='echo')=>{
    send({type:'call',id,tool,args:{},timeoutMs:90000});
    return (await wait(m=>m.type==='result'&&m.id===id)).result;
  };
  try{
    client.start();
    await wait(m=>m.type==='privacy_status'&&m.status.installed&&!m.status.enabled);
    assert.match(JSON.stringify(await call('before')),/fixture@example\.org/);
    await action('enable',s=>s.enabled&&!s.error);
    const masked=await call('protected');
    assert.equal(masked.isError,undefined);
    assert.doesNotMatch(JSON.stringify(masked),/fixture@example\.org/);
    assert.equal(masked.structuredContent.count,42);
    const blocked=await call('binary','binary');
    assert.equal(blocked.structuredContent.error.code,'PRIVACY_BLOCKED');
    assert.equal(blocked.structuredContent.redactionIncomplete,true);
    assert.equal(blocked.isError,true);
    assert.equal(blocked.content[0].text,'[SECRET]');
    assert.doesNotMatch(JSON.stringify(blocked),/AA==|image\/png/);
    await action('disable',s=>!s.enabled&&!s.error);
    assert.match(JSON.stringify(await call('after')),/fixture@example\.org/);
    await action('remove',s=>!s.installed&&!s.enabled&&!s.error);
  }finally{
    client.stop();socket?.terminate();
    await new Promise(resolve=>server.close(resolve));
    if(previous===undefined)delete process.env.BRC_HOME;else process.env.BRC_HOME=previous;
  }
}
