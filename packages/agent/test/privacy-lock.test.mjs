import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { PrivacyLock, loadReviewedCopy } from '../dist/runtime/privacy-lock.js';

const request = {path:'privacy-share',files:[{path:'approved.txt',offset:0,length:2}]};
test('default lock denies all host operations and unknown tools',()=>{
  const locked = new PrivacyLock();
  for(const name of ['read_files','run_command','jobs','checks','worktrees','git','search','edit_files','project_context','call_plugin_tool','unknown']) {
    assert.equal(locked.call(name,request).structuredContent.error.code,'PRIVACY_LOCKED');
  }
});
test('only reviewed text, never original paths or unauthorized ranges',()=>{
  const locked = new PrivacyLock('합성 텍스트\napproved\nlast');
  const r=locked.call('read_files',request);
  assert.equal(r.isError,false);
  assert.equal(r.structuredContent.files[0].content,'합성 텍스트\napproved');
  assert.equal(r.structuredContent.files[0].hasMoreLines,true);
  for(const name of ['../private.jpg','/etc/passwd','C:\\private.txt','approved.txt/../x','APPROVED.TXT']) {
    assert.equal(locked.call('read_files',{...request,files:[{path:name}]}).isError,true);
  }
  assert.equal(locked.call('read_files',{...request,path:'..'}).isError,true);
  assert.equal(locked.call('read_files',{...request,files:[{path:'approved.txt',offset:-1}]}).isError,true);
  assert.equal(locked.call('read_files',{...request,files:[{path:'approved.txt',expected_sha256:'wrong'}]}).isError,true);
});
test('explicit local copy is bounded and strictly UTF-8',async()=>{
  const tmp=await mkdtemp(path.join(os.tmpdir(),'privacy-lock-'));
  try {
    const f=path.join(tmp,'copy.txt');
    await writeFile(f,'approved');
    assert.equal(await loadReviewedCopy(f),'approved');
    await writeFile(f,Buffer.from([0xff,0x00]));
    await assert.rejects(loadReviewedCopy(f));
    await writeFile(f,Buffer.alloc(65537));
    await assert.rejects(loadReviewedCopy(f));
  } finally { await rm(tmp,{recursive:true,force:true}); }
});
test('transport rejects tool and plugin frames before ordinary dispatcher',async()=>{
  const { WsClient } = await import('../dist/transport/ws-client.js');
  let executed=0;
  const client=new WsClient({relayUrl:'https://example.invalid',token:'fixture',deviceId:'fixture',name:'fixture',agentVersion:'test',coreVersion:'test',tools:[],callTool:async()=>{executed++;throw Error('unexpected execution');},privacyLock:new PrivacyLock()});
  const frames=[];
  client.send=(frame)=>frames.push(frame);
  await client.onMessage(Buffer.from(JSON.stringify({type:'call',id:'call1',tool:'run_command',args:{command:'synthetic'}})));
  await client.onMessage(Buffer.from(JSON.stringify({type:'plugin_admin',id:'plug1',action:'install'})));
  assert.equal(executed,0);
  assert.equal(frames.find(x=>x.id==='call1')?.result?.structuredContent?.error?.code,'PRIVACY_LOCKED');
  assert.equal(frames.find(x=>x.id==='plug1')?.error,'PRIVACY_LOCKED');
});
