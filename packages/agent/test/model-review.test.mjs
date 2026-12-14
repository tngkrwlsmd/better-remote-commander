import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, readdir, mkdir, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {randomUUID} from 'node:crypto';
import {waitForModelReview,reviewModel} from '../dist/runtime/model-review.js';

async function pending(home) {
  for(let i=0;i<100;i++){
    if((await readdir(home)).some(n=>n.startsWith('model-review-')))return;
    await sleep(20);
  }
  assert.fail('missing pending review');
}
for(const choice of ['large','off'])test('service accepts only the current local '+choice+' decision',async t=>{
  const home=await mkdtemp(path.join(tmpdir(),'brc-review-'));
  const other=await mkdtemp(path.join(tmpdir(),'brc-isolated-'));
  const ac=new AbortController();
  t.after(async()=>{ac.abort();await Promise.all([home,other].map(d=>rm(d,{recursive:true,force:true})));});
  const waiting=waitForModelReview(home,choice,ac.signal);
  await pending(home);
  assert.equal(await reviewModel(other,async()=>true),false);
  assert.equal(await waitForModelReview(home,choice,ac.signal),false);
  assert.equal(await reviewModel(home,async c=>c===choice),true);
  assert.equal(await waiting,true);
  assert.equal(await reviewModel(home,async()=>true),false);
  assert.deepEqual(await readdir(home),[]);
});
test('denial, expiry and disconnect never apply a model change',async t=>{
  const home=await mkdtemp(path.join(tmpdir(),'brc-deny-'));
  const ac=new AbortController();
  t.after(async()=>{ac.abort();await rm(home,{recursive:true,force:true});});
  await mkdir(path.join(home,'model-review-off-'+(Date.now()-1)+'-'+randomUUID()),{mode:0o700});
  assert.equal(await reviewModel(home,async()=>true),false);
  const first=waitForModelReview(home,'off',ac.signal);
  await pending(home);
  assert.equal(await reviewModel(home,async()=>false),false);
  assert.equal(await first,false);
  const next=waitForModelReview(home,'large',ac.signal);
  await pending(home);
  ac.abort();
  assert.equal(await next,false);
  assert.deepEqual(await readdir(home),[]);
});

test('apply least privilege to protected service installations only',async()=>{
  const {serviceRestrictions}=await import('../dist/service.js');
  assert.equal(serviceRestrictions(['--no-plugins']), '');
  for(const mode of ['--privacy-lock','--privacy-maintenance']){
    const settings=serviceRestrictions([mode]).split('\n');
    assert.ok(settings.includes('NoNewPrivileges=yes'));
    assert.ok(settings.includes('CapabilityBoundingSet='));
    assert.ok(settings.includes('UMask=0077'));
  }
});
