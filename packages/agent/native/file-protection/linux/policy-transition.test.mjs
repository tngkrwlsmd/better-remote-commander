import {test} from 'node:test';
import assert from 'node:assert/strict';
import {PolicyTransition} from './policy-transition.mjs';
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
test('concurrent updates and admissions are rejected while transitioning',async()=>{
 const gate=new PolicyTransition(),hold=deferred();
 const first=gate.change(()=>hold.promise);
 await assert.rejects(gate.change(()=>assert.fail('concurrent update')),/already in progress/);
 await assert.rejects(gate.admit(()=>{},()=>assert.fail('admitted'),()=>{}),/unavailable/);
 hold.resolve();await first;
 assert.equal(await gate.admit(()=>{},()=>42,()=>{}),42);
});
test('a verification from the previous epoch cannot forward to the replacement worker',async()=>{
 const gate=new PolicyTransition(),hold=deferred();await gate.change(()=>{});
 const stale=gate.admit(()=>hold.promise,()=>assert.fail('stale admission'),()=>{});
 await gate.change(()=>{});hold.resolve();await assert.rejects(stale,/changed during/);
 assert.equal(gate.ready,true);
});
test('failed activation and failed health checks keep admission closed until recovery',async()=>{
 const gate=new PolicyTransition();await gate.change(()=>{});
 await assert.rejects(gate.change(()=>{throw Error('apply failed');}),/apply failed/);
 assert.equal(gate.ready,false);await gate.change(()=>{});
 const cleanup=deferred();let drained=0;
 const bad=gate.admit(()=>{throw Error('health failed');},()=>assert.fail('admitted'),async()=>{drained++;await cleanup.promise;});
 await assert.rejects(gate.change(()=>assert.fail('overlapping cleanup')),/already in progress/);
 cleanup.resolve();await assert.rejects(bad,/health failed/);assert.equal(drained,1);assert.equal(gate.ready,false);
 await gate.change(()=>{});assert.equal(gate.ready,true);
});
test('late health failure must not drain a newly activated generation',async()=>{
 const gate=new PolicyTransition(),hold=deferred();await gate.change(()=>{});
 const stale=gate.admit(async()=>{await hold.promise;throw Error('stale health');},()=>assert.fail('admitted'),()=>assert.fail('drained new worker'));
 await gate.change(()=>{});hold.resolve();await assert.rejects(stale,/stale health/);assert.equal(gate.ready,true);
});

test('idle waits for an actual activation or failed health drain',async()=>{
 const gate=new PolicyTransition(),hold=deferred();let idle=false;
 const change=gate.change(()=>hold.promise);
 const waiting=gate.idle().then(()=>{idle=true;});
 await Promise.resolve();assert.equal(idle,false);
 hold.resolve();await change;await waiting;assert.equal(idle,true);
 const cleanup=deferred();
 const bad=gate.admit(()=>{throw Error('health failed');},()=>assert.fail('admitted'),()=>cleanup.promise);
 const rejected=assert.rejects(bad,/health failed/);
 await Promise.resolve();idle=false;
 const barrier=gate.idle().then(()=>{idle=true;});
 await Promise.resolve();assert.equal(idle,false);
 cleanup.resolve();await rejected;await barrier;assert.equal(gate.ready,false);
});
