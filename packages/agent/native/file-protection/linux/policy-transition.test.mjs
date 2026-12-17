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

import {BrokerPolicySession} from './broker-session.mjs';
const fakeBroker=()=>{
 const commands=[];let workerBusy=false,holdCall,holdState,holdStatus;
 const client={
  async command(op){commands.push(op);if(op==='status'&&holdStatus){const h=holdStatus;holdStatus=undefined;await h.promise;}},
  async worker(){const closed=deferred();return {alive:true,closed:closed.promise,close(){this.alive=false;closed.resolve();},
   async call(name,args,ctx,signal,internal){
    if(internal){if(holdState)await holdState.promise;return {busy:workerBusy};}
    if(holdCall)await holdCall.promise;
    return {content:[]};
   }};}
 };
 return {client,commands,setBusy:v=>{workerBusy=v;},holdCall:()=>holdCall=deferred(),holdState:()=>holdState=deferred(),holdStatus:()=>holdStatus=deferred()};
};
const empty=()=>({rules:[]});
test('policy change refuses a foreground call or persistent job without draining',async()=>{
 const f=fakeBroker(),session=new BrokerPolicySession(f.client);
 await session.initialize(empty);const initial=f.commands.filter(x=>x==='drain').length;
 const hold=f.holdCall();const admitted=session.dispatch('example',{});await Promise.resolve();await Promise.resolve();
 const change=()=>session.change(()=>assert.fail('saved while busy'),empty,()=>({error:'busy'}));
 assert.deepEqual(await change(),{error:'busy'});assert.equal(session.ready,true);
 hold.resolve();await admitted;
 f.setBusy(true);assert.deepEqual(await change(),{error:'busy'});assert.equal(session.ready,true);
 assert.equal(f.commands.filter(x=>x==='drain').length,initial);
 f.setBusy(false);
 assert.equal(await session.change(()=>42,empty,()=>assert.fail('unexpected busy')),42);
 await session.close();
});
test('admission cannot race a policy idle check',async()=>{
 const f=fakeBroker(),session=new BrokerPolicySession(f.client);
 await session.initialize(empty);
 const old=f.holdStatus(),stale=session.dispatch('example',{});
 const rejected=assert.rejects(stale,/changed during/);
 const state=f.holdState();const changing=session.change(()=>42,empty,()=>assert.fail('unexpected busy'));
 await assert.rejects(session.dispatch('example',{}),/unavailable/);
 old.resolve();await rejected;state.resolve();
 assert.equal(await changing,42);assert.equal(session.ready,true);
 await session.close();
});
