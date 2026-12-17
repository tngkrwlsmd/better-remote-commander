// Reusable control-side adapter for the fixed-operation local native broker.
// Deliberately not enabled by the installed agent until production isolation is verified.
import net from 'node:net';
import {randomBytes} from 'node:crypto';
import {PolicyTransition} from './policy-transition.mjs';
import {compileDraft} from './policy-compiler.mjs';
const generation=()=>String((randomBytes(8).readBigUInt64LE()&0x3fffffffffffffffn)|0x6000000000000000n);
const MAX_PLAN=32*1024*1024,MAX_REPLY=1048600,MAX_REQUEST=262144;
const timeout=120000;
function connect(socket){
 return new Promise((resolve,reject)=>{
  const s=net.createConnection(socket);
  // An error after connection must also have a listener until its owner attaches.
  s.on('error',reject);
  s.setTimeout(timeout,()=>s.destroy(Error('Protection broker timeout')));
  s.once('connect',()=>resolve(s));
 });
}
export class BrokerClient{
 constructor(socket){this.socket=socket;}
 async command(op,id,text){
  if(!['drain','recover','status','remove','apply'].includes(op))throw Error('Invalid broker operation');
  if(['status','remove','apply'].includes(op)&&!(/^[1-9]\d{0,19}$/.test(id)))throw Error('Invalid generation');
  const payload=op==='apply'?Buffer.from(text):null;
  if(payload&&(!payload.length||payload.length>MAX_PLAN))throw Error('Invalid plan size');
  const s=await connect(this.socket);
  try{
   s.write(op+(id?' '+id:'')+(payload?' '+payload.length:'')+'\n');
   s.end(payload??undefined);
   let result='',n=0;
   for await(const chunk of s){n+=chunk.length;if(n>128)throw Error('Invalid broker reply');result+=chunk.toString('ascii');}
   if(result!=='RESULT 0\n')throw Error('Protection broker rejected '+op);
  }finally{s.destroy();}
 }
 async auditSnapshot(){
  const s=await connect(this.socket),chunks=[];let size=0;
  try{
   s.end('audit\n');
   for await(const chunk of s){
    size+=chunk.length;if(size>2*1024*1024+64)throw Error('Audit snapshot exceeds limit');
    chunks.push(chunk);
   }
   const all=Buffer.concat(chunks),end=all.indexOf(10);
   if(end<0||end>63)throw Error('Invalid audit snapshot');
   const header=all.subarray(0,end).toString('ascii'),data=all.subarray(end+1);
   if(header!=='AUDIT '+data.length||!data.length||data.length%48)throw Error('Audit snapshot unavailable or invalid');
   return data;
  }finally{s.destroy();}
 }
 async worker(id){
  const socket=await connect(this.socket);
  // A healthy worker may be idle indefinitely. Bound startup and individual
  // calls, not the interval between calls.
  socket.setTimeout(0);
  let dead=false,ready=false,buffer='',pending=new Map(),next=0;
  let readyResolve,readyReject;
  const started=new Promise((r,j)=>{readyResolve=r;readyReject=j;});
  const startTimer=setTimeout(()=>fail(Error('Protected worker start timeout')),15000);
  function fail(e){
   if(dead)return;dead=true;clearTimeout(startTimer);readyReject(e);
   for(const p of pending.values()){clearTimeout(p.timer);p.cleanup();p.reject(e);}
   pending.clear();socket.destroy();
  }
  const closed=new Promise(r=>socket.once('close',()=>{fail(Error('Protected worker disconnected'));r();}));
  socket.on('error',fail);
  socket.setEncoding('utf8');
  socket.on('data',chunk=>{
   try{
    buffer+=chunk;
    let end;
    while((end=buffer.indexOf('\n'))>=0){
     const line=buffer.slice(0,end);buffer=buffer.slice(end+1);
     if(Buffer.byteLength(line)>MAX_REPLY)throw Error('Worker reply exceeds limit');
     if(!line.startsWith('BRC_RPC '))continue;
     const reply=JSON.parse(line.slice(8));
     if(!ready&&reply.ready===true){ready=true;clearTimeout(startTimer);readyResolve();continue;}
     const p=pending.get(reply.id);
     if(!ready||!p||!reply.result||typeof reply.result!=='object')throw Error('Invalid worker reply');
     pending.delete(reply.id);clearTimeout(p.timer);p.cleanup();p.resolve(reply.result);
    }
    if(Buffer.byteLength(buffer)>MAX_REPLY)throw Error('Worker reply exceeds limit');
   }catch(e){fail(e);}
  });
  socket.write('run '+id+'\n');
  try{await started;}catch(e){socket.destroy();await closed;throw e;}
  return {get alive(){return !dead;},closed,close(){socket.destroy();},
   call(name,args,context,signal,internal=false){
    if(dead||!ready||pending.size>=16)return Promise.reject(Error('Protected worker unavailable or busy'));
    if(signal?.aborted)return Promise.reject(signal.reason??Error('Cancelled'));
    const id=++next,line=JSON.stringify(internal?{id,control:'state'}:{id,name,args,...(context?{context}:{})})+'\n';
    if(Buffer.byteLength(line)>MAX_REQUEST)return Promise.reject(Error('Worker request exceeds limit'));
    return new Promise((resolve,reject)=>{
     const duration=context?.deadline?Math.max(1000,Math.min(605000,context.deadline-Date.now()+5000)):60000;
     const timer=setTimeout(()=>fail(Error('Protected worker response timeout')),duration);
     const cancel=()=>socket.write(JSON.stringify({cancel:id})+'\n',e=>{if(e)fail(e);});
     const cleanup=()=>signal?.removeEventListener('abort',cancel);
     pending.set(id,{resolve,reject,timer,cleanup});
     socket.write(line,e=>{if(e)fail(e);});
     signal?.addEventListener('abort',cancel,{once:true});
     if(signal?.aborted)cancel();
    });
   }};
 }
}
export class BrokerPolicySession{
 #gate=new PolicyTransition();
 #channel;
 #generation;
 #calls=0;
 #closed=false;
 #closing=false;
 #closePromise;
 constructor(client){this.client=client;}
 get ready(){return !this.#closing&&!this.#closed&&this.#gate.ready&&!!this.#channel?.alive;}
 get changing(){return this.#gate.changing;}
 async #drain(){
  const old=this.#channel;this.#channel=undefined;
  try{await this.client.command('drain');}
  finally{if(old){old.close();await old.closed;}}
 }
 async #activate(snapshot){
  const plan=await compileDraft(snapshot),id=generation();
  await plan.verify();
  await this.client.command('apply',id,plan.text);
  this.#generation=id;
  // No worker is admitted if observed directory/target/mount identity changed during staging.
  await plan.verify();
  await this.client.command('status',id);
  this.#channel=await this.client.worker(id);
 }
 async initialize(snapshot){
  if(this.#closed||this.#closing)throw Error('Session closed');
  return this.#gate.change(async()=>{
   await this.#drain();await this.client.command('recover');
   try{await this.#activate(snapshot());}catch(e){await this.#drain();throw e;}
  });
 }
 async change(save,snapshot,onBusy){
  if(this.#closed||this.#closing)throw Error('Session closed');
  const available=this.ready;
  return this.#gate.change(async()=>{
   // Admission is already closed here. In-flight calls that have not
   // passed health verification cannot enter this generation, and calls
   // that have entered it are counted until their worker replies arrive.
   if(available&&onBusy){
    if(this.#calls)return onBusy();
    try{
     await this.client.command('status',this.#generation);
     const state=await this.#channel.call('',{},undefined,undefined,true);
     if(typeof state?.busy!=='boolean')throw Error('Invalid protected worker state');
     if(state.busy)return onBusy();
    }catch(e){await this.#drain();throw e;}
   }
   await this.#drain();
   try{const result=await save();await this.#activate(snapshot());return result;}
   catch(e){await this.#drain();throw e;}
  });
 }
 async verify(){
  if(!this.ready)throw Error('Protected worker unavailable');
  const id=this.#generation;
  await this.#gate.admit(()=>this.client.command('status',id),()=>{if(!this.ready)throw Error('Protected worker unavailable');},()=>this.#drain());
 }
 async dispatch(name,args,context,signal){
  if(!this.ready)throw Error('Protected worker unavailable');
  signal?.throwIfAborted();
  const channel=this.#channel,id=this.#generation;
  return this.#gate.admit(()=>this.client.command('status',id),async()=>{
   if(!this.ready)throw Error('Protected worker unavailable');
   signal?.throwIfAborted();
   this.#calls++;
   try{return await channel.call(name,args,context,signal);}
   finally{this.#calls--;}
  },()=>this.#drain());
 }
 async close({remove=false}={}){
  if(this.#closed)return;
  if(this.#closePromise)return this.#closePromise;
  // Immediately stop admissions, wait for the current activation/health
  // transaction, then durably drain the scope. Never race a new generation.
  this.#closing=true;
  const closing=(async()=>{
   await this.#gate.idle();
   await this.#gate.change(async()=>{
    await this.#drain();
    if(remove&&this.#generation)await this.client.command('remove',this.#generation);
    this.#closed=true;
   });
  })();
  this.#closePromise=closing;
  try{await closing;}finally{this.#closePromise=undefined;}
 }
}

// Explicit local caller only; never scheduled or enabled by the default agent.
// Credentials remain in the unprivileged control process, never the worker.
export async function uploadAuditSnapshot(client,relayUrl,token){
 const url=new URL(relayUrl);
 if(url.username||url.password||url.search||url.hash||
    !(url.protocol==='https:'||(url.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(url.hostname))))throw Error('Unsafe audit relay URL');
 url.pathname=url.pathname.replace(/\/$/,'')+'/device/file-protection/audit';
 const data=await client.auditSnapshot();
 const reply=await fetch(url,{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/octet-stream'},body:data,redirect:'error',signal:AbortSignal.timeout(15000)});
 if(reply.status!==204)throw Error('Audit relay rejected snapshot');
 return data.length/48;
}
