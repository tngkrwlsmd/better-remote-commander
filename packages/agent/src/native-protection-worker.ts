/** Root-selected argv entry for the separate, unprivileged protected worker.
 * It has no pairing token, relay client or policy administration protocol. */
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { withCallContext } from './context.js';
import type { ToolResult } from 'brc-shared';
if(process.platform!=='linux'||!process.getuid?.())throw Error('Native worker requires its dedicated non-root account');
const status=fs.readFileSync('/proc/self/status','utf8');
if(!/^NoNewPrivs:\s+1$/m.test(status)||!/^Seccomp:\s+2$/m.test(status))throw Error('Native worker isolation missing');
if(process.env.BRC_TOKEN||process.env.BRC_RELAY||process.env.BRC_DEVICE_ID)throw Error('Relay credentials must not reach the protected worker');
process.env.BRC_HOME=path.join(process.cwd(),'.brc-worker');
process.env.BRC_PLUGINS='none';
const {configManager}=await import('./core/config-manager.js');
const {callTool}=await import('./dispatcher.js');
const {hasActiveJobs}=await import('./tools/jobs.js');
const {hasOpenCommandSessions}=await import('./tools/command-session.js');
const send=(message:unknown)=>process.stdout.write('BRC_RPC '+JSON.stringify(message)+'\n');
const failure=(message:string):ToolResult=>({isError:true,content:[{type:'text',text:message}]});
const pending=new Map<number,AbortController>();
let chain=Promise.resolve();
let last=0;
send({ready:true});
try{
 for await(const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})){
  if(Buffer.byteLength(line)>262144)throw Error('Worker request too large');
  const q=JSON.parse(line);
  if(Object.hasOwn(q,'cancel')){
   if(!Number.isSafeInteger(q.cancel)||q.cancel<=0)throw Error('Invalid cancellation');
   pending.get(q.cancel)?.abort(new Error('Cancelled by the relay.'));
   continue;
  }
  const state=q.control==='state'&&Object.keys(q).length===2;
  if(!Number.isSafeInteger(q.id)||q.id<=last||(!state&&(typeof q.name!=='string'||!q.name||!q.args||typeof q.args!=='object'||Array.isArray(q.args)))||pending.size>=16)throw Error('Invalid worker request');
  last=q.id;
  if(state){chain=chain.then(()=>{send({id:q.id,result:{busy:hasActiveJobs()||hasOpenCommandSessions()}});});continue;}
  const controller=new AbortController();
  pending.set(q.id,controller);
  const ctx=q.context;
  if(ctx!==undefined&&(!ctx||typeof ctx.id!=='string'||!ctx.id||ctx.id.length>256|| (ctx.deadline!==undefined&&(!Number.isSafeInteger(ctx.deadline)||ctx.deadline>Date.now()+605000))))throw Error('Invalid worker call context');
  const deadline=ctx?.deadline??Date.now()+60000;
  const client=ctx?.client&&typeof ctx.client==='object'?{
   ...(typeof ctx.client.name==='string'?{name:ctx.client.name.slice(0,256)}:{}),
   ...(typeof ctx.client.version==='string'?{version:ctx.client.version.slice(0,256)}:{})
  }:null;
  const timer=setTimeout(()=>controller.abort(new Error('Worker deadline expired.')),Math.max(0,deadline-Date.now()));
  chain=chain.then(async()=>{
   let result:ToolResult;
   try{
    controller.signal.throwIfAborted();
    if(Date.now()>=deadline)throw Error('Worker deadline expired.');
    result=await withCallContext({id:ctx?.id??'native-'+q.id,client,remote:true,signal:controller.signal,deadline},()=>callTool(q.name,q.args));
   }catch{result=failure('Protected worker call was cancelled or failed.');}
   finally{clearTimeout(timer);pending.delete(q.id);}
   const reply=JSON.stringify({id:q.id,result});
   if(Buffer.byteLength(reply)>1048576)send({id:q.id,result:failure('Protected worker result exceeds its limit.')});
   else process.stdout.write('BRC_RPC '+reply+'\n');
  });
 }
}finally{
 for(const controller of pending.values())controller.abort(new Error('Protected worker disconnected.'));
 await chain;
 await configManager.close();
}
