// Trusted Linux protection broker transport. Never falls back to local dispatch.
// The caller supplies a trusted compiler and a locally provisioned socket.
import {createConnection,type Socket} from 'node:net';
import {randomBytes} from 'node:crypto';
import {lstat,realpath} from 'node:fs/promises';
import path from 'node:path';
import type {DraftSnapshot,ProtectedWorker} from './managed-file-permissions.js';
type Plan={text:string;inodes:number;names:number};
type Reply={id?:number;ready?:boolean;result?:unknown};
const MAX_PLAN=32*1024*1024,MAX_REQUEST=262144,MAX_REPLY=1048600;
function deadline<T>(socket:Socket,ms:number,action:()=>Promise<T>):Promise<T>{
 const timer=setTimeout(()=>socket.destroy(Error('Protected worker response timeout')),ms);
 return Promise.resolve().then(action).finally(()=>clearTimeout(timer));
}
async function* lines(socket:Socket):AsyncGenerator<string>{
 let tail=Buffer.alloc(0);
 for await(const raw of socket){
  const chunk=Buffer.isBuffer(raw)?raw:Buffer.from(raw);
  let off=0;
  while(off<chunk.length){
   const end=chunk.indexOf(10,off),part=chunk.subarray(off,end<0?chunk.length:end);
   if(tail.length+part.length>MAX_REPLY)throw Error('Protected worker response too large');
   tail=Buffer.concat([tail,part]);
   if(end<0)break;
   yield tail.toString('utf8');tail=Buffer.alloc(0);off=end+1;
  }
 }
 if(tail.length)throw Error('Truncated protected worker response');
}
export class LinuxBrokerWorker implements ProtectedWorker<{generation:string;inodes:number;names:number}>{
 private socket?:Socket;
 private responses?:AsyncGenerator<string>;
 private generation?:string;
 private sequence=0;
 private queued=0;
 private queue:Promise<unknown>=Promise.resolve();
 constructor(private readonly socketPath:string,private readonly compile:(s:DraftSnapshot)=>Promise<Plan>){}
 private async connect(){
  if(process.platform!=='linux'||!process.getuid||process.getuid()===0||!path.isAbsolute(this.socketPath)||await realpath(this.socketPath)!==this.socketPath)throw Error('Invalid protected broker endpoint');
  let parent=path.dirname(this.socketPath);
  for(;;){
   const s=await lstat(parent);if(!s.isDirectory()||s.uid!==0||(s.mode&0o022))throw Error('Untrusted broker directory');
   const next=path.dirname(parent);if(next===parent)break;parent=next;
  }
  const st=await lstat(this.socketPath);
  if(!st.isSocket()||st.uid!==process.getuid()||(st.mode&0o077))throw Error('Untrusted broker socket');
  const socket=createConnection(this.socketPath);
  // Every error is also observed by the awaited connection or stream reader.
  socket.on('error',()=>{});
  try{
   await deadline(socket,5000,()=>new Promise<void>((resolve,reject)=>{
    socket.once('connect',resolve);socket.once('error',reject);socket.once('close',()=>reject(Error('Broker disconnected')));
   }));
   return socket;
  }catch(e){socket.destroy();throw e;}
 }
 private async control(op:'drain'|'apply'|'status'|'recover',id?:string,plan?:string){
  const payload=plan===undefined?Buffer.alloc(0):Buffer.from(plan,'utf8');
  if(payload.length>MAX_PLAN)throw Error('Protected policy too large');
  const header=op+(id?' '+id:'')+(plan===undefined?'':' '+payload.length)+'\n';
  const socket=await this.connect();
  try{
   await deadline(socket,120000,async()=>{
    socket.end(Buffer.concat([Buffer.from(header),payload]));
    let size=0;const chunks:Buffer[]=[];
    for await(const chunk of socket){const b=Buffer.from(chunk);size+=b.length;if(size>128)throw Error('Invalid broker response');chunks.push(b);}
    if(Buffer.concat(chunks).toString('utf8')!=='RESULT 0\n')throw Error('Broker operation failed: '+op);
   });
  }finally{socket.destroy();}
 }
 private async next(socket:Socket,responses:AsyncGenerator<string>,ms:number):Promise<Reply>{
  return deadline(socket,ms,async()=>{
   let ignored=0;
   for(;;){
    const r=await responses.next();
    if(r.done)throw Error('Protected worker disconnected');
    if(!r.value.startsWith('BRC_RPC ')){
     ignored+=Buffer.byteLength(r.value)+1;if(ignored>65536)throw Error('Unexpected worker output');continue;
    }
    const value=JSON.parse(r.value.slice(8));
    if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid worker response');
    return value as Reply;
   }
  });
 }
 async quiesce(){
  const socket=this.socket;
  this.socket=undefined;this.responses=undefined;
  socket?.destroy();
  // Only the privileged broker verifies the whole cgroup is empty.
  await this.control('drain');
 }
 async activate(snapshot:DraftSnapshot){
  if(this.socket)throw Error('Previous protected worker still connected');
  await this.control('recover');
  const plan=await this.compile(snapshot);
  const id=String((randomBytes(8).readBigUInt64LE()&0x3fffffffffffffffn)|0x6000000000000000n);
  await this.control('apply',id,plan.text);
  this.generation=id;
  await this.control('status',id);
  const socket=await this.connect(),responses=lines(socket);
  try{
   socket.write('run '+id+'\n');
   const ready=await this.next(socket,responses,20000);
   if(ready.ready!==true||ready.id!==undefined||socket.destroyed)throw Error('Invalid protected worker readiness');
   this.socket=socket;this.responses=responses;
   return {generation:id,inodes:plan.inodes,names:plan.names};
  }catch(e){socket.destroy();throw e;}
 }
 async verify(){
  const socket=this.socket,id=this.generation;
  if(!socket||socket.destroyed||!id)throw Error('Protected worker unavailable');
  await this.control('status',id);
  if(socket.destroyed||this.socket!==socket||this.generation!==id)throw Error('Protected worker changed');
 }
 async call(name:string,args:Record<string,unknown>):Promise<unknown>{
  if(this.queued>=16)throw Error('Protected worker queue full');
  const socket=this.socket,responses=this.responses;
  if(!socket||!responses||socket.destroyed)throw Error('Protected worker unavailable');
  this.queued++;
  const task=this.queue.then(async()=>{
   if(socket.destroyed||this.socket!==socket)throw Error('Protected worker changed');
   const id=++this.sequence;
   if(!Number.isSafeInteger(id))throw Error('Protected request sequence exhausted');
   const data=JSON.stringify({id,name,args})+'\n';
   if(Buffer.byteLength(data)>MAX_REQUEST)throw Error('Protected worker request too large');
   socket.write(data);
   const reply=await this.next(socket,responses,120000);
   if(reply.id!==id||reply.ready!==undefined||!reply.result||typeof reply.result!=='object')throw Error('Unexpected protected worker reply');
   return reply.result;
  });
  this.queue=task.catch(()=>{});
  try{return await task;}catch(e){socket.destroy();throw e;}finally{this.queued--;}
 }
}
