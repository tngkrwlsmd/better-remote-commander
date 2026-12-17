/** Explicit Linux control process. No remote setting can activate or select
 * the privileged broker. The normal Agent must not fall back after activation. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import type { FilePermissionReply,FilePermissionRequest } from 'brc-shared';
import { validFilePermissionRequest } from 'brc-shared';
import { FilePermissions } from './file-permissions.js';
import { AgentError } from './errors.js';
import { getCallContext } from '../context.js';
import { homeDir } from '../transport/pairing.js';

interface NativeSession {
 readonly ready:boolean;
 initialize(snapshot:()=>unknown):Promise<unknown>;
 change<T>(save:()=>Promise<T>,snapshot:()=>unknown,onBusy:()=>T):Promise<T>;
 verify():Promise<void>;
 dispatch(name:string,args:Record<string,unknown>,context?:unknown,signal?:AbortSignal):Promise<unknown>;
 close(options?:{remove?:boolean}):Promise<void>;
}
interface NativeBrokerModule {
 BrokerClient:new(socket:string)=>unknown;
 BrokerPolicySession:new(client:unknown)=>NativeSession;
}
const unavailable=()=>new AgentError('FILE_PROTECTION_UNAVAILABLE','The native protection service is unavailable. Remote work remains disabled.');
async function trustedAncestors(dir:string,uid:number){
 if(!path.isAbsolute(dir)||path.resolve(dir)!==dir||await fs.realpath(dir)!==dir)throw unavailable();
 for(let current=dir;;current=path.dirname(current)){
  const s=await fs.lstat(current);
  if(!s.isDirectory()||s.isSymbolicLink()||(s.uid!==0&&s.uid!==uid)||(s.mode&0o022))throw unavailable();
  if(current==='/')return;
 }
}
async function validateSocket(socket:string,uid:number){
 if(!path.isAbsolute(socket)||path.resolve(socket)!==socket||Buffer.byteLength(socket)>=108)throw unavailable();
 await trustedAncestors(path.dirname(socket),0);
 const s=await fs.lstat(socket);
 if(!s.isSocket()||s.uid!==uid||(s.mode&0o777)!==0o600||s.nlink!==1)throw unavailable();
}
async function controlLease(root:string,uid:number){
 await fs.mkdir(root,{recursive:true,mode:0o700});
 await trustedAncestors(root,uid);
 const dir=await fs.lstat(root);
 if(dir.uid!==uid||(dir.mode&0o077))throw unavailable();
 const handle=await fs.open(path.join(root,'native-control.lock'),constants.O_CREAT|constants.O_RDWR|constants.O_NOFOLLOW,0o600);
 try{
  const s=await handle.stat();
  if(!s.isFile()||s.uid!==uid||(s.mode&0o077)||s.nlink!==1)throw unavailable();
  // util-linux flock acts on the inherited open-file description, which
  // stays open in this process after the helper exits. No stale PID deletion
  // or heartbeat expiry can let a second control process enter.
  const executable=await fs.realpath('/usr/bin/flock');
  await trustedAncestors(path.dirname(executable),0);
  const binary=await fs.lstat(executable);
  if(!binary.isFile()||binary.uid!==0||(binary.mode&0o022))throw unavailable();
  const result=spawnSync(executable,['--exclusive','--nonblock','3'],{stdio:['ignore','ignore','ignore',handle.fd],timeout:5000});
  if(result.error||result.status!==0)throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Native protection control is already running or its lock could not be obtained.');
  return handle;
 }catch(e){await handle.close();throw e;}
}
class ManagedPermissions extends FilePermissions {
 private session?:NativeSession;
 constructor(root:string){super(root,true);}
 override get enforcement():NonNullable<FilePermissionReply['enforcement']>{
  return this.requiresNative&&this.session?.ready?'native-active':super.enforcement;
 }
 override assertWorkAvailable(){
  this.assertPolicyReadable();
  if(!this.requiresNative||!this.session?.ready)throw unavailable();
 }
 async prepare(){await this.requireNative();}
 async initialize(session:NativeSession){
  this.session=session;
  await session.initialize(()=>this.draftSnapshot());
 }
 override async admin(req:FilePermissionRequest):Promise<FilePermissionReply>{
  if(!validFilePermissionRequest(req)||!this.supported)return super.admin(req);
  if(req.action==='browse')return super.admin(req);
  if(req.action==='list'){
   if(this.session?.ready)try{await this.session.verify();}catch{/* session closes admission after failed health */}
   return super.admin(req);
  }
  if(!this.session)return {error:'보호 서비스에 연결할 수 없습니다.'};
  try{
   const reply=await this.session.change(()=>super.admin(req),()=>this.draftSnapshot(),
    ()=>({error:'실행 중인 작업과 명령 세션을 종료한 후 권한을 변경하세요.'}));
   if(reply.error)return reply;
   // Report the activated generation, not the in-progress saved draft.
   return this.admin({action:'list',kind:req.kind});
  }catch{return {error:'보호 정책을 적용하지 못했습니다. 원격 작업은 중지된 상태입니다.'};}
 }
}
export async function startNativeProtection(socket:string,root=homeDir()){
 const uid=process.getuid?.();
 if(process.platform!=='linux'||!uid)throw unavailable();
 const lock=await controlLease(root,uid);
 let session:NativeSession|undefined;
 try{
  const policy=new ManagedPermissions(root);
  // Store native-required before touching a remote connection. This stays
  // on disk even if the broker is absent or activation subsequently fails.
  await policy.prepare();
  await validateSocket(socket,uid);
  const moduleUrl=new URL('../../native/file-protection/linux/broker-session.mjs',import.meta.url);
  const native=await import(moduleUrl.href) as NativeBrokerModule;
  session=new native.BrokerPolicySession(new native.BrokerClient(socket));
  await policy.initialize(session);
  const live=session;
  let closed=false;
  return {
   policy,
   callTool(name:string,args:Record<string,unknown>){
    policy.assertWorkAvailable();
    const context=getCallContext();
    return live.dispatch(name,args,context?{id:context.id,client:context.client,deadline:context.deadline}:undefined,context?.signal);
   },
   async close(){
    if(closed)return;
    await live.close();
    closed=true;
    await lock.close();
   }
  };
 }catch(e){
  try{await session?.close();}finally{await lock.close();}
  throw e;
 }
}

/** Only the locally installed systemd control unit supplies this endpoint.
 * The worker's environment cannot inherit it. Report activation after the
 * native generation is verified, not merely after the process starts. */
export async function notifyNativeServiceReady(){
 if(!process.env.NOTIFY_SOCKET)return;
 const executable=await fs.realpath('/usr/bin/systemd-notify');
 await trustedAncestors(path.dirname(executable),0);
 const st=await fs.lstat(executable);
 if(!st.isFile()||st.uid!==0||(st.mode&0o022))throw unavailable();
 const result=spawnSync(executable,['--ready','--status=Native file protection activated'],{stdio:'ignore',timeout:5000});
 if(result.error||result.status!==0)throw unavailable();
}
