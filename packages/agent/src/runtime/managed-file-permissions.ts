import type {FilePermissionRequest,FilePermissionReply} from 'brc-shared';
import {FilePermissions} from './file-permissions.js';
import {AgentError} from './errors.js';

export type DraftSnapshot=ReturnType<FilePermissions['draftSnapshot']>;
export interface ProtectedWorker<T> {
 /** Stop the previous worker and verify that its entire scope is empty. */
 quiesce():Promise<void>;
 activate(snapshot:DraftSnapshot):Promise<T>;
 verify():Promise<void>;
 call(name:string,args:Record<string,unknown>):Promise<unknown>;
}
/** The trusted supervisor must supply the native worker adapter. This class
 * never launches a local command or accepts an adapter from a remote request.
 * Normal, unprovisioned agents continue to use the draft-only store. */
export class ManagedFilePermissions<T> extends FilePermissions {
 private transition=false;
 private inFlight=0;
 private activeRevision:number|undefined;
 private stopping?:Promise<void>;
 lastActivation?:T;
 constructor(root:string,private readonly worker:ProtectedWorker<T>){super(root);}
 private unavailable():never{
  throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Verified protected worker is unavailable');
 }
 override assertWorkAvailable(){
  super.assertWorkAvailable();
  if(this.transition||this.activeRevision===undefined||this.draftSnapshot().revision!==this.activeRevision)this.unavailable();
 }
 private async quiesce(){
  this.activeRevision=undefined;this.lastActivation=undefined;
  if(this.stopping)return this.stopping;
  const pending=Promise.resolve().then(()=>this.worker.quiesce());
  this.stopping=pending;
  try{await pending;}finally{if(this.stopping===pending)this.stopping=undefined;}
 }
 private async activate(){
  super.assertWorkAvailable();
  const snapshot=this.draftSnapshot();
  try{
   const activation=await this.worker.activate(snapshot);
   await this.worker.verify();
   if(this.draftSnapshot().revision!==snapshot.revision)this.unavailable();
   this.lastActivation=activation;this.activeRevision=snapshot.revision;
  }catch(e){await this.quiesce();throw e;}
 }
 async initialize(){
  if(this.transition||this.inFlight)this.unavailable();
  this.transition=true;this.activeRevision=undefined;
  try{await this.quiesce();await this.activate();}finally{this.transition=false;}
 }
 async shutdown(){
  if(this.transition)this.unavailable();
  this.transition=true;
  try{await this.quiesce();}finally{this.transition=false;}
 }
 override async admin(req:FilePermissionRequest):Promise<FilePermissionReply>{
  if(req.action==='list'||req.action==='browse')return super.admin(req);
  if(this.transition||this.inFlight)return {error:'작업 또는 정책 변경이 진행 중입니다. 완료 후 다시 시도하세요.'};
  this.transition=true;
  const old=this.activeRevision;
  this.activeRevision=undefined;
  try{
   // A completed RPC may have left background descendants or mapped handles.
   // Drain them before saving a revision, not merely before publishing it.
   await this.quiesce();
   const reply=await super.admin(req);
   if(reply.error){
    // Never resume the old worker. Re-launch the unchanged verified draft
    // only if it was active before this rejected mutation.
    if(old!==undefined&&this.draftSnapshot().revision===old)await this.activate();
    return reply;
   }
   await this.activate();
   return reply;
  }catch{return {error:'보호 정책을 활성화하거나 확인할 수 없습니다. 원격 작업을 중지했습니다.'};}
  finally{this.transition=false;}
 }
 async dispatch(name:string,args:Record<string,unknown>):Promise<unknown>{
  this.assertWorkAvailable();
  this.inFlight++;
  try{
   await this.worker.verify();
   // No policy mutation can interleave with verification and dispatch.
   this.assertWorkAvailable();
   return await this.worker.call(name,args);
  }catch(e){await this.quiesce();throw e;}
  finally{this.inFlight--;}
 }
}
