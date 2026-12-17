import type {FilePermissionRequest,FilePermissionReply} from 'brc-shared';
import {FilePermissions} from './file-permissions.js';
import {AgentError} from './errors.js';

export type DraftSnapshot=ReturnType<FilePermissions['draftSnapshot']>;
export interface ProtectedWorker<T> {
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
 lastActivation?:T;
 constructor(root:string,private readonly worker:ProtectedWorker<T>){super(root);}
 private unavailable():never{
  throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Verified protected worker is unavailable');
 }
 override assertWorkAvailable(){
  super.assertWorkAvailable();
  if(this.transition||this.activeRevision===undefined||this.draftSnapshot().revision!==this.activeRevision)this.unavailable();
 }
 private async activate(){
  super.assertWorkAvailable();
  const snapshot=this.draftSnapshot();
  this.lastActivation=await this.worker.activate(snapshot);
  await this.worker.verify();
  if(this.draftSnapshot().revision!==snapshot.revision)this.unavailable();
  this.activeRevision=snapshot.revision;
 }
 async initialize(){
  if(this.transition||this.inFlight)this.unavailable();
  this.transition=true;this.activeRevision=undefined;
  try{await this.activate();}finally{this.transition=false;}
 }
 override async admin(req:FilePermissionRequest):Promise<FilePermissionReply>{
  if(req.action==='list'||req.action==='browse')return super.admin(req);
  if(this.transition||this.inFlight)return {error:'작업 또는 정책 변경이 진행 중입니다. 완료 후 다시 시도하세요.'};
  this.transition=true;
  const old=this.activeRevision;
  this.activeRevision=undefined;
  try{
   const reply=await super.admin(req);
   if(reply.error){
    // A rejected request need not invalidate a verified unchanged generation.
    // If persistence changed despite an error, remain unavailable.
    if(old!==undefined&&this.draftSnapshot().revision===old){
     await this.worker.verify();this.activeRevision=old;
    }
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
  }catch(e){this.activeRevision=undefined;throw e;}
  finally{this.inFlight--;}
 }
}
