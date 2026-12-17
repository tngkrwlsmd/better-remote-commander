import fs from 'node:fs/promises';
import {readFileSync,lstatSync} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {validFilePermissionRequest,validRights,type FilePermissionRequest,type FilePermissionReply,type FileRule,type FileRights,type FileKind} from 'brc-shared';
import {AgentError} from './errors.js';
import {homeDir} from '../transport/pairing.js';

type Stored=Omit<FileRule,'status'|'checkedAt'|'candidatePath'>&{identity:string};
const absent=(e:unknown)=>(e as NodeJS.ErrnoException).code==='ENOENT';
const restricted=(r:Stored)=>!r.rights.read||!r.rights.write||!r.rights.create||!r.rights.delete;
const key=(p:string)=>process.platform==='win32'?p.toLowerCase():p;
const within=(a:string,b:string)=>{const rel=path.relative(key(a),key(b));return !rel||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep));};
function uncertain():never{throw new AgentError('FILE_PERMISSION_UNVERIFIED','This operation cannot be verified against the selected file permissions. No operation was performed.');}
function absolute(p:string):string {
 if(!path.isAbsolute(p)||p.includes('\0')||(process.platform==='win32'&&(/^[\\\\]{2}/.test(p)||p.slice(path.parse(p).root.length).includes(':'))))throw new Error('Unsupported path');
 return path.resolve(p);
}
async function identity(p:string){
 const s=await fs.stat(p,{bigint:true});
 if(s.ino===0n)return null;
 return {id:s.dev+':'+s.ino+':'+s.birthtimeNs,kind:s.isDirectory()?'folder':s.isFile()?'file':null};
}
export class FilePermissions {
 private rules:Stored[]=[];
 private bad=false;
 private changing=false;
 private generation=0;
 private legacy=false;
 private nativeRequired=false;
 // Management availability and actual enforcement are intentionally separate.
 get supported(){return !this.bad;}
 get requiresNative(){return this.nativeRequired;}
 get enforcement(): NonNullable<FilePermissionReply['enforcement']> {return this.nativeRequired||(this.legacy&&this.rules.some(restricted))?'legacy-blocked':'unavailable';}
 protected assertPolicyReadable(){if(this.bad||this.changing)uncertain();}
 assertWorkAvailable(){
  this.assertPolicyReadable();
  if(this.enforcement==='legacy-blocked')throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Previously saved restrictions cannot be enforced by this build. Remote operations are suspended until the owner resolves the policy.');
 }
 private readonly file:string;
 constructor(root=homeDir(),private readonly nativeControl=false){
  this.file=path.join(root,'file-permissions.json');
  try{
   const st=lstatSync(this.file);if(!st.isFile()||st.isSymbolicLink()||st.size>1024*1024)throw Error('Invalid policy file');
   const j=JSON.parse(readFileSync(this.file,'utf8'));
   if(![1,2,3].includes(j.version)||(j.version===2&&j.enforcement!=='draft')||(j.version===3&&j.enforcement!=='native-required')||!Array.isArray(j.rules)||j.rules.length>128)throw Error('Invalid policy');
   this.legacy=j.version===1;
   this.nativeRequired=j.version===3;
   const ids=new Set<string>();
   this.rules=j.rules.map((r:Stored)=>{
    if(!r||typeof r.id!=='string'||!/^([0-9a-f-]{36})$/.test(r.id)||ids.has(r.id)||!['file','folder'].includes(r.kind)||typeof r.path!=='string'||absolute(r.path)!==r.path||typeof r.identity!=='string'||!validRights(r.rights,r.kind))throw Error('Invalid rule');
    ids.add(r.id);return {id:r.id,path:r.path,kind:r.kind,identity:r.identity,rights:r.rights};
   });
  }catch(e){if(!absent(e))this.bad=true;}
 }
 /** Internal development snapshot; not proof of kernel activation. */
 draftSnapshot(){
  if(this.bad||this.changing)uncertain();
  return {revision:this.generation,rules:this.rules.map(r=>({...r,rights:{...r.rights}}))};
 }
 get hasRestrictions(){return this.bad||this.changing||this.nativeRequired||this.rules.some(restricted);}
 /** Persist the requirement before any native-mode connection or activation.
  * The ordinary agent cannot convert this state back into an inactive draft. */
 protected async requireNative(){
  this.assertPolicyReadable();
  if(!this.nativeControl||process.platform!=='linux')throw Error('Native protection requires the local Linux control process');
  if(this.nativeRequired)return;
  this.changing=true;
  try{await this.save(this.rules,true);}finally{this.changing=false;}
 }
 private async save(next:Stored[],native=this.nativeRequired){
  const tmp=this.file+'.'+randomUUID()+'.tmp';
  await fs.mkdir(path.dirname(this.file),{recursive:true,mode:0o700});
  try{const h=await fs.open(tmp,'wx',0o600);try{await h.writeFile(JSON.stringify(native?{version:3,enforcement:'native-required',rules:next}:this.legacy&&next.some(restricted)?{version:1,rules:next}:{version:2,enforcement:'draft',rules:next}));await h.sync();}finally{await h.close();}
   await fs.rename(tmp,this.file);
   this.rules=next;this.nativeRequired=native;this.legacy=!native&&this.legacy&&next.some(restricted);this.generation++;
   if(native){try{const dir=await fs.open(path.dirname(this.file),'r');try{await dir.sync();}finally{await dir.close();}}catch(e){this.bad=true;throw e;}}
  }finally{await fs.unlink(tmp).catch(()=>{});}
 }
 private async row(r:Stored):Promise<FileRule>{
  let status:FileRule['status']='unverified';
  try{const a=await identity(r.path);
   status=!a||a.kind!==r.kind||a.id!==r.identity?'changed':restricted(r)?(this.enforcement==='native-active'?'active':this.legacy||this.nativeRequired?'unverified':'draft'):'unrestricted';
  }catch(e){status=absent(e)?'missing':'unverified';}
  let candidatePath:string|undefined;
  if(status==='changed'||status==='missing'){
   // Only report a bounded, unambiguous same-parent rename. Do not recursively scan a drive.
   try{const dir=await fs.opendir(path.dirname(r.path));let count=0;const candidates:string[]=[];
    for await(const e of dir){if(++count>512){candidates.length=0;break;}if(e.isSymbolicLink()||key(e.name)===key(path.basename(r.path)))continue;
     if((r.kind==='folder'&&!e.isDirectory())||(r.kind==='file'&&!e.isFile()))continue;
     const p=path.join(path.dirname(r.path),e.name),i=await identity(p).catch(()=>null);if(i?.id===r.identity)candidates.push(p);
    }
    if(candidates.length===1){status='moved';candidatePath=candidates[0];}
   }catch{/* missing or unavailable parent; keep original status */}
  }
  return {id:r.id,path:r.path,kind:r.kind,rights:{...r.rights},status,checkedAt:Date.now(),candidatePath};
 }
 private async list(kind:FileKind):Promise<FilePermissionReply>{
  if(this.bad)return {supported:false,error:'정책 파일을 확인할 수 없습니다.'};
  return {supported:true,enforcement:this.enforcement,revision:this.generation,rules:await Promise.all(this.rules.filter(r=>r.kind===kind).map(r=>this.row(r)))};
 }
 async admin(req:FilePermissionRequest):Promise<FilePermissionReply>{
  if(!validFilePermissionRequest(req)||this.bad)return {error:'잘못된 요청이거나 정책을 확인할 수 없습니다.'};
  try{
   if(req.action==='list')return this.list(req.kind);
   if(req.action==='browse'){
    if(!req.path&&process.platform==='win32'){
     const entries=(await Promise.all(Array.from({length:26},async(_,i)=>{const p=String.fromCharCode(65+i)+':\\';try{return (await fs.stat(p)).isDirectory()?{path:p,name:p,kind:'folder' as const}:null;}catch{return null;}}))).filter((e):e is NonNullable<typeof e>=>e!==null);
     return {entries,parent:null};
    }
    const p=await fs.realpath(absolute(req.path||'/'));
    const entries:NonNullable<FilePermissionReply['entries']>=[];
    const offset=req.offset??0;let skipped=0,more=false;
    const dir=await fs.opendir(p);
    for await(const ent of dir){
     const kind=ent.isDirectory()?'folder':ent.isFile()?'file':null;
     if(!kind||(kind==='file'&&req.kind==='folder'))continue;
     if(skipped++<offset)continue;
     if(entries.length===100){more=true;break;}
     const full=path.join(p,ent.name);
     if(full.length<=4096)entries.push({path:full,name:ent.name,kind});
    }
    return {entries,parent:path.dirname(p)===p?null:path.dirname(p),...(more?{nextOffset:offset+100}:{})};
   }
   if(this.nativeRequired&&!this.nativeControl)return {error:'보호 서비스가 연결된 Agent에서만 정책을 변경할 수 있습니다.'};
   if(this.changing)return {error:'다른 권한 변경이 진행 중입니다.'};
   this.changing=true;
   try{
    const r=this.rules.find(r=>r.id===req.id&&r.kind===req.kind);
    if(req.action!=='add'&&!r)throw Error('Rule not found');
    let next=[...this.rules];
    if(req.action==='remove')next=next.filter(x=>x!==r);
    else if(req.action==='update')next=next.map(x=>x===r?{...x,rights:req.rights!}:x);
    else{
     const p=await fs.realpath(absolute(req.path!)),i=await identity(p);
     if(!i||i.kind!==req.kind||(process.platform!=='win32'&&['/proc','/sys','/dev'].some(root=>within(root,p))))throw Error('Target not found, wrong kind or unsupported filesystem');
     if(next.some(x=>x!==r&&(key(x.path)===key(p)||x.identity===i.id)))throw Error('Already registered');
     const value:Stored={id:r?.id??randomUUID(),kind:req.kind,path:p,identity:i.id,rights:r?.rights??req.rights!};
     next=req.action==='add'?[...next,value]:next.map(x=>x===r?value:x);
    }
    if(next.length>128)throw Error('Too many rules');
    await this.save(next);return this.list(req.kind);
   }finally{this.changing=false;}
  }catch{return {error:'대상을 확인하거나 권한을 저장할 수 없습니다. 상태를 다시 확인하세요.'};}
 }

}
let current:FilePermissions|undefined;
export function setFilePermissions(value:FilePermissions|undefined){current=value;}
/** No tool name, program, argument or command-string inspection.
 * A previously active but unenforceable policy must not silently become a draft. */
export function assertFileProtectionAvailable(){current?.assertWorkAvailable();}
