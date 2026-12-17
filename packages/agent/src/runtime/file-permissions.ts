import fs from 'node:fs/promises';
import {readFileSync,lstatSync} from 'node:fs';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {validFilePermissionRequest,validRights,type FilePermissionRequest,type FilePermissionReply,type FileRule,type FileRight,type FileRights,type FileKind} from 'brc-shared';
import {AgentError} from './errors.js';
import {homeDir} from '../transport/pairing.js';

type Stored=Omit<FileRule,'status'|'checkedAt'|'candidatePath'>&{identity:string};
const absent=(e:unknown)=>(e as NodeJS.ErrnoException).code==='ENOENT';
const restricted=(r:Stored)=>!r.rights.read||!r.rights.write||!r.rights.create||!r.rights.delete;
const key=(p:string)=>process.platform==='win32'?p.toLowerCase():p;
const within=(a:string,b:string)=>{const rel=path.relative(key(a),key(b));return !rel||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep));};
function deny():never{throw new AgentError('FILE_PERMISSION_DENIED','The requested file operation is restricted by the device owner.');}
function uncertain():never{throw new AgentError('FILE_PERMISSION_UNVERIFIED','This operation cannot be verified against the selected file permissions. No operation was performed.');}
function absolute(p:string):string {
 if(!path.isAbsolute(p)||p.includes('\0')||(process.platform==='win32'&&(/^[\\\\]{2}/.test(p)||p.slice(path.parse(p).root.length).includes(':'))))throw new Error('Unsupported path');
 return path.resolve(p);
}
async function identity(p:string){
 const s=await fs.stat(p,{bigint:true});
 if(s.ino===0n)return null;
 return {id:s.dev+':'+s.ino+':'+s.birthtimeNs,kind:s.isDirectory()?'folder':s.isFile()?'file':null,links:s.nlink};
}
async function resolved(p:string):Promise<string>{
 try{return await fs.realpath(p);}catch(e){if(!absent(e))throw e;
 const s=await fs.lstat(p).catch(e=>{if(absent(e))return null;throw e;});
 if(s)throw Error('Unresolved link');
 const parent=path.dirname(p);if(parent===p)throw e;
 return path.join(await resolved(parent),path.basename(p));}
}
async function containsLinkedFile(r:Stored,id:string):Promise<boolean>{
 // Query the selected subtree only for a multi-linked candidate. Ordinary
 // single-link files never trigger this scan. An incomplete scan is unknown.
 const root=await identity(r.path).catch(()=>uncertain());
 if(root?.id!==r.identity||root.kind!=='folder')uncertain();
 if(id.split(':')[0]!==root.id.split(':')[0])return false;
 const stack=[r.path],deadline=Date.now()+2000;let count=0;
 while(stack.length){
  const dir=stack.pop()!,stream=await fs.opendir(dir).catch(()=>uncertain());
  for await(const e of stream){
   if(++count>4096||Date.now()>=deadline)uncertain();
   if(e.isSymbolicLink())continue;
   const p=path.join(dir,e.name);
   if(e.isDirectory())stack.push(p);
   else if(e.isFile()&&(await identity(p).catch(()=>uncertain()))?.id===id)return true;
  }
 }
 return false;
}
export class FilePermissions {
 private rules:Stored[]=[];
 private bad=false;
 private changing=false;
 private generation=0;
 private previous?:{revision:number;rules:Stored[]};
 private legacy=false;
 // Management availability and actual enforcement are intentionally separate.
 get supported(){return !this.bad;}
 get enforcement(): 'unavailable'|'legacy-blocked' {return this.legacy&&this.rules.some(restricted)?'legacy-blocked':'unavailable';}
 assertWorkAvailable(){
  if(this.bad||this.changing)uncertain();
  if(this.enforcement==='legacy-blocked')throw new AgentError('FILE_PROTECTION_UNAVAILABLE','Previously saved restrictions cannot be enforced by this build. Remote operations are suspended until the owner resolves the policy.');
 }
 private readonly file:string;
 constructor(root=homeDir()){
  this.file=path.join(root,'file-permissions.json');
  try{
   const st=lstatSync(this.file);if(!st.isFile()||st.isSymbolicLink()||st.size>1024*1024)throw Error('Invalid policy file');
   const j=JSON.parse(readFileSync(this.file,'utf8'));
   if(![1,2,3].includes(j.version)||(j.version!==1&&j.enforcement!=='draft'))throw Error('Invalid policy');
   this.legacy=j.version===1;
   const validate=(rules:unknown):Stored[]=>{
    if(!Array.isArray(rules)||rules.length>128)throw Error('Invalid rules');
    const ids=new Set<string>();
    return rules.map((r:Stored)=>{
     if(!r||typeof r.id!=='string'||!/^([0-9a-f-]{36})$/.test(r.id)||ids.has(r.id)||!['file','folder'].includes(r.kind)||typeof r.path!=='string'||r.path.length>4096||absolute(r.path)!==r.path||typeof r.identity!=='string'||!validRights(r.rights,r.kind))throw Error('Invalid rule');
     ids.add(r.id);return {id:r.id,path:r.path,kind:r.kind,identity:r.identity,rights:r.rights};
    });
   };
   this.rules=validate(j.rules);
   if(j.version===3){
    if(!Number.isSafeInteger(j.revision)||j.revision<1)throw Error('Invalid revision');
    this.generation=j.revision;
    if(j.previous!==undefined){
     if(!j.previous||j.previous.revision!==j.revision-1)throw Error('Invalid previous revision');
     this.previous={revision:j.previous.revision,rules:validate(j.previous.rules)};
    }
   }
  }catch(e){if(!absent(e))this.bad=true;}
 }
 /** Internal development snapshot; not proof of kernel activation. */
 draftSnapshot(){
  if(this.bad||this.changing)uncertain();
  return {revision:this.generation,rules:this.rules.map(r=>({...r,rights:{...r.rights}}))};
 }
 get hasRestrictions(){return this.bad||this.changing||this.rules.some(restricted);}
 private async save(next:Stored[]){
  const tmp=this.file+'.'+randomUUID()+'.tmp';
  const legacy=this.legacy&&next.some(restricted);
  const revision=this.generation+1;
  if(!Number.isSafeInteger(revision))throw Error('Revision exhausted');
  const previous=this.legacy?undefined:{revision:this.generation,rules:this.rules};
  const data=JSON.stringify(legacy?{version:1,rules:next}:{version:3,enforcement:'draft',revision,rules:next,previous});
  if(Buffer.byteLength(data)>1024*1024)throw Error('Policy history too large');
  await fs.mkdir(path.dirname(this.file),{recursive:true,mode:0o700});
  try{const h=await fs.open(tmp,'wx',0o600);try{await h.writeFile(data);await h.sync();}finally{await h.close();}
   await fs.rename(tmp,this.file);
   this.rules=next;this.legacy=legacy;this.generation=revision;this.previous=legacy?undefined:previous;
  }finally{await fs.unlink(tmp).catch(()=>{});}
 }
 private async row(r:Stored):Promise<FileRule>{
  let status:FileRule['status']='unverified';
  try{const a=await identity(r.path);
   status=!a||a.kind!==r.kind||a.id!==r.identity?'changed':restricted(r)?(this.legacy?'unverified':'draft'):'unrestricted';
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
  return {supported:true,enforcement:this.enforcement,revision:this.generation,previousRevision:this.previous?.revision,rules:await Promise.all(this.rules.filter(r=>r.kind===kind).map(r=>this.row(r)))};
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
   if(this.changing)return {error:'다른 권한 변경이 진행 중입니다.'};
   if(req.expectedRevision!==undefined&&req.expectedRevision!==this.generation)return {...await this.list(req.kind),error:'다른 곳에서 설정을 변경했습니다. 현재 설정을 확인한 후 다시 시도하세요.'};
   this.changing=true;
   try{
    if(req.action==='restore'){
     if(this.legacy||!this.previous||req.restoreRevision!==this.previous.revision)throw Error('No matching draft revision');
     for(const r of this.previous.rules){
      const real=await fs.realpath(r.path),i=await identity(r.path);
      if(key(real)!==key(r.path)||!i||i.id!==r.identity||i.kind!==r.kind)throw Error('Previous target changed');
     }
     await this.save(this.previous.rules.map(r=>({...r,rights:{...r.rights}})));
     return this.list(req.kind);
    }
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
 async check(raw:string,rights:FileRight[],recursive=false){
  if(!this.hasRestrictions)return;
  if(this.bad||this.changing)uncertain();
  const p=absolute(raw),real=await resolved(p).catch(()=>uncertain());
  if(process.platform!=='win32'&&[p,real].some(x=>['/proc','/sys','/dev'].some(root=>within(root,x))))uncertain();
  if([p,real].some(x=>key(x)===key(this.file)||within(this.file,x)||(recursive&&within(x,this.file))))deny();
  // Compare both namespace and stable identity; missing or replaced rules retain path restrictions.
  const ancestors:string[]=[];let cur=real;
  while(true){
   const i=await identity(cur).catch(e=>{if(absent(e))return null;return uncertain();});
   if(i)ancestors.push(i.id);
   const parent=path.dirname(cur);if(parent===cur)break;cur=parent;
  }
  for(const r of this.rules.filter(restricted)){
   const match=[p,real].some(x=>r.kind==='folder'?within(r.path,x):key(r.path)===key(x))||
      (r.kind==='folder'?ancestors.includes(r.identity):ancestors[0]===r.identity);
   const parent=recursive&&[p,real].some(x=>within(x,r.path));
   if((match||parent)&&rights.some(a=>!r.rights[a]||(a==='create'&&r.kind==='file'&&!r.rights.write)))deny();
   // A hardlink outside a protected directory can still name one of its files.
   // Without a complete inode index, refuse only these ambiguous multi-link accesses.
   if(!match&&!parent&&r.kind==='folder'&&rights.some(a=>!r.rights[a])){
    const s=await identity(real).catch(e=>{if(absent(e))return null;return uncertain();});
    if(s?.kind==='file'&&s.links>1n&&await containsLinkedFile(r,s.id))deny();
   }
  }
 }
 async checkOpened(raw:string,rights:FileRight[],handle:import('node:fs/promises').FileHandle){
  if(!this.hasRestrictions)return;
  await this.check(raw,rights);
  const s=await handle.stat({bigint:true}),i=await identity(raw).catch(()=>uncertain());
  const id=s.dev+':'+s.ino+':'+s.birthtimeNs;
  if(!s.isFile()||!i||id!==i.id)uncertain();
  for(const r of this.rules.filter(restricted))if(r.kind==='file'&&r.identity===id&&rights.some(a=>!r.rights[a]||(a==='create'&&!r.rights.write)))deny();
 }

}
let current:FilePermissions|undefined;
export function setFilePermissions(value:FilePermissions|undefined){current=value;}
/** No tool name, program, argument or command-string inspection.
 * A previously active but unenforceable policy must not silently become a draft. */
export function assertFileProtectionAvailable(){current?.assertWorkAvailable();}
