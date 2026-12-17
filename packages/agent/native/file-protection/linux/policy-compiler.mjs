/** Isolated Linux policy compiler. Never activates or attaches a host policy.
 * The input is the validated FilePermissions draft snapshot. Output corresponds
 * to the inode and parent/name maps in protection.bpf.c. Requires quiescent
 * fixtures; dynamic namespace/alias tracking is still a production blocker. */
import fs from 'node:fs/promises';
import path from 'node:path';
import {assertSameMount,readMountTopology} from './mount-boundaries.mjs';
const R=1,W=2,C=4,D=8,FOLDER=16,ANCESTOR=32;
const INODE_LIMIT=120000,NAME_LIMIT=8192,SCAN_BATCH=32;
const directoryStamp=s=>identity(s)+':'+s.mtimeNs+':'+s.ctimeNs;
const fail=msg=>{throw Error('Cannot compile file policy: '+msg);};
const identity=s=>s.dev+':'+s.ino+':'+s.birthtimeNs;
function device(dev){
 const major=((dev>>8n)&0xfffn)|((dev>>32n)&0xfffff000n);
 const minor=(dev&0xffn)|((dev>>12n)&0xffffff00n);
 if(major>4095n||minor>1048575n)fail('unsupported device number');
 return Number((major<<20n)|minor);
}
function nameHex(name){
 if(!name||name.includes('\uFFFD')||name.includes('\0'))fail('unrepresentable name');
 const bytes=Buffer.from(name,'utf8');
 if(bytes.length>255)fail('name too long');
 return bytes.toString('hex');
}
export async function compileDraft(snapshot){
 if(process.platform!=='linux')fail('requires Linux');
 if(!snapshot||!Array.isArray(snapshot.rules)||snapshot.rules.length>128)fail('invalid snapshot');
 const topology=await readMountTopology();
 const inodes=new Map(),names=new Map(),directories=new Map(),targets=new Map();
 const remember=(p,s)=>{const stamp=directoryStamp(s),previous=directories.get(p);if(previous!==undefined&&previous!==stamp)fail('directory changed during compilation');directories.set(p,stamp);};
 let visited=0;
 const insert=(map,key,mask)=>{
  map.set(key,(map.get(key)||0)|mask);
  if(map.size>(map===inodes?INODE_LIMIT:NAME_LIMIT))fail('kernel map capacity exceeded');
 };
 const inode=(s,mask)=>insert(inodes,device(s.dev)+' '+s.ino,mask);
 const reservation=(parent,name,mask)=>insert(names,device(parent.dev)+' '+parent.ino+' '+nameHex(name),mask);
 const checked=async p=>{
  const s=await fs.lstat(p,{bigint:true});
  if(s.ino===0n||s.isSymbolicLink()||(!s.isDirectory()&&!s.isFile()))fail('unsupported object at '+p);
  return s;
 };
 for(const rule of snapshot.rules){
  const {rights,kind,path:p}=rule;
  if(!rights||!['file','folder'].includes(kind)||typeof p!=='string'||!path.isAbsolute(p)||path.resolve(p)!==p||p==='/'||['read','write','create','delete'].some(k=>typeof rights[k]!=='boolean')||(kind==='file'&&!rights.create))fail('invalid rule');
  const mask=(rights.read?0:R)|(rights.write?0:W)|(rights.create?0:C)|(rights.delete?0:D);
  if(!mask)continue;
  assertSameMount(topology.mounts,p);
  if(await fs.realpath(p)!==p)fail('path identity changed');
  const s=await checked(p);
  if(identity(s)!==rule.identity||s.isDirectory()!==(kind==='folder'))fail('target identity changed');
  targets.set(p,rule.identity);
  const flags=mask|(kind==='folder'?FOLDER:0);
  inode(s,flags);
  const parent=await checked(path.dirname(p));
  if(!parent.isDirectory()||parent.dev!==s.dev)fail('mount boundary');
  remember(path.dirname(p),parent);
  // Keep the registered name protected after an owner moves or replaces
  // an object. A restrictive file reservation also denies recreation.
  reservation(parent,path.basename(p),flags|(kind==='file'?C:0));
  let ancestor=path.dirname(p);
  while(ancestor!=='/'){
   const a=await checked(ancestor);
   if(a.dev!==s.dev)fail('cross-mount ancestry');
   remember(ancestor,a);
   inode(a,ANCESTOR);
   ancestor=path.dirname(ancestor);
  }
  if(kind==='folder'){
   const stack=[{p,depth:0}];
   while(stack.length){
    const cur=stack.pop();
    if(cur.depth>=48)fail('directory depth limit');
    const before=await checked(cur.p);
    if(!before.isDirectory()||before.dev!==s.dev||await fs.realpath(cur.p)!==cur.p)fail('directory identity changed');
    remember(cur.p,before);
    const dir=await fs.opendir(cur.p,{bufferSize:256});
    let batch=[];
    const consume=async ()=>{
     // Bound outstanding stat requests and settle all of them on error.
     const paths=batch;batch=[];
     const results=await Promise.allSettled(paths.map(p=>fs.lstat(p,{bigint:true})));
     for(let i=0;i<paths.length;i++){
      const result=results[i];if(result.status==='rejected')throw result.reason;
      const a=result.value,child=paths[i];
      if(a.isSymbolicLink())continue;
      if(!a.ino||a.dev!==s.dev)fail('cross-mount or invalid descendant');
      if(a.isDirectory()){remember(child,a);stack.push({p:child,depth:cur.depth+1});}
      else if(a.isFile()){if(mask&(R|W|D))inode(a,mask&(R|W|D));}
      else fail('special file in selected subtree');
     }
    };
    for await(const ent of dir){
     if(++visited>250000)fail('subtree enumeration limit');
     nameHex(ent.name);batch.push(path.join(cur.p,ent.name));
     if(batch.length===SCAN_BATCH)await consume();
    }
    if(batch.length)await consume();
    remember(cur.p,await checked(cur.p));
   }
  }
  if(identity(await checked(p))!==rule.identity)fail('identity changed during compilation');
 }
 // Retain a bounded validation barrier for the controller. It can recheck
 // the same observed identities after staging but before a worker is admitted.
 const verify=async()=>{
  // Recheck all observed directories after the scan. This detects observed
  // namespace mutations, not atomic snapshot isolation or post-apply changes.
  const entries=[...directories];
  for(let i=0;i<entries.length;i+=SCAN_BATCH){
   const batch=entries.slice(i,i+SCAN_BATCH);
   const results=await Promise.allSettled(batch.map(async ([p,stamp])=>{
    const s=await checked(p);
    if(!s.isDirectory()||directoryStamp(s)!==stamp)fail('directory changed during compilation');
   }));
   const error=results.find(r=>r.status==='rejected');if(error)throw error.reason;
  }
  // Detect same-device bind mounts and topology changes observed during compilation.
  // This is a snapshot guard, not continuous namespace monitoring.
  if((await readMountTopology()).raw!==topology.raw)fail('mount topology changed during compilation');
  for(const [p,id] of targets)if(identity(await checked(p))!==id||await fs.realpath(p)!==p)fail('target changed after compilation');
 };
 await verify();
 const lines=[];
 for(const [key,mask] of [...inodes].sort())lines.push('I '+key+' '+mask);
 for(const [key,mask] of [...names].sort()){
  const [dev,ino,name]=key.split(' ');
  lines.push('N '+dev+' '+ino+' '+mask+' '+name);
 }
 return {text:lines.join('\n')+'\n',inodes:inodes.size,names:names.size,verify};
}
