/** Isolated Linux policy compiler. Never activates or attaches a host policy.
 * The input is the validated FilePermissions draft snapshot. Output corresponds
 * to the inode and parent/name maps in protection.bpf.c. Requires quiescent
 * fixtures; dynamic namespace/alias tracking is still a production blocker. */
import fs from 'node:fs/promises';
import path from 'node:path';
import {assertSameMount,readMountTopology} from './mount-boundaries.mjs';
const R=1,W=2,C=4,D=8,FOLDER=16,ANCESTOR=32;
const INODE_LIMIT=120000,NAME_LIMIT=8192;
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
 const inodes=new Map(),names=new Map();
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
  const flags=mask|(kind==='folder'?FOLDER:0);
  inode(s,flags);
  const parent=await checked(path.dirname(p));
  if(!parent.isDirectory()||parent.dev!==s.dev)fail('mount boundary');
  // Keep the registered name protected after an owner moves or replaces
  // an object. A restrictive file reservation also denies recreation.
  reservation(parent,path.basename(p),flags|(kind==='file'?C:0));
  let ancestor=path.dirname(p);
  while(ancestor!=='/'){
   const a=await checked(ancestor);
   if(a.dev!==s.dev)fail('cross-mount ancestry');
   inode(a,ANCESTOR);
   ancestor=path.dirname(ancestor);
  }
  if(kind==='folder'){
   const stack=[{p,depth:0}];
   while(stack.length){
    const cur=stack.pop();
    if(cur.depth>=48)fail('directory depth limit');
    const dir=await fs.opendir(cur.p);
    for await(const ent of dir){
     if(++visited>250000)fail('subtree enumeration limit');
     nameHex(ent.name);
     const child=path.join(cur.p,ent.name);
     const a=await fs.lstat(child,{bigint:true});
     if(a.isSymbolicLink())continue;
     if(a.dev!==s.dev)fail('cross-mount descendant');
     if(a.isDirectory())stack.push({p:child,depth:cur.depth+1});
     else if(a.isFile()){
      // Track every existing descendant that can be exposed through a later
      // owner-created hardlink, not just objects already having aliases.
      if(mask&(R|W|D))inode(a,mask&(R|W|D));
     }
     else fail('special file in selected subtree');
    }
   }
  }
  if(identity(await checked(p))!==rule.identity)fail('identity changed during compilation');
 }
 // Detect same-device bind mounts and topology changes observed during compilation.
 // This is a snapshot guard, not continuous namespace monitoring.
 if((await readMountTopology()).raw!==topology.raw)fail('mount topology changed during compilation');
 const lines=[];
 for(const [key,mask] of [...inodes].sort())lines.push('I '+key+' '+mask);
 for(const [key,mask] of [...names].sort()){
  const [dev,ino,name]=key.split(' ');
  lines.push('N '+dev+' '+ino+' '+mask+' '+name);
 }
 return {text:lines.join('\n')+'\n',inodes:inodes.size,names:names.size};
}
