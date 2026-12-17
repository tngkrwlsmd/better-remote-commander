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
 const inodes=new Map(),names=new Map(),directories=new Map();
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
 const lines=[];
 for(const [key,mask] of [...inodes].sort())lines.push('I '+key+' '+mask);
 for(const [key,mask] of [...names].sort()){
  const [dev,ino,name]=key.split(' ');
  lines.push('N '+dev+' '+ino+' '+mask+' '+name);
 }
 return {text:lines.join('\n')+'\n',inodes:inodes.size,names:names.size};
}

/** Trusted, quiescent namespace refresh. Caller must keep workers and all
 * namespace writers stopped during compile + activation. This is not live
 * event tracking. Missing prior identities require explicit resolution. */
export async function compileRefresh(snapshot,previousSnapshot,previous){
 const canonical=s=>{
  if(!s||!Number.isSafeInteger(s.revision)||s.revision<0||!Array.isArray(s.rules)||s.rules.length>128)fail('invalid refresh draft');
  return JSON.stringify(s.rules.map(r=>JSON.stringify([r.id,r.path,r.kind,r.identity,...['read','write','create','delete'].map(k=>r.rights[k])])).sort());
 };
 if(!snapshot||!previousSnapshot||snapshot.revision!==previousSnapshot.revision||canonical(snapshot)!==canonical(previousSnapshot))fail('refresh requires the same draft');
 if(!previous||typeof previous.text!=='string'||previous.text.length>8*1024*1024)fail('invalid previous plan');
 const fresh=await compileDraft(snapshot);
 const entries=text=>{
  const m=new Map();let ni=0,nn=0;
  if(!text.endsWith('\n'))fail('invalid plan');
  for(const row of text.trim().split('\n')){
   if(!row)continue;
   const a=row.split(' ');
   if(!/^(?:I [0-9]+ [1-9][0-9]* [1-9][0-9]*|N [0-9]+ [1-9][0-9]* [1-9][0-9]* (?:[0-9a-f]{2}){1,255})$/.test(row))fail('invalid plan record');
   const mask=Number(a[3]);
   if(!Number.isInteger(mask)||mask<1||mask>63)fail('invalid plan mask');
   const key=a.slice(0,3).join(' ')+(a[0]==='N'?' '+a[4]:'');
   if(a[0]==='I')ni++;else nn++;
   if(m.has(key)||ni>INODE_LIMIT||nn>NAME_LIMIT)fail('invalid plan capacity');
   m.set(key,mask);
  }
  return m;
 };
 const old=entries(previous.text),next=entries(fresh.text);
 if(old.size!==previous.inodes+previous.names||next.size!==fresh.inodes+fresh.names)fail('invalid plan count');
 for(const [key,mask] of old)if(((next.get(key)||0)&mask)!==mask)fail('previous protected identity or name disappeared; resolve before resuming');
 // Recompile a second time to detect observed namespace changes. This is
 // a consistency check only; it cannot make an active namespace quiescent.
 const verified=await compileDraft(snapshot);
 if(verified.text!==fresh.text)fail('namespace changed during refresh');
 return fresh;
}
