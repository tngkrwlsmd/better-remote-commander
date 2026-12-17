import fs from 'node:fs/promises';
import path from 'node:path';
const fail=message=>{throw Error('Cannot compile file policy: '+message);};
export function mountPoints(raw){
 if(typeof raw!=='string'||!raw.endsWith('\n')||raw.includes('\uFFFD')||raw.includes('\0'))fail('unreadable mount topology');
 const mounts=new Set();
 for(const line of raw.slice(0,-1).split('\n')){
  const fields=line.split(' '),separator=fields.indexOf('-',6);
  if(fields.length<10||separator<6||fields.length!==separator+4||!/^\d+$/.test(fields[0])||!/^\d+$/.test(fields[1])||!/^\d+:\d+$/.test(fields[2]))fail('invalid mount topology');
  const encoded=fields[4];
  if(/\\(?!040|011|012|134)/.test(encoded))fail('unrepresentable mount path');
  const p=encoded.replace(/\\(040|011|012|134)/g,(_,oct)=>String.fromCharCode(parseInt(oct,8)));
  if(!path.posix.isAbsolute(p)||path.posix.normalize(p)!==p||p.startsWith('//')||(p!=='/'&&p.endsWith('/')))fail('invalid mount path');
  mounts.add(p);
 }
 if(!mounts.has('/'))fail('missing mount root');
 return mounts;
}
export function assertSameMount(mounts,p){
 for(const m of mounts){
  if(m!=='/'&&(p===m||p.startsWith(m+'/')||m.startsWith(p+'/')))fail('mount boundary at '+m);
 }
}
export async function readMountTopology(){
 const raw=await fs.readFile('/proc/self/mountinfo','utf8');
 return {raw,mounts:mountPoints(raw)};
}
