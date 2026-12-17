// Executed only by the diskless guest harness, which creates and removes the bind.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import {compileDraft} from '/brc-policy-compiler.mjs';
const mode=process.argv[2],target='/fixture/private/bind target';
async function snapshot(p,kind){
 const s=await fs.lstat(p,{bigint:true});
 return {rules:[{path:p,kind,identity:s.dev+':'+s.ino+':'+s.birthtimeNs,
  rights:{read:false,write:true,create:true,delete:true}}]};
}
if(mode==='bound'){
 assert.equal((await fs.stat('/fixture/public',{bigint:true})).dev,(await fs.stat(target,{bigint:true})).dev);
 for(const [p,kind] of [['/fixture/private','folder'],[target,'folder'],[target+'/a','file']]){
  await assert.rejects(compileDraft(await snapshot(p,kind)),/mount boundary/);
 }
}else if(mode==='unbound'){
 assert.ok((await compileDraft(await snapshot('/fixture/private','folder'))).inodes>0);
}else throw Error('Unexpected fixture mode');
 assert.ok((await compileDraft(await snapshot('/fixture/public','folder'))).inodes>0);
 console.log('BRC_MOUNT_BOUNDARY_PASS '+mode);
