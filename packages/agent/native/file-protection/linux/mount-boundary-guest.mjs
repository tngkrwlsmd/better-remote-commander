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
 const root='/fixture/compiler-race';
 await fs.mkdir(root);await fs.writeFile(root+'/existing','synthetic');
 try{
  const rule=await snapshot(root,'folder');
  const original=fs.lstat;
  let injected=false;
  // Trigger one real namespace mutation during an actual directory scan.
  // The hook lives only in this isolated regression test.
  fs.lstat=async function(p,...args){
   if(p===root+'/existing'&&!injected){
    injected=true;await new Promise(r=>setTimeout(r,30));
    await fs.writeFile(root+'/new-entry','synthetic');
   }
   return original.call(fs,p,...args);
  };
  try{await assert.rejects(compileDraft(rule),/directory changed during compilation/);}
  finally{fs.lstat=original;}
  assert.equal(injected,true);
  const stable=await compileDraft(rule);
  assert.ok(stable.inodes>=3);
  console.log('BRC_COMPILER_NAMESPACE_CHANGE_REJECTED');
 }finally{await fs.rm(root,{recursive:true,force:true});}
}else throw Error('Unexpected fixture mode');
 assert.ok((await compileDraft(await snapshot('/fixture/public','folder'))).inodes>0);
 console.log('BRC_MOUNT_BOUNDARY_PASS '+mode);
