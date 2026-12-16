import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { trimServerAgent } from './trim-agent-server.mjs';
async function fixture(){
 const root=await mkdtemp(join(tmpdir(),'brc-profile-'));
 const pii=join(root,'node_modules','@newmean-ai','pii');
 const ort=join(root,'node_modules','onnxruntime-web'),dist=join(ort,'dist');
 await mkdir(pii,{recursive:true});await mkdir(dist,{recursive:true});
 await writeFile(join(pii,'package.json'),JSON.stringify({name:'@newmean-ai/pii',version:'1.7.3',dependencies:{'onnxruntime-web':'1.31.1'}}));
 await writeFile(join(ort,'package.json'),JSON.stringify({name:'onnxruntime-web',version:'1.31.1',exports:{'./wasm':'./dist/ort.wasm.min.js'}}));
 for(const n of ['ort.wasm.bundle.min.mjs','ort.wasm.min.mjs','ort.wasm.min.js','ort.node.min.mjs','ort.node.min.js'])await writeFile(join(dist,n),'// ort-wasm-simd-threaded.wasm');
 for(const x of ['','.jsep','.jspi','.asyncify'])await writeFile(join(dist,'ort-wasm-simd-threaded'+x+'.wasm'),Buffer.alloc(1024*1024));
 return {root,dist};
}
test('only the three alternate WASM files are removed',{skip:process.platform!=='linux'},async()=>{
 const {root,dist}=await fixture();
 try{const r=await trimServerAgent(root);assert.equal(r.bytes,3*1024*1024);await access(join(dist,'ort-wasm-simd-threaded.wasm'));await assert.rejects(access(join(dist,'ort-wasm-simd-threaded.jsep.wasm')));}
 finally{await rm(root,{recursive:true,force:true});}
});
test('identified release is never trimmed',{skip:process.platform!=='linux'},async()=>{
 const {root,dist}=await fixture();
 try{await writeFile(join(root,'REVISION'),'fixture');await assert.rejects(trimServerAgent(root),/identified release/);await access(join(dist,'ort-wasm-simd-threaded.jsep.wasm'));}
 finally{await rm(root,{recursive:true,force:true});}
});
test('changed CPU references fail before deletion',{skip:process.platform!=='linux'},async()=>{
 const {root,dist}=await fixture();
 try{await writeFile(join(dist,'ort.wasm.min.js'),'ort-wasm-simd-threaded.jsep.wasm');await assert.rejects(trimServerAgent(root),/alternate backend/);await access(join(dist,'ort-wasm-simd-threaded.jsep.wasm'));}
 finally{await rm(root,{recursive:true,force:true});}
});
