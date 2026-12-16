import { lstat, readFile, realpath, unlink } from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// This opt-in Linux headless profile supports the pinned PII CPU/WASM path.
// Keep the complete package for desktop, GPU and browser deployments.
const variants = ['jsep','jspi','asyncify'];
const inside = (root,p) => p===root || p.startsWith(root+sep);
export async function trimServerAgent(root) {
  if(process.platform!=='linux')throw Error('Linux server profile requires Linux');
  root=await realpath(root);
  // Only the unpublished staging tree can be trimmed, never an installed release.
  for(const marker of ['REVISION','brc-package.json']){
    try{await lstat(join(root,marker));throw Error('Refusing to trim an identified release');}
    catch(e){if(e.code!=='ENOENT')throw e;}
  }
  const pii=await realpath(join(root,'node_modules','@newmean-ai','pii'));
  if(!inside(root,pii))throw Error('PII package is outside bundle');
  const piiInfo=JSON.parse(await readFile(join(pii,'package.json'),'utf8'));
  if(piiInfo.version!=='1.7.3'||piiInfo.dependencies?.['onnxruntime-web']!=='1.31.1')
    throw Error('Revalidate server profile for changed PII dependencies');
  const require=createRequire(join(pii,'package.json'));
  const wasmEntry=await realpath(require.resolve('onnxruntime-web/wasm'));
  const dist=dirname(wasmEntry), ort=dirname(dist);
  if(!inside(root,ort))throw Error('ONNX package is outside bundle');
  const info=JSON.parse(await readFile(join(ort,'package.json'),'utf8'));
  if(info.version!=='1.31.1'||!['ort.wasm.min.js','ort.wasm.min.mjs','ort.wasm.bundle.min.mjs'].includes(wasmEntry.split(sep).at(-1)))
    throw Error('Unexpected ONNX CPU entry');
  // Verify all CPU entries use only the base WASM asset. A new version must
  // be explicitly reviewed and pass the offline real-model self-test.
  for(const name of ['ort.wasm.bundle.min.mjs','ort.wasm.min.mjs','ort.wasm.min.js','ort.node.min.mjs','ort.node.min.js']){
    const body=await readFile(join(dist,name),'utf8');
    if(/ort-wasm-simd-threaded\.(?:jsep|jspi|asyncify)\.(?:wasm|mjs)/.test(body))
      throw Error('CPU entry references an alternate backend');
  }
  const base=await lstat(join(dist,'ort-wasm-simd-threaded.wasm'));
  if(!base.isFile()||base.isSymbolicLink()||base.size<1000000)throw Error('Missing CPU WASM');
  const plan=[];
  for(const variant of variants){
    const file=join(dist,'ort-wasm-simd-threaded.'+variant+'.wasm');
    const st=await lstat(file);
    if(!st.isFile()||st.isSymbolicLink()||st.size<1000000)throw Error('Unexpected backend file');
    plan.push({file,bytes:st.size});
  }
  let bytes=0;
  for(const item of plan){await unlink(item.file);bytes+=item.bytes;}
  return {profile:'linux-server-cpu',removed:plan.map(x=>relative(root,x.file)),bytes};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  if(process.argv.length!==3)throw Error('Usage: trim-agent-server.mjs <staged-package>');
  console.log(JSON.stringify(await trimServerAgent(resolve(process.argv[2]))));
}
