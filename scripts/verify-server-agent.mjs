import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const root=resolve(process.argv[2]);
const source=resolve(process.argv[3]);
const profile='newmean-large-v1.1.0-q4';
const files=[
  ['model_q4.onnx',20693010,'1f5b371014423eb0c347d1eea68b5112483784b59f65ad91a9951648266e9ea1'],
  ['tokenizer.web.json',810589,'11838f41d00124e43170c8f4e6d025ac5ea301ffee40bc0508b1a412c4fbf11d'],
];
const work=await mkdtemp(join(tmpdir(),'brc-server-model-'));
try{
  const dest=join(work,'privacy-models',profile);
  await mkdir(dest,{recursive:true,mode:0o700});
  for(const [name,size,hash] of files){
    const bytes=await readFile(join(source,profile,name));
    if(bytes.length!==size||createHash('sha256').update(bytes).digest('hex')!==hash)
      throw Error('Offline model asset integrity failure');
    await writeFile(join(dest,name),bytes,{mode:0o600,flag:'wx'});
  }
  const require=createRequire(join(root,'dist','cli.js'));
  for(const name of ['@newmean-ai/pii','sharp','exceljs','pdf-lib','typescript','md-to-pdf']){
    await import(pathToFileURL(require.resolve(name)));
  }
  createRequire(require.resolve('md-to-pdf')).resolve('puppeteer');
  // Model assets are verified locally. Any unexpected external fetch fails.
  globalThis.fetch=async()=>{throw Error('Server profile test must be offline');};
  const {LocalPrivacyModel}=await import(pathToFileURL(join(root,'dist','runtime','privacy-model.js')));
  const model=await LocalPrivacyModel.load(work);
  try{
    const sample='Email: fixture@example.org';
    const masked=await model.redact(sample);
    if(masked.includes('fixture@example.org')||masked.length!==sample.length)
      throw Error('Privacy model redaction test failed');
    console.log('Server CPU profile: offline real model and package imports verified');
  }finally{await model.close();}
}finally{await rm(work,{recursive:true,force:true});}
