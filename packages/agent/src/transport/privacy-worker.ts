import { parentPort, workerData } from 'node:worker_threads';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { createRedactor } from '@newmean-ai/pii';
import type { ToolResult } from 'brc-shared';
import { createRedactionPolicy, type GuiPrivacyFlags } from './privacy-policy.js';

const base = 'https://local.invalid/';
const labels = ['PERSON','PERSON_L2','EMAIL','PHONE','ADDRESS','ID_NUMBER','FINANCIAL','SECRET'];
const directory = String(workerData.directory);
const localFetch: typeof fetch = async (input) => {
  const url = String(input);
  const name = url === base+'onnx/model_q4.onnx' ? 'model_q4.onnx' :
    url === base+'tokenizer.web.json' ? 'tokenizer.web.json' : null;
  if(url===base+'onnx/model_q4.onnx.gz'||url===base+'tokenizer.web.json.gz')return new Response(null,{status:404});
  if (!name) throw new Error('Unexpected model file');
  return new Response(new Uint8Array(await readFile(path.join(directory,name))));
};
const redactor = await createRedactor({size:'large',variant:'q4',engine:'builtin',
  modelUrl:base,fetch:localFetch,cache:false,verify:true,labels,regex:false,
  wholeWords:true,strictShortNames:false});
if (!redactor.info.verified) throw new Error('Model integrity check failed');
const probe = await redactor.detect('Email: fixture@example.org');
if (!probe.some(s=>s.label==='EMAIL' && s.start===7 && s.end===26)) throw new Error('Model self-check failed');
parentPort!.postMessage({ready:true});

const policy = createRedactionPolicy(async (prepared) => (await redactor.redact(prepared)).text);

let chain=Promise.resolve();
parentPort!.on('message',(m:{id:number;result?:ToolResult;gui?:GuiPrivacyFlags;kind?:string;text?:string;controlType?:string})=>{
  if(m.kind==='analyze'){
    chain=chain.then(async()=>{
      try{
        const text=typeof m.text==='string'?m.text:'';
        const controlType=typeof m.controlType==='string'?m.controlType:'';
        const masked=await policy.maskControlLabelCached(text,controlType);
        parentPort!.postMessage({kind:'analyze',id:m.id,masked,changed:masked!==text});
      }catch{parentPort!.postMessage({kind:'analyze',id:m.id,error:true});}
    });
    return;
  }
  chain=chain.then(async()=>{try{parentPort!.postMessage({id:m.id,...await policy.protect(m.result as ToolResult,m.gui)});}
    catch{parentPort!.postMessage({id:m.id,error:true});}});
});
