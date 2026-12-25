import { parentPort, workerData } from 'node:worker_threads';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { createRedactor } from '@newmean-ai/pii';
import type { ToolResult } from 'brc-shared';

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

const secretKey = /^(?:.*[_-])?(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|private[_-]?key|authorization|credential|cookie|device[_-]?token|token)(?:[_-].*)?$/i;
const credentialPatterns: [RegExp,string][] = [
  [/-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/g,'[SECRET]'],
  [/\b(?:brc_(?:dev|ak|link)_|sk-(?:proj-)?|gh[pousr]_|github_pat_)[A-Za-z0-9_-]{8,}\b/g,'[SECRET]'],
  [/\bBearer\s+[A-Za-z0-9._~+\/-]{8,}={0,2}/gi,'Bearer [SECRET]'],
  [/\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,'[EMAIL]'],
  [/(?<!\d)(?:\+82[ -]?(?:0)?|0)1[016789][ -]?\d{3,4}[ -]?\d{4}(?!\d)/g,'[PHONE]'],
  [/(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)/g,'[ID_NUMBER]'],
];
const technicalValue = /^(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const technicalFields=new Set(['sha256','expected_sha256','id','callId','jobId','revision','commit','hash']);
function deterministic(text:string):string {
  for (const [pattern,replacement] of credentialPatterns) text=text.replace(pattern,replacement);
  return text.replace(/\b((?:[A-Za-z0-9]+[_-])*?(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|private[_-]?key|device[_-]?token|client[_-]?secret|authorization|token)["']?\s*[:=]\s*)("(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;}\]]+)/gi,(_all,prefix:string,value:string)=>prefix+((value[0]==='"'||value[0]==="'")?value[0]+'[SECRET]'+value[0]:'[SECRET]'));
}
// Only these known unsupported text inputs permit a local field replacement.
// Unexpected inference errors still reject the entire result.
class UnprocessablePrivacyText extends Error {}
async function mask(text:string):Promise<string> {
  if (!text) return text;
  if (/data:[^;\s]+;base64,/i.test(text) || /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{256,}={0,2}(?![A-Za-z0-9+/])/.test(text)) throw new UnprocessablePrivacyText('Encoded content');
  const prepared=deterministic(text);
  // The SDK internally windows long text. Refuse rather than truncate if input is too large.
  if(prepared.length>32_768) throw new UnprocessablePrivacyText('Text too large');
  return (await redactor.redact(prepared)).text;
}
const STRUCTURAL_KEYS=new Set('content text type error code message retryable recovery automaticRetry suggestion truncated count result results status success ok name path files file matches offset length size sha256 expected_sha256 nextRange column exitCode signal durationMs timedOut cancelled commandExecuted platform shell cwd cwdProvided raw outputTruncated completionUnconfirmed maxOutputCharsApplied executionMode commandFailed callId agentQueueMs stdout stderr output id action jobs job steps state progress startedAt finishedAt createdAt updatedAt start end line lineNumber lines tool description value key data'.split(' '));
async function protect(result:ToolResult):Promise<{result:ToolResult;incomplete:boolean}>{
  if(!result || !Array.isArray(result.content))throw new Error('Invalid result');
  let budget=64_000,nodes=0,incomplete=false;
  const withhold=()=>{incomplete=true;return '[SECRET]';};
  const cached=new Map<string,string>();
  const maskOnce=async(text:string)=>{const prior=cached.get(text);if(prior!==undefined)return prior;const safe=await mask(text);cached.set(text,safe);return safe;};
  async function visit(value:unknown,depth=0,key=''):Promise<unknown>{
    if(++nodes>4000||depth>24) throw new Error('Result too complex');
    if(secretKey.test(key) && value!==null && value!==undefined) return '[SECRET]';
    if(typeof value==='string'){
      budget-=value.length;if(budget<0)throw new Error('Result too large');
      if(technicalFields.has(key)&&technicalValue.test(value))return value;
      if(/^(?:base64|imageData|audioData|binaryData|fileData)$/i.test(key)&&value)return withhold();
      try{return await maskOnce(value);}
      catch(e){if(e instanceof UnprocessablePrivacyText)return withhold();throw e;}
    }
    if(typeof value==='number'&&Number.isSafeInteger(value)&&Math.abs(value)>=100_000_000_000) {
      const text=String(value); const masked=deterministic(text); if(masked!==text)return masked;
    }
    if(value===null || typeof value==='number'||typeof value==='boolean') return value;
    if(Array.isArray(value)){const out=[];for(const v of value)out.push(await visit(v,depth+1));return out;}
    if(typeof value==='object' && value){
      if((value as Record<string,unknown>).type==='Buffer'&&Array.isArray((value as Record<string,unknown>).data))return withhold();
      const out:Record<string,unknown>=Object.create(null);
      for(const [k,v] of Object.entries(value)){
        budget-=k.length;if(budget<0)throw new Error('Result too large');
        const safeKey=/^[a-z][A-Za-z0-9_]{0,63}$/.test(k)&&STRUCTURAL_KEYS.has(k)?k:await maskOnce(k);
        if(Object.hasOwn(out,safeKey))throw new Error('Redacted key collision');
        out[safeKey]=await visit(v,depth+1,k);
      }
      return out;
    }
    throw new Error('Unsupported result');
  }
  const content:ToolResult['content']=[];
  for(const c of result.content){
    // Never copy non-text blocks or their metadata to a protected response.
    const text=c&&c.type==='text'&&typeof c.text==='string'&&Object.keys(c).every(k=>k==='type'||k==='text')
      ?c.text:withhold();
    content.push({type:'text',text:await visit(text) as string});
  }
  const protectedResult={content,...(result.isError===true?{isError:true}:{}),
    ...(result.structuredContent?{structuredContent:await visit(result.structuredContent) as Record<string,unknown>}:{}),
    ...(result._meta?{_meta:await visit(result._meta) as Record<string,unknown>}:{} )};
  return {result:protectedResult,incomplete};
}
let chain=Promise.resolve();
parentPort!.on('message',(m:{id:number;result:ToolResult})=>{
  chain=chain.then(async()=>{try{parentPort!.postMessage({id:m.id,...await protect(m.result)});}
    catch{parentPort!.postMessage({id:m.id,error:true});}});
});
