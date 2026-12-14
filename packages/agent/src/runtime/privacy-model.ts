import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { mkdir, lstat, realpath, readFile, open, rename, unlink, rmdir, writeFile } from 'node:fs/promises';

export const MODEL_VERSION = '1.1.0';
export const PROFILE = 'newmean-large-v1.1.0-q4';
const BASE = 'https://huggingface.co/newmean-ai/pii-large/resolve/1434be9ffb6f789468acdfedde9faedaae6f297e/';
const assets = [
  {remote:'onnx/model_q4.onnx', file:'model_q4.onnx', bytes:20693010, hash:'1f5b371014423eb0c347d1eea68b5112483784b59f65ad91a9951648266e9ea1'},
  {remote:'tokenizer.web.json', file:'tokenizer.web.json', bytes:810589, hash:'11838f41d00124e43170c8f4e6d025ac5ea301ffee40bc0508b1a412c4fbf11d'},
] as const;
type Asset = typeof assets[number];
const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const valid = (bytes: Uint8Array, a: Asset) => bytes.length===a.bytes && digest(bytes)===a.hash;
const same = (a:string,b:string) => process.platform==='win32' ? a.toLowerCase()===b.toLowerCase() : a===b;
async function safeDir(parent:string, name:string) {
  const target=path.join(parent,name);
  await mkdir(target,{recursive:true,mode:0o700});
  const st=await lstat(target);
  if(!st.isDirectory()||st.isSymbolicLink()||!same(await realpath(target),target)) throw Error('Invalid privacy model directory');
  return target;
}

async function ensureAsset(dir:string,a:Asset):Promise<Uint8Array> {
  const target=path.join(dir,a.file);
  try {
    const st=await lstat(target);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)throw Error('Unsafe model file');
    if(st.size===a.bytes){const b=await readFile(target);if(valid(b,a))return b;}
  } catch(e) {if((e as NodeJS.ErrnoException).code!=='ENOENT')throw e;}
  const part=path.join(dir,'.'+a.file+'.'+randomUUID()+'.part');
  try {
    // The only network activity is fetching known public model assets. No user text is sent.
    const response=await fetch(BASE+a.remote,{signal:AbortSignal.timeout(120000)});
    if(!response.ok||!response.body)throw Error('Model download unavailable');
    const handle=await open(part,'wx',0o600);
    try {
      const hash=createHash('sha256');let length=0;
      const reader=response.body.getReader();
      try {
        for(;;){const {done,value}=await reader.read();if(done)break;
          length+=value.length;if(length>a.bytes)throw Error('Model size mismatch');
          hash.update(value);await handle.writeFile(value);}
      } finally {await reader.cancel().catch(()=>{});reader.releaseLock();}
      if(length!==a.bytes||hash.digest('hex')!==a.hash)throw Error('Model integrity failure');
      await handle.sync();
    } finally {await handle.close();}
    await rename(part,target);
    const bytes=await readFile(target);
    if(!valid(bytes,a))throw Error('Model integrity failure');
    return bytes;
  } finally {await unlink(part).catch(()=>{});}
}

// Rule matches are merged with model offsets against the original input; model misses do not
// disable deterministic Korean identifier and credential protection.
const rules: readonly [RegExp,number][] = [
  [/(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[- ]?\d{7}(?!\d)/gd,0],
  [/(?<!\d)(?:\+82[ .-]?|0)(?:1[016789]|2|[3-6][1-5]|70|50[2-8])[ .-]?\d{3,4}[ .-]?\d{4}(?!\d)/gd,0],
  [/(?:입금\s*계좌|은행\s*계좌|계좌\s*번호|계좌)\s*[:：]?\s*(\d[\d -]{6,24}\d)(?!\d)/gd,1],
  [/(?:운전\s*면허\s*번호|여권\s*번호|신분증\s*(?:번호|ID))\s*[:：]?\s*([A-Za-z0-9][A-Za-z0-9-]{5,19})/gd,1],
  [/(?:인증\s*(?:번호|코드)|일회용\s*코드|보안\s*코드|OTP)\s*[:：]?\s*(\d{4,8})(?!\d)/gdi,1],
  [/(?:비밀번호|비밀\s*번호|암호|API\s*키|액세스\s*토큰|갱신\s*토큰|password|api[_ -]?key|access[_ -]?token)\s*[:：=]\s*([^\s"'<>]{4,128})/gdi,1],
  [/(?:이름|성명|담당자|신청인|예약자|보호자)\s*[:：]\s*([가-힣]{2,5})(?![가-힣])/gd,1],
  [/[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gd,0],
  [/(?:서울(?:특별시)?|부산(?:광역시)?|대구(?:광역시)?|인천(?:광역시)?|광주(?:광역시)?|대전(?:광역시)?|울산(?:광역시)?|세종(?:특별자치시)?|경기도|강원(?:특별자치도|도)|충청[남북]도|전라[남북]도|전북특별자치도|경상[남북]도|제주(?:특별자치도|도))\s+(?:[가-힣0-9]+(?:시|군|구|읍|면)\s+){1,4}[가-힣0-9]+(?:로|길|동|리)(?:\s*\d+번길)?\s+\d+(?:-\d+)?(?:번지)?(?:,?\s+\d+(?:동|호|층)){0,2}/gd,0],
];
export function maskSpans(text:string, spans:readonly {start:number;end:number}[]):string {
  const mask=new Uint8Array(text.length);
  for(const s of spans){if(!Number.isSafeInteger(s.start)||!Number.isSafeInteger(s.end)||s.start<0||s.end>text.length||s.start>=s.end)throw Error('Invalid privacy span');mask.fill(1,s.start,s.end);}
  for(const [rule,group] of rules)for(const match of text.matchAll(rule)){const ix=match.indices?.[group];if(ix)mask.fill(1,ix[0],ix[1]);}
  // Preserve line structure and Unicode surrogate pairs when masking.
  let out='';for(let i=0;i<text.length;i++){if(mask[i]&&text.charCodeAt(i)>=0xdc00&&text.charCodeAt(i)<=0xdfff&&i>0)mask[i-1]=1;if(mask[i]&&text.charCodeAt(i)>=0xd800&&text.charCodeAt(i)<=0xdbff&&i+1<text.length)mask[i+1]=1;}
  for(let i=0;i<text.length;i++)out+=mask[i]&&text[i]!=='\n'&&text[i]!=='\r'?'*':text[i];
  return out;
}

/** Remove only assets from a previously activated model after successful self-test. */
export async function activateVerifiedProfile(root:string, current=PROFILE):Promise<boolean> {
  const marker=path.join(root,'active.json');
  const pattern=/^newmean-(?:nano|small|medium|large)-v\d+\.\d+\.\d+-q4e?$/;
  if(!pattern.test(current))throw Error('Invalid model profile');
  let prior:string|undefined;
  try {
    const st=await lstat(marker);
    if(!st.isFile()||st.isSymbolicLink()||st.size>1024||st.nlink!==1)return false;
    const recorded:unknown=JSON.parse(await readFile(marker,'utf8'));
    if(typeof recorded!=='string'||!pattern.test(recorded))return false;
    prior=recorded;
  } catch(e) {if((e as NodeJS.ErrnoException).code!=='ENOENT')return false;}
  if(prior&&prior!==current) {
    const previous=path.join(root,prior);
    try {
      const st=await lstat(previous);
      if(!st.isDirectory()||st.isSymbolicLink()||!same(await realpath(previous),previous))return false;
      for(const name of ['model_q4.onnx','model_q4e.onnx','tokenizer.web.json']){
        const file=path.join(previous,name);
        try {const st=await lstat(file);if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)return false;await unlink(file);}
        catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT')return false;}
      }
      try{await rmdir(previous);}catch(e){if(!['ENOTEMPTY','EEXIST'].includes((e as NodeJS.ErrnoException).code??''))return false;}
    } catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT')return false;}
  }
  const part=path.join(root,'.active-'+randomUUID()+'.part');
  try{await writeFile(part,JSON.stringify(current),{flag:'wx',mode:0o600});await rename(part,marker);return true;}
  finally{await unlink(part).catch(()=>{});}
}

export class LocalPrivacyModel {
  private constructor(private readonly engine: Awaited<ReturnType<typeof import('@newmean-ai/pii').createRedactor>>) {}
  static async load(home:string):Promise<LocalPrivacyModel> {
    await mkdir(home,{recursive:true,mode:0o700});
    const canonical=await realpath(home);
    const root=await safeDir(canonical,'privacy-models');
    const dir=await safeDir(root,PROFILE);
    const model=await ensureAsset(dir,assets[0]);
    const tokenizer=await ensureAsset(dir,assets[1]);
    const {createRedactor}=await import('@newmean-ai/pii');
    const localFetch:typeof fetch=async(input)=>{
      const url=new URL(typeof input==='string'?input:input instanceof URL?input.href:input.url);
      if(url.origin!=='https://offline.invalid')throw Error('Unexpected model request');
      if(url.pathname.endsWith('.gz'))return new Response(null,{status:404});
      const bytes=url.pathname==='/'+assets[0].remote?model:url.pathname==='/'+assets[1].remote?tokenizer:null;
      if(!bytes)throw Error('Unknown model asset');
      return new Response(Uint8Array.from(bytes));
    };
    const engine=await createRedactor({size:'large',variant:'q4',engine:'builtin',verify:true,cache:false,modelUrl:'https://offline.invalid/',fetch:localFetch,regex:false,wholeWords:false,strictShortNames:false});
    try {
      if(!engine.info.verified||engine.info.modelVersion!==MODEL_VERSION||engine.info.packageVersion!=='1.7.3')throw Error('Unverified privacy runtime');
      const fixture='fixture@example.org';
      if(!(await engine.detect('Email: '+fixture)).some(s=>s.label==='EMAIL'&&s.start===7&&s.end===7+fixture.length))throw Error('Privacy model self-check failed');
      await activateVerifiedProfile(root).catch(()=>false);
      return new LocalPrivacyModel(engine);
    } catch(e) {await engine.dispose();throw e;}
  }
  async redact(text:string):Promise<string>{
    if(text.length>24000)throw Error('Privacy analysis limit');
    return maskSpans(text,await this.engine.detect(text));
  }
  async close(){await this.engine.dispose();}
}
