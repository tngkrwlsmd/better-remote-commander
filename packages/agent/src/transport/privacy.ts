import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, renameSync, rmSync, lstatSync, realpathSync, unlinkSync, rmdirSync } from 'node:fs';
import { open, rename } from 'node:fs/promises';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { canPrivacyAction, type PrivacyAction, type PrivacyStatus, type ToolResult } from 'brc-shared';
import type { CallPrivacyGuard } from '../context.js';
import { homeDir } from './pairing.js';
import { isTrustedGuiRedaction, type GuiRedactionAttestation } from './gui-redaction.js';

const base='https://huggingface.co/newmean-ai/pii-large/resolve/1434be9ffb6f789468acdfedde9faedaae6f297e/';
const assets=[
  {file:'model_q4.onnx',url:base+'onnx/model_q4.onnx',bytes:20_693_010,hash:'1f5b371014423eb0c347d1eea68b5112483784b59f65ad91a9951648266e9ea1'},
  {file:'tokenizer.web.json',url:base+'tokenizer.web.json',bytes:810_589,hash:'11838f41d00124e43170c8f4e6d025ac5ea301ffee40bc0508b1a412c4fbf11d'},
] as const;
const missing=(e:unknown)=>(e as NodeJS.ErrnoException).code==='ENOENT';
function assertDirectory(dir:string):void {
  const s=lstatSync(dir);
  const canonical=realpathSync.native(dir);
  if(!s.isDirectory()||s.isSymbolicLink()||(process.platform==='win32'?canonical.toLowerCase()!==dir.toLowerCase():canonical!==dir))
    throw Error('Unsafe model directory');
}
function removeAssets(dir:string):void {
  try{assertDirectory(dir);}catch(e){if(missing(e))return;throw e;}
  for(const a of assets){
    const file=path.join(dir,a.file);
    try{const s=lstatSync(file);if(!s.isFile()&&!s.isSymbolicLink())throw Error('Unexpected model file type');unlinkSync(file);}catch(e){if(!missing(e))throw e;}
  }
  rmdirSync(dir); // Do not delete unrelated contents in the model directory.
}
async function downloadAsset(a:typeof assets[number],file:string,signal:AbortSignal,progress:(bytes:number)=>void):Promise<void>{
  const handle=await open(file,'wx',0o600);
  const hash=createHash('sha256');
  let bytes=0;
  try{
    const timeout=AbortSignal.any([signal,AbortSignal.timeout(180_000)]);
    while(bytes<a.bytes){
      const start=bytes,end=Math.min(a.bytes-1,start+1_048_576-1);
      const ranged=a.bytes>1_048_576;
      const response=await fetch(a.url,{headers:ranged?{Range:'bytes='+start+'-'+end}:undefined,signal:timeout});
      if(!response.body)throw Error('Model response unavailable');
      let expected:number;
      if(response.status===206&&ranged&&response.headers.get('content-range')==='bytes '+start+'-'+end+'/'+a.bytes)expected=end-start+1;
      else if(response.status===200&&start===0)expected=a.bytes;
      else {await response.body.cancel();throw Error('Unexpected model HTTP status or range');}
      let received=0;
      const reader=response.body.getReader();
      try{
        for(;;){
          const {done,value}=await reader.read();if(done)break;
          if(!value||received+value.length>expected)throw Error('Model exceeds expected size');
          let pos=0;
          while(pos<value.length){const r=await handle.write(value,pos,value.length-pos,null);if(!r.bytesWritten)throw Error('Model write failed');pos+=r.bytesWritten;}
          received+=value.length;bytes+=value.length;hash.update(value);progress(bytes);
        }
      }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
      if(received!==expected)throw Error('Incomplete model response');
    }
    if(bytes!==a.bytes||hash.digest('hex')!==a.hash)throw Error('Model integrity failed');
    await handle.sync();
  }finally{await handle.close();}
}
// A partial result may only come from the local privacy worker after successful
// masking of every retained value. Never pass the original result to this helper.
export function protectedFailure(partial?:ToolResult):ToolResult{
  const message='Privacy protection could not safely return the complete result. Unverified output was replaced with [SECRET]. The operation may already have completed; do not retry mutations blindly.';
  return {
    isError:true,
    content:[...(partial?.content??[{type:'text',text:'[SECRET]'}]),{type:'text',text:message}],
    structuredContent:{
      error:{code:'PRIVACY_BLOCKED',message,retryable:false},
      redactionIncomplete:true,
      ...(partial?.structuredContent?{partialResult:partial.structuredContent}:{})
    }
  };
}
export interface PrivacyManagerOptions {
  /** Worker entry point (tests may supply a local fixture). */
  workerScript?:URL;
  /** Override model availability checks (tests only; production verifies the pinned files). */
  hasModel?:(directory:string)=>boolean;
  /** Initial delay before reloading a crashed privacy worker. */
  restartBaseDelayMs?:number;
  /** Maximum delay between privacy worker reload attempts. */
  restartMaxDelayMs?:number;
}
export class PrivacyManager {
  private readonly directory:string;
  private readonly stateFile:string;
  private readonly workerScript:URL;
  private readonly hasModelOverride?:(directory:string)=>boolean;
  private readonly restartBaseDelayMs:number;
  private readonly restartMaxDelayMs:number;
  private state:PrivacyStatus={enabled:false,installed:false,busy:null,progress:0,error:false};
  private worker?:Worker;
  private workerClosing:Promise<unknown>=Promise.resolve();
  private downloadAbort?:AbortController;
  private pending=new Map<number,{resolve:(r:ToolResult)=>void;reject:()=>void;timer:NodeJS.Timeout}>();
  private pendingAnalyze=new Map<number,{resolve:(r:{masked:string;changed:boolean}|null)=>void;timer:NodeJS.Timeout}>();
  private analyzeMemo=new Map<string,boolean>();
  private seq=0;
  private generation=0;
  private ready?:Promise<void>;
  private active=true;
  private initialized=false;
  private restartTimer?:NodeJS.Timeout;
  private restartAttempt=0;
  constructor(private readonly report:(state:PrivacyStatus)=>void,root=homeDir(),options:PrivacyManagerOptions={}){
    this.workerScript=options.workerScript??new URL('./privacy-worker.js',import.meta.url);
    this.hasModelOverride=options.hasModel;
    this.restartBaseDelayMs=Math.max(1,options.restartBaseDelayMs??1000);
    this.restartMaxDelayMs=Math.max(this.restartBaseDelayMs,options.restartMaxDelayMs??60_000);
    try{root=realpathSync.native(root);}catch{/* The agent home may be created on first use. */}
    this.directory=path.join(root,'privacy-model');
    this.stateFile=path.join(root,'privacy.json');
    try{
      const s=lstatSync(this.stateFile);if(!s.isFile()||s.isSymbolicLink()||s.size>4096)throw Error('Invalid privacy state');
      const raw=JSON.parse(readFileSync(this.stateFile,'utf8'));
      if(typeof raw.enabled!=='boolean')throw Error('Invalid privacy state');
      this.state.enabled=raw.enabled;
    }catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT'){this.state.enabled=true;this.state.error=true;}}
    this.state.installed=this.hasFiles();
  }
  status():PrivacyStatus{return {...this.state};}
  private publish(){this.report(this.status());}
  private hasFiles():boolean{
    try{assertDirectory(this.directory);return assets.every(a=>{const file=path.join(this.directory,a.file),s=lstatSync(file);return s.isFile()&&!s.isSymbolicLink()&&s.size===a.bytes&&createHash('sha256').update(readFileSync(file)).digest('hex')===a.hash;});}catch{return false;}
  }
  private modelAvailable():boolean{return this.hasModelOverride?this.hasModelOverride(this.directory):this.hasFiles();}
  start(){
    if(this.initialized)return;this.initialized=true;this.active=true;
    if(!this.state.busy){try{removeAssets(path.join(path.dirname(this.directory),'.privacy-model-download'));}catch{/* Unexpected local contents are preserved. */}}
    if(this.state.enabled){this.state.error=true;void Promise.resolve().then(()=>this.load()).then(()=>{if(this.active&&this.state.enabled)this.state.error=false;this.publish();},()=>this.publish());}
  }
  stop(){this.active=false;this.downloadAbort?.abort();this.cancelRestart();this.closeWorker();this.initialized=false;}
  private cancelRestart(){if(this.restartTimer){clearTimeout(this.restartTimer);this.restartTimer=undefined;}}
  /** Reload a crashed privacy worker with bounded exponential backoff while protection stays enabled. */
  private scheduleRestart(){
    if(!this.active||!this.state.enabled||this.restartTimer)return;
    const delay=Math.min(this.restartMaxDelayMs,this.restartBaseDelayMs*Math.pow(2,Math.min(this.restartAttempt,30)));
    this.restartAttempt++;
    this.restartTimer=setTimeout(()=>{this.restartTimer=undefined;void this.reloadWorker();},delay);
    this.restartTimer.unref?.();
  }
  private async reloadWorker():Promise<void>{
    if(!this.active||!this.state.enabled||this.worker)return;
    try{
      await this.load();
      if(this.active&&this.state.enabled&&this.worker){this.state.error=false;this.publish();}
    }catch{
      if(this.active&&this.state.enabled){this.state.error=true;this.publish();this.scheduleRestart();}
    }
  }
  /** Mark the worker failed: fail closed immediately, then recover in the background. */
  private markWorkerFailed(){
    this.state.error=true;
    void this.closeWorker();
    this.publish();
    this.scheduleRestart();
  }
  stamp():number{return this.generation;}
  needsProtection(stamp:number,wasEnabled:boolean):boolean{return wasEnabled||this.state.enabled||stamp!==this.generation;}
  isEnabled():boolean{return this.state.enabled;}
  private persist(enabled:boolean){
    const dir=path.dirname(this.stateFile);mkdirSync(dir,{recursive:true,mode:0o700});
    const tmp=path.join(dir,'.privacy-'+randomUUID()+'.tmp');
    try{writeFileSync(tmp,JSON.stringify({enabled})+'\n',{flag:'wx',mode:0o600,flush:true});renameSync(tmp,this.stateFile);}
    finally{rmSync(tmp,{force:true});}
    this.state.enabled=enabled;this.generation++;
  }
  private closeWorker():Promise<unknown>{
    const w=this.worker;this.worker=undefined;this.ready=undefined;
    for(const p of this.pending.values()){clearTimeout(p.timer);p.reject();}this.pending.clear();
    for(const p of this.pendingAnalyze.values()){clearTimeout(p.timer);p.resolve(null);}this.pendingAnalyze.clear();
    if(w)this.workerClosing=Promise.all([this.workerClosing,w.terminate().catch(()=>{})]).then(()=>undefined);
    return this.workerClosing;
  }
  private async load():Promise<void>{
    await this.workerClosing;
    if(this.ready)return this.ready;
    if(!this.active)throw Error('Privacy manager is stopped');
    if(!this.modelAvailable())return Promise.reject(Error('Model unavailable'));
    const w=new Worker(this.workerScript,{workerData:{directory:this.directory},resourceLimits:{maxOldGenerationSizeMb:128}});
    this.worker=w;
    this.ready=new Promise<void>((resolve,reject)=>{
      let settled=false;
      const fail=()=>{if(!settled){settled=true;clearTimeout(timer);reject(new Error('Privacy model unavailable'));}
        if(this.worker===w)this.markWorkerFailed();};
      const timer=setTimeout(fail,90_000);
      w.on('message',(m:{ready?:boolean;kind?:string;id?:number;result?:ToolResult;error?:boolean;incomplete?:boolean;masked?:string;changed?:boolean})=>{
        if(m.ready&&!settled){settled=true;clearTimeout(timer);resolve();return;}
        if(typeof m.id!=='number')return;
        if(m.kind==='analyze'){
          const a=this.pendingAnalyze.get(m.id);if(!a)return;this.pendingAnalyze.delete(m.id);clearTimeout(a.timer);
          this.restartAttempt=0;
          a.resolve(m.error?null:{masked:typeof m.masked==='string'?m.masked:'',changed:m.changed===true});
          return;
        }
        const p=this.pending.get(m.id);if(!p)return;this.pending.delete(m.id);clearTimeout(p.timer);
        this.restartAttempt=0;
        if(m.error||!m.result)p.reject();else p.resolve(m.incomplete===true?protectedFailure(m.result):m.result);
      });
      w.on('error',fail);w.on('exit',()=>{if(this.worker===w||!settled)fail();});
    });
    return this.ready;
  }
  /**
   * Local PII classification of one UIA control label (deterministic + model). Returns true when
   * the label must be boxed, false when it is safe to keep visible, null when protection is
   * unavailable so callers fail closed. Short labels are memoized by the worker.
   */
  async analyzeControl(name:string,controlType:string):Promise<boolean|null>{
    if(!this.state.enabled||this.state.error||!this.worker)return null;
    const key=controlType.trim().toLowerCase()+'\u0000'+name;
    const memo=this.analyzeMemo.get(key);
    if(memo!==undefined)return memo;
    try{
      await this.ready;
      if(!this.state.enabled||this.state.error||!this.worker)return null;
      const w=this.worker;const id=++this.seq;
      const outcome=await new Promise<{masked:string;changed:boolean}|null>((resolve)=>{
        const timer=setTimeout(()=>{this.pendingAnalyze.delete(id);resolve(null);},15_000);
        this.pendingAnalyze.set(id,{resolve,timer});
        try{w.postMessage({kind:'analyze',id,text:name,controlType});}
        catch{clearTimeout(timer);this.pendingAnalyze.delete(id);resolve(null);}
      });
      if(!outcome)return null;
      if(name.length<=200){if(this.analyzeMemo.size>=8192)this.analyzeMemo.clear();this.analyzeMemo.set(key,outcome.changed);}
      return outcome.changed;
    }catch{return null;}
  }
  /** Guard handed to the GUI pipeline for this call while Privacy Mode is enforced. */
  guard():CallPrivacyGuard{return {analyzeControl:(name,controlType)=>this.analyzeControl(name,controlType)};}
  async protect(result:ToolResult,options:{guiRedaction?:GuiRedactionAttestation}={}):Promise<ToolResult>{
    // Never return raw data while the model is absent, initializing, or has failed.
    if(!this.state.enabled||this.state.error||!this.worker||this.pending.size>=4)return protectedFailure();
    try{
      await this.ready;
      if(!this.state.enabled||!this.worker||this.state.error||this.pending.size>=4)return protectedFailure();
      const encoded=JSON.stringify(result);
      if(!encoded||Buffer.byteLength(encoded,'utf8')>512*1024)return protectedFailure();
      const normalized=JSON.parse(encoded) as ToolResult;
      // Only an attestation minted by this process's GUI pipeline can let a redacted GUI image
      // (and the GUI structural fields) through; untrusted tool output is still fail-closed.
      const attested=isTrustedGuiRedaction(options.guiRedaction)?options.guiRedaction:undefined;
      const gui=attested?{trusted:true,imageRedacted:attested.imageRedacted===true}:undefined;
      const id=++this.seq,w=this.worker;
      return await new Promise<ToolResult>((resolve,reject)=>{
        const timer=setTimeout(()=>{this.markWorkerFailed();},60_000);
        this.pending.set(id,{resolve,reject:()=>reject(new Error('Privacy result unavailable')),timer});
        try{w.postMessage({id,result:normalized,...(gui?{gui}:{})});}catch{clearTimeout(timer);this.pending.delete(id);reject(new Error('Privacy result unavailable'));}
      });
    }catch{return protectedFailure();}
  }
  async action(action:PrivacyAction):Promise<boolean>{
    if(!this.active||!['download','remove','enable','disable'].includes(action)||!canPrivacyAction(this.state,action))return false;
    this.state.busy=action;this.state.progress=0;this.publish();
    try{
      if(action==='download'){
        const target=path.join(path.dirname(this.directory),'.privacy-model-download');
        mkdirSync(path.dirname(this.directory),{recursive:true,mode:0o700});
        removeAssets(target); // Recover a previous interrupted download, never arbitrary files.
        mkdirSync(target,{mode:0o700});
        const controller=new AbortController();this.downloadAbort=controller;
        try{
          let total=0;
          for(const a of assets){
            await downloadAsset(a,path.join(target,a.file),controller.signal,bytes=>{
              const progress=Math.floor((total+bytes)*100/21_503_599);
              if(progress!==this.state.progress){this.state.progress=progress;this.publish();}
            });total+=a.bytes;
          }
          controller.signal.throwIfAborted();
          if(!this.active)throw Error('Privacy manager is stopped');
          removeAssets(this.directory);
          await rename(target,this.directory);this.state.installed=true;
        }finally{this.downloadAbort=undefined;removeAssets(target);}
      }else if(action==='enable'){
        if(!this.modelAvailable())throw Error('Model unavailable');
        await this.load();if(!this.active)throw Error('Privacy manager is stopped');this.persist(true);
      }else if(action==='disable'){
        this.cancelRestart();this.persist(false);await this.closeWorker();
      }else{
        this.cancelRestart();this.persist(false);await this.closeWorker();
        removeAssets(this.directory);removeAssets(path.join(path.dirname(this.directory),'.privacy-model-download'));this.state.installed=false;
      }
      this.analyzeMemo.clear();
      this.state.error=false;if(!this.state.enabled)this.cancelRestart();
      return true;
    }catch{this.state.error=true;this.state.installed=this.hasFiles();if(!this.state.enabled)this.closeWorker();return false;}
    finally{this.state.busy=null;this.state.progress=0;this.publish();}
  }
}
