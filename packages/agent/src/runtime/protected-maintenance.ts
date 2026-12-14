import os from 'node:os';
import path from 'node:path';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { lstat, opendir, realpath, statfs, readFile } from 'node:fs/promises';
import type { Dir } from 'node:fs';
import type { ToolResult } from 'brc-shared';
import { AgentError, failure, result } from './errors.js';

const ID = /^[a-z][a-z0-9_-]{0,47}$/;
const MAX_TASK_MS = 110_000;
const MAX_DEPTH = 128;
const PAGE_MS = 1500;
const PROGRAM = 'brc-maintenance';

type Root = { id: string; directory: string };
type Task = { id: string; program: string; argv: string[]; cwd: string; timeout_ms: number };
type Invoke = (name: string, args: Record<string, unknown>) => Promise<unknown>;
type Counters = { files: number; directories: number; zeroBytes: number; emptyDirectories: number; links: number; other: number; hardlinkedFiles: number; errors: number; skippedMounts: number; depthLimit: number; logicalBytes: bigint };
type Frame = { dir: Dir; directory: string; id: string; count: number; failed: boolean };
type Scan = { id: string; root: Root; dev: bigint; frames: Frame[]; totals: Counters; mode: 'summary' | 'entries'; touched: number; done: boolean };
const counts = (): Counters => ({files:0,directories:0,zeroBytes:0,emptyDirectories:0,links:0,other:0,hardlinkedFiles:0,errors:0,skippedMounts:0,depthLimit:0,logicalBytes:0n});
const safeCounts = (v: Counters) => ({...v,logicalBytes:v.logicalBytes.toString()});
const error = (code: string, message: string, id?: string) => failure(new AgentError(code,message),id);
const invalid = (id?: string) => error('PRIVACY_LOCKED','Use an approved maintenance action; arbitrary commands and host paths are blocked.',id);
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const exactKeys = (v: Record<string, unknown>, allowed: string[]) => Object.keys(v).every(k => allowed.includes(k));
const validId = (v: unknown): v is string => typeof v === 'string' && ID.test(v);
const absolute = (v: unknown): v is string => typeof v === 'string' && v.length <= 32768 && !v.includes('\0') && path.isAbsolute(v);
const samePath = (a: string,b: string) => process.platform === 'win32' ? path.normalize(a).toLowerCase() === path.normalize(b).toLowerCase() : path.normalize(a) === path.normalize(b);

function fileKind(name: string) {
  const ext = path.extname(name).toLowerCase();
  if (['.png','.jpg','.jpeg','.webp','.gif','.heic','.bmp','.tiff','.svg','.mp4','.mov','.avi','.mkv','.mp3','.wav'].includes(ext)) return 'media';
  if (['.doc','.docx','.pdf','.ppt','.pptx','.xls','.xlsx','.odt','.hwp','.hwpx','.txt','.rtf','.csv'].includes(ext)) return 'document';
  if (['.zip','.7z','.rar','.gz','.tar','.xz','.bz2'].includes(ext)) return 'archive';
  if (['.exe','.dll','.msi','.so','.deb','.rpm','.dmg','.apk'].includes(ext)) return 'program';
  if (['.js','.ts','.py','.java','.kt','.c','.cpp','.h','.rs','.go','.sh','.ps1','.json','.yaml','.yml','.xml','.md'].includes(ext)) return 'code';
  if (['.tmp','.log','.bak','.dmp','.cache'].includes(ext)) return 'temporary-candidate';
  return 'other';
}

/** Only locally authored IDs and fixed paths/arguments are loaded before any remote connection. */
export class ProtectedMaintenance {
  private readonly secret = randomBytes(32);
  private scan?: Scan;
  private busy = false;
  private constructor(private readonly roots: readonly Root[], private readonly tasks: readonly Task[]) {}

  static async load(configFile: string): Promise<ProtectedMaintenance> {
    if (!absolute(configFile)) throw Error('Use an absolute local configuration path');
    const info = await lstat(configFile);
    if (!info.isFile() || info.size > 65536) throw Error('Invalid maintenance configuration');
    const raw = JSON.parse(await readFile(configFile,'utf8')) as unknown;
    if (!obj(raw) || !exactKeys(raw,['roots','tasks']) || !Array.isArray(raw.roots) || raw.roots.length>16 ||
        !Array.isArray(raw.tasks) || raw.tasks.length>64) throw Error('Invalid maintenance configuration');
    const roots: Root[] = [];
    for (const row of raw.roots) {
      if (!obj(row) || !exactKeys(row,['id','path']) || !validId(row.id) || !absolute(row.path) ||
          roots.some(r=>r.id===row.id)) throw Error('Invalid maintenance root');
      const directory = await realpath(row.path);
      if (!(await lstat(directory)).isDirectory()) throw Error('Invalid maintenance root');
      roots.push({id:row.id,directory});
    }
    const tasks: Task[] = [];
    for (const row of raw.tasks) {
      if (!obj(row) || !exactKeys(row,['id','program','argv','cwd','timeout_ms']) || !validId(row.id) ||
          tasks.some(t=>t.id===row.id) || !absolute(row.program) || !absolute(row.cwd) ||
          !Array.isArray(row.argv) || row.argv.length>64 ||
          !row.argv.every(v=>typeof v==='string'&&v.length<=8192&&!v.includes('\0')) ||
          typeof row.timeout_ms!=='number' || !Number.isSafeInteger(row.timeout_ms) ||
          row.timeout_ms<1000 || row.timeout_ms>MAX_TASK_MS) throw Error('Invalid maintenance task');
      const program = await realpath(row.program);
      const cwd = await realpath(row.cwd);
      if (!(await lstat(program)).isFile() || !(await lstat(cwd)).isDirectory()) throw Error('Invalid maintenance task');
      tasks.push({id:row.id,program,argv:[...row.argv],cwd,timeout_ms:row.timeout_ms});
    }
    return new ProtectedMaintenance(roots,tasks);
  }

  private opaque(p: string) { return createHmac('sha256',this.secret).update(process.platform==='win32'?p.toLowerCase():p).digest('hex').slice(0,32); }

  async close(): Promise<void> {
    const scan = this.scan;
    this.scan = undefined;
    if (scan) for (const frame of scan.frames.reverse()) await frame.dir.close().catch(()=>{});
  }

  private async openDir(scan: Scan, directory: string, id: string) {
    try {
      const s = await lstat(directory,{bigint:true});
      if (!s.isDirectory() || s.isSymbolicLink() || s.dev!==scan.dev || !samePath(await realpath(directory),directory)) {
        scan.totals.skippedMounts++;
        return;
      }
      if (scan.frames.length>=MAX_DEPTH) { scan.totals.depthLimit++; return; }
      scan.frames.push({dir:await opendir(directory),directory,id,count:0,failed:false});
    } catch { scan.totals.errors++; }
  }

  async call(args: Record<string,unknown>, invoke: Invoke, id?: string, signal?: AbortSignal): Promise<ToolResult> {
    if (!exactKeys(args,['action','program','argv']) || (args.action!==undefined&&args.action!=='run') ||
        args.program!==PROGRAM || !Array.isArray(args.argv) ||
        args.argv.length<1 || args.argv.length>3 || !args.argv.every(v=>typeof v==='string')) return invalid(id);
    if (this.busy) return error('BUSY','A protected maintenance action is running.',id);
    this.busy = true;
    try {
      signal?.throwIfAborted();
      if (this.scan && Date.now()-this.scan.touched>600_000) await this.close();
      const [action,param,mode] = args.argv as string[];
      if (action==='status' && args.argv.length===1) return result({
        platform:process.platform,arch:process.arch,release:os.release(),cpuCount:os.availableParallelism(),
        totalMemoryBytes:os.totalmem(),freeMemoryBytes:os.freemem(),uptimeSeconds:Math.floor(os.uptime()),
        roots:this.roots.map(r=>r.id),tasks:this.tasks.map(t=>t.id),privacy:'protected-maintenance'
      });
      if (action==='volumes' && args.argv.length===1) {
        const volumes = [];
        for (const root of this.roots) {
          signal?.throwIfAborted();
          try {
            if (!samePath(await realpath(root.directory),root.directory)) throw Error();
            const st = await statfs(root.directory,{bigint:true});
            volumes.push({id:root.id,totalBytes:(st.bsize*st.blocks).toString(),freeBytes:(st.bsize*st.bfree).toString(),availableBytes:(st.bsize*st.bavail).toString()});
          } catch { volumes.push({id:root.id,error:'UNAVAILABLE'}); }
        }
        return result({volumes});
      }
      if (action==='scan-start' && (args.argv.length===2 || args.argv.length===3) && (!mode || mode==='summary'||mode==='entries')) {
        if (this.scan) return error('SCAN_ACTIVE','Close the existing scan before starting another.',id);
        const root = this.roots.find(r=>r.id===param);
        if (!root) return invalid(id);
        if (!samePath(await realpath(root.directory),root.directory)) return invalid(id);
        const stat = await lstat(root.directory,{bigint:true});
        if (!stat.isDirectory()||stat.isSymbolicLink()) return invalid(id);
        const scan: Scan = {id:randomUUID(),root,dev:stat.dev,frames:[],totals:counts(),mode:mode==='entries'?'entries':'summary',touched:Date.now(),done:false};
        this.scan = scan;
        await this.openDir(scan,root.directory,this.opaque(root.directory));
        if (!scan.frames.length) scan.done = true;
        return result({scanId:scan.id,rootId:root.id,rootEntryId:this.opaque(root.directory),mode:scan.mode,done:scan.done,totals:safeCounts(scan.totals)});
      }
      if (action==='scan-next' && args.argv.length===2 && this.scan?.id===param) {
        const scan = this.scan;
        const entries: Record<string,unknown>[] = [];
        const started=performance.now(), limit=scan.mode==='entries'?256:4096;
        let processed=0;
        while (scan.frames.length && processed<limit && performance.now()-started<PAGE_MS) {
          signal?.throwIfAborted();
          const frame=scan.frames[scan.frames.length-1];
          // Do not follow a directory replaced by a symlink between pages. This is
          // metadata-only, not a security boundary against a hostile local process.
          try {
            const st=await lstat(frame.directory,{bigint:true});
            if (!st.isDirectory() || st.isSymbolicLink() || st.dev!==scan.dev || !samePath(await realpath(frame.directory),frame.directory)) throw Error();
          } catch {
            scan.totals.errors++; scan.frames.pop(); await frame.dir.close().catch(()=>{}); continue;
          }
          let entry;
          try { entry=await frame.dir.read(); } catch { frame.failed=true; scan.totals.errors++; entry=null; }
          if (!entry) {
            if (!frame.failed && frame.count===0) scan.totals.emptyDirectories++;
            scan.frames.pop();
            await frame.dir.close().catch(()=>{});
            continue;
          }
          processed++; frame.count++;
          const filename=path.join(frame.directory,entry.name);
          const entryId=this.opaque(filename);
          const data: Record<string,unknown>={id:entryId,parentId:frame.id};
          try {
            const st=await lstat(filename,{bigint:true});
            if (st.isSymbolicLink()) { scan.totals.links++; data.type='link'; }
            else if (st.dev!==scan.dev) { scan.totals.skippedMounts++; data.type='mount'; }
            else if (st.isDirectory()) { scan.totals.directories++; data.type='directory'; await this.openDir(scan,filename,entryId); }
            else if (st.isFile()) {
              scan.totals.files++; scan.totals.logicalBytes+=st.size;
              if (!st.size) scan.totals.zeroBytes++;
              if (st.nlink>1) scan.totals.hardlinkedFiles++;
              Object.assign(data,{type:'file',kind:fileKind(entry.name),sizeBytes:String(st.size),modifiedMs:Number(st.mtimeMs),createdMs:Number(st.birthtimeMs),links:Number(st.nlink)});
            } else { scan.totals.other++; data.type='other'; }
          } catch { scan.totals.errors++; data.type='inaccessible'; }
          if (scan.mode==='entries') entries.push(data);
        }
        scan.done=!scan.frames.length;
        scan.touched=Date.now();
        const incomplete=scan.totals.errors+scan.totals.skippedMounts+scan.totals.depthLimit;
        return result({scanId:scan.id,rootId:scan.root.id,done:scan.done,complete:scan.done&&incomplete===0,processed,totals:safeCounts(scan.totals),...(scan.mode==='entries'?{entries}:{})});
      }
      if (action==='scan-close' && args.argv.length===2 && this.scan?.id===param) {
        await this.close(); return result({closed:true});
      }
      if (action==='tasks' && args.argv.length===1) return result({tasks:this.tasks.map(t=>({id:t.id,timeoutMs:t.timeout_ms}))});
      if (action==='task-run' && args.argv.length===2) {
        const task=this.tasks.find(t=>t.id===param);
        if (!task) return invalid(id);
        // The local administrator supplied the entire invocation. Never pass remote arguments
        // or the captured process output through. A locally approved program itself is trusted.
        if (!samePath(await realpath(task.program),task.program)||!samePath(await realpath(task.cwd),task.cwd)) return invalid(id);
        const start=performance.now();
        const response=await invoke('run_command',{program:task.program,argv:[...task.argv],cwd:task.cwd,timeout_ms:task.timeout_ms,maxOutputChars:1000}) as ToolResult;
        const data=response?.structuredContent;
        const exitCode=typeof data?.exitCode==='number' ? data.exitCode : null;
        const success=exitCode===0&&!response.isError&&!data?.timedOut&&!data?.cancelled&&data?.completionUnconfirmed!==true&&data?.commandExecuted!==false;
        return result({taskId:task.id,exitCode,timedOut:data?.timedOut===true,cancelled:data?.cancelled===true,completionUnconfirmed:data?.completionUnconfirmed===true,durationMs:Math.round(performance.now()-start),outputWithheld:true,success},!success);
      }
      return invalid(id);
    } catch {
      // OS errors can contain real paths or process arguments; do not serialize them.
      return error(signal?.aborted?'CANCELLED':'MAINTENANCE_FAILED','Protected maintenance action did not complete.',id);
    } finally { this.busy=false; }
  }
}
