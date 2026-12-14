import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { AgentError, failure, result } from './errors.js';
import type { ToolResult } from 'brc-shared';

export type LocalApproval = (message: string, challenge: string, signal: AbortSignal) => Promise<boolean>;
type Invoke = (name: string, args: Record<string, unknown>) => Promise<unknown>;
const plain = (value: unknown) => JSON.stringify(value).replace(/[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, c => '\\u'+c.charCodeAt(0).toString(16).padStart(4,'0'));
const reject = (code: string, message: string) => failure(new AgentError(code,message));

/** One local human confirmation for one exact invocation. No remotely supplied approval tokens.
 * This is discretionary authorization, not an OS sandbox. The approved program has the
 * agent account's privileges; users must review possible side effects and external transfers.
 */
export class ApprovedCommand {
  constructor(private readonly approve: LocalApproval, private readonly reviewOutput?: LocalApproval, private readonly sanitize?: (text:string)=>Promise<string>) {}
  async call(raw: Record<string,unknown>, invoke: Invoke, signal: AbortSignal): Promise<ToolResult> {
    const allowed = ['action','command','program','argv','cwd','shell','timeout_ms','maxOutputChars'];
    if (Object.keys(raw).some(k=>!allowed.includes(k)) || (raw.action!==undefined && raw.action!=='run') ||
        typeof raw.cwd!=='string' || !path.isAbsolute(raw.cwd) || raw.cwd.length>4096 ||
        typeof raw.timeout_ms==='number' && (!Number.isSafeInteger(raw.timeout_ms)||raw.timeout_ms<1000||raw.timeout_ms>110000) ||
        raw.timeout_ms!==undefined && typeof raw.timeout_ms!=='number') {
      return reject('INVALID_ARGUMENT','Specify one command, an absolute working directory and an optional time limit (1–110 seconds).');
    }
    const direct=typeof raw.program==='string' && raw.program.length>0;
    const shell=typeof raw.command==='string' && raw.command.length>0;
    if (direct===shell || (direct && (raw.command!==undefined||raw.shell!==undefined)) ||
        (shell && (raw.program!==undefined||raw.argv!==undefined)) ||
        (raw.argv!==undefined && (!Array.isArray(raw.argv)||raw.argv.length>100||!raw.argv.every(a=>typeof a==='string'&&!a.includes('\0')))) ||
        (raw.shell!==undefined && typeof raw.shell!=='string')) {
      return reject('INVALID_ARGUMENT','Choose direct executable or shell command, not both. Sessions and jobs are unavailable in protected mode.');
    }
    const args: Record<string,unknown>={cwd:raw.cwd,timeout_ms:raw.timeout_ms??60000,maxOutputChars:8000};
    if(direct){args.program=raw.program;args.argv=Array.isArray(raw.argv)?[...raw.argv]:[];}
    else {args.command=raw.command; if(raw.shell!==undefined)args.shell=raw.shell;}
    const description=plain(args);
    if(description.length>16000||description.includes('\\u0000'))return reject('INVALID_ARGUMENT','Command is too long or contains an invalid character.');
    try {
      signal.throwIfAborted();
      const challenge=randomBytes(5).toString('hex');
      if(!await this.approve('관리 작업 승인 / Approve one command\n'+description+'\n이 명령은 현재 계정 권한으로 실행되며 파일 변경·외부 전송 등이 가능할 수 있습니다. 정확한 명령과 영향을 확인하세요.',challenge,signal)) {
        return reject('LOCAL_APPROVAL_REQUIRED','The device user did not approve this exact command.');
      }
      signal.throwIfAborted();
      const output=await invoke('run_command',args) as ToolResult;
      const data=output?.structuredContent;
      const exitCode=typeof data?.exitCode==='number'?data.exitCode:null;
      const summary={exitCode,outputTruncated:data?.outputTruncated===true,timedOut:data?.timedOut===true,cancelled:data?.cancelled===true,completionUnconfirmed:data?.completionUnconfirmed===true,success:exitCode===0&&!output?.isError&&data?.commandExecuted!==false&&!data?.timedOut&&!data?.cancelled&&!data?.completionUnconfirmed};
      // Release only the exact bounded stdout/stderr explicitly reviewed locally.
      const reviewed = typeof data?.stdout==='string' || typeof data?.stderr==='string'
        ? {stdout:typeof data?.stdout==='string'?data.stdout:'',stderr:typeof data?.stderr==='string'?data.stderr:''}
        : {text: (output?.content ?? []).filter(item=>item.type==='text').map(item=>item.text).join('\n')};
      if (this.sanitize) {
        try { for (const key of Object.keys(reviewed) as (keyof typeof reviewed)[]) {
          const value = reviewed[key]; if(typeof value==='string') Object.assign(reviewed,{[key]:await this.sanitize(value)});
        } } catch { return result({...summary,outputWithheld:true,privacyAnalysisFailed:true},!summary.success); }
      }
      const preview=plain(reviewed);
      if(this.reviewOutput&&preview.length<=24000&&Object.values(reviewed).some(Boolean)&&!signal.aborted) {
        try {
          if(await this.reviewOutput('출력 공유 승인 / Review exact output before sharing\n'+preview,randomBytes(5).toString('hex'),signal)&&!signal.aborted)
            return result({...summary,outputWithheld:false,...reviewed},!summary.success);
        } catch { /* Withhold output on cancellation or failed review. */ }
      }
      return result({...summary,outputWithheld:true},!summary.success);
    } catch {
      return reject(signal.aborted?'CANCELLED':'APPROVED_COMMAND_FAILED','Command was not confirmed complete; do not retry without checking locally.');
    }
  }
}
