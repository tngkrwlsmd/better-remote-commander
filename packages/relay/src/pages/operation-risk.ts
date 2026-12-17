import {fileAuditPanel} from './file-access-audit.js';
import {esc,layout} from './html.js';
import {formatKst} from './time.js';
import {constants,openSync,closeSync,fstatSync,readSync} from 'node:fs';
import type {OperationObserver} from '../mcp/operation-risk.js';
import {POLICY_VERSION} from '../mcp/operation-risk.js';
const labels:Record<string,string>={command_review:'명령 실행',credential_path:'인증 관련 경로',system_path:'중요 경로',analysis_incomplete:'분석 범위 초과',unknown_tool:'미분류 도구',privileged_command:'권한 상승 관련',deletion:'삭제 관련',disk_change:'디스크 변경 관련',service_change:'서비스 변경 관련',network_review:'네트워크 설정 관련',access_change:'접근 권한 변경 관련',package_removal:'패키지 제거 관련',network_transfer_review:'외부 통신 관련',dynamic_execution:'동적 실행 관련',critical_deletion_review:'중요 경로 삭제 관련',job_change:'작업 취소',job_start:'작업 등록',indirect_change:'간접 변경'};
const grades=[
 ['L0','일반','일반 조회 및 상태 확인. 별도 위험 기록 없음.'],
 ['L1','낮음','단순한 조회 명령이나 영향이 작은 작업.'],
 ['L2','보통','일반 명령 실행, 작업 등록 및 일반적인 변경.'],
 ['L3','주의','관리자 권한, 중요 경로 접근, 간접 실행 또는 분석 불확실.'],
 ['L4','높음','중요 서비스, 패키지, 인증 관련 변경 후보.'],
 ['L5','매우 높음','디스크 변경 또는 중요 경로 삭제 등 심각한 손상 가능성.'],
];
type Snapshot = {time:number;complete:boolean;sample_unavailable:number;sample_truncated:boolean;result_unconfirmed_over_30m:number;high_24h:number;kernel?:{time:number;complete:boolean;counts:Record<string,number>;started:number}};
const count=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
export function readObservation(path='/data/operation-observation/status.json',now=Math.floor(Date.now()/1000)):Snapshot|null{
 let fd:number|undefined;
 try{
  fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const s=fstatSync(fd);if(!s.isFile()||s.size>16384)return null;
  const b=Buffer.alloc(16385);const n=readSync(fd,b,0,b.length,0);if(n>16384)return null;
  const a=JSON.parse(b.subarray(0,n).toString('utf8'));
  if(!a||typeof a!=='object'||!count(a.time)||a.time>now||typeof a.complete!=='boolean')return null;
  if(a.complete&&(!count(a.sample_unavailable)||typeof a.sample_truncated!=='boolean'||!count(a.result_unconfirmed_over_30m)||!count(a.high_24h)))return null;
  return a as Snapshot;
 }catch{return null;}finally{if(fd!==undefined)closeSync(fd);}
}
function hostPanel(s:Snapshot|null,now:number){
 const state=!s?'확인 불가':now-s.time>180?'수집 지연':s.complete?'정상':'불완전';
 let h='<section class="panel"><h2>독립 호스트 감시</h2><p><strong>'+state+'</strong> · 마지막 수집: '+esc(s?formatKst(s.time*1000):'기록 없음')+' (KST)</p>';
 if(s?.complete)h+='<p>최근 24시간 높은 위험 후보 '+esc(s.high_24h)+'건 · 30분 이상 결과 미확인 '+esc(s.result_unconfirmed_over_30m)+'건 · 프로세스 표본 누락 '+esc(s.sample_unavailable)+'건'+(s.sample_truncated?' · 표본 상한 도달':'')+'</p>';
 const k=s?.kernel;
 const names:Record<string,string>={exec:'프로세스 실행',open:'파일 열기 시도',read:'읽기 호출',write:'쓰기 호출',unlink:'삭제 시도',rename:'이름 변경 시도'};
 if(k&&count(k.time)&&count(k.started)&&k.time>=k.started&&now>=k.time&&now-k.time<=105&&k.complete===true&&k.counts&&Object.keys(names).every(n=>count(k.counts[n]))){
  h+='<h3>커널 이벤트 집계</h3><p>수집 시작: '+esc(formatKst(k.started*1000))+' · 최근 수집: '+esc(formatKst(k.time*1000))+' (KST)</p><div class="grid">'+Object.entries(names).map(([n,l])=>'<div class="panel"><strong>'+l+'</strong><p>'+esc(k.counts[n])+'건</p></div>').join('')+'</div><p>에이전트 cgroup의 시스템 호출 시도 집계입니다. 파일 경로·내용이나 호출 성공 여부는 기록하지 않습니다. 읽기·쓰기는 소켓과 파이프도 포함합니다.</p>';
 }else h+='<p>커널 이벤트 집계: 확인 불가 또는 수집 지연</p>';
 return h+'</section>';
}
export function operationRiskPage(observer:OperationObserver,snapshot=readObservation()):string {
 let body='<div class="section-head"><h1>작업 위험 감시</h1><a class="btn secondary security-back" href="/auth/security">← 보안 관리로 돌아가기</a></div><section class="panel"><strong>관찰 모드 · 실행 제한 없음</strong><p>정책 버전 '+POLICY_VERSION+' · 최대 7일 / 10,000건 보존. 명령 원문, 파일 내용, 결과 본문은 추가 저장하지 않습니다.</p><p>추정 위험도이며, 실제 피해를 입증하지 않습니다. L4~L5는 모의 차단 후보입니다.</p><p>Relay 수집: '+(observer.initialized?'정상':'실패')+' · 수집 오류 '+esc(observer.errors)+'건</p></section>';
 body+=fileAuditPanel();
 try{
  const totals=new Map(observer.counts().map(r=>[Number(r.level),Number(r.n)]));
  body+='<section class="panel"><h2>위험도별 설명 및 최근 7일 기록</h2><div class="grid">'+grades.map(([level,title,description],i)=>'<div class="panel risk-grade risk-'+i+'"><strong>'+level+' · '+title+'</strong><p class="risk-count">'+(i===0?'미수집':esc(totals.get(i)??0)+'건')+'</p><p>'+description+'</p></div>').join('')+'</div><p>L1은 정책 버전 2부터 수집합니다. 이전 기록의 등급은 당시 정책을 따릅니다.</p></section>';
  const rows=observer.recent().map(r=>'<tr><td>'+esc(formatKst(Number(r.ts)))+'</td><td>'+esc(r.device)+'</td><td>'+esc(r.tool)+'</td><td><strong class="risk-'+esc(r.level)+'">L'+esc(r.level)+'</strong></td><td>'+esc((JSON.parse(String(r.reasons)) as string[]).map(v=>labels[v]??'미분류').join(', '))+'</td><td>'+esc(r.level as number>=4?'모의 차단 후보':'기록')+'</td><td>'+esc(r.outcome===1?'도구 성공':r.outcome===0?'도구 오류':'결과 미확인')+'</td></tr>').join('');
  body+=hostPanel(snapshot,Math.floor(Date.now()/1000))+'<section class="panel"><h2>최근 100건</h2><div class="table-wrap"><table><thead><tr><th>시간 (KST)</th><th>기기</th><th>도구</th><th>위험도</th><th>감지 분류</th><th>모의 판정</th><th>응답</th></tr></thead><tbody>'+(rows||'<tr><td colspan="7">기록 없음</td></tr>')+'</tbody></table></div></section>';
 }catch{body+='<p>감시 기록을 읽을 수 없습니다. 원격 관리 권한은 변경되지 않습니다.</p>';}
 return layout('작업 위험 감시',body,'wide','ko');
}
