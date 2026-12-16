import {esc,layout} from './html.js';
import {formatKst} from './time.js';
import type {OperationObserver} from '../mcp/operation-risk.js';
const labels:Record<string,string>={command_review:'명령 실행',credential_path:'인증 관련 경로',system_path:'중요 경로',analysis_incomplete:'분석 범위 초과',unknown_tool:'미분류 도구',privileged_command:'권한 상승 관련',deletion:'삭제 관련',disk_change:'디스크 변경 관련',service_change:'서비스 변경 관련',network_review:'네트워크 설정 관련',access_change:'접근 권한 변경 관련',package_removal:'패키지 제거 관련',network_transfer_review:'외부 통신 관련',dynamic_execution:'동적 실행 관련',critical_deletion_review:'중요 경로 삭제 관련',job_change:'작업 취소',job_start:'작업 등록',indirect_change:'간접 변경'};
export function operationRiskPage(observer:OperationObserver):string {
  let body='<h1>작업 위험 감시</h1><p><a href="/auth/security">보안 관리</a></p><div class="card"><p><strong>관찰 모드 · 실행 제한 없음</strong></p><p>정책 버전 1 · 최대 7일, 10,000건 보존. 명령 원문, 파일 내용, 실행 결과는 추가 저장하지 않습니다.</p><p>요청의 추정 위험도입니다. 실제 OS 행위나 피해를 입증하지 않으며, L4~L5는 모의 차단 후보입니다.</p>';
  body+='<p>수집 초기화: '+(observer.initialized?'정상':'실패')+' · 현재 프로세스 수집 오류: '+esc(observer.errors)+'</p></div>';
  try{
    body+='<div class="card"><h2>최근 7일 위험도별 건수</h2><p>'+esc(observer.counts().map(r=>'L'+r.level+': '+r.n+'건').join(' / ')||'기록 없음')+'</p></div>';
    const rows=observer.recent().map(r=>'<tr><td>'+esc(formatKst(Number(r.ts)))+'</td><td>'+esc(r.device)+'</td><td>'+esc(r.tool)+'</td><td>L'+esc(r.level)+'</td><td>'+esc((JSON.parse(String(r.reasons)) as string[]).map(v=>labels[v]??'미분류').join(', '))+'</td><td>'+esc(r.level as number>=4?'모의 차단 후보':'기록')+'</td><td>'+esc(r.outcome===1?'도구 성공':r.outcome===0?'도구 오류':'결과 미확인')+'</td></tr>').join('');
    body+='<div class="card"><h2>최근 100건</h2><div class="table-wrap"><table><thead><tr><th>시간 (KST)</th><th>기기</th><th>도구</th><th>위험도</th><th>감지 분류</th><th>모의 판정</th><th>응답</th></tr></thead><tbody>'+(rows||'<tr><td colspan="7">기록 없음</td></tr>')+'</tbody></table></div></div>';
  }catch{body+='<p>감시 기록을 읽을 수 없습니다. 원격 관리 권한은 변경되지 않습니다.</p>';}
  return layout('작업 위험 감시',body,'wide','ko');
}
