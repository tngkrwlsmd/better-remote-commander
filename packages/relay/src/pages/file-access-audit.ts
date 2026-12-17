import {constants,openSync,closeSync,fstatSync,readSync} from 'node:fs';
import {esc} from './html.js';
import {formatKst} from './time.js';
type Event={generation:string;ino:string;dev:number;rights:number;verdict:number;level:number};
export type FileAuditSnapshot={schema:1|2;mode:'fixture';time:number;counts:number[];received:number;lost:number;unaccounted?:number;records:Event[]};
const count=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
const uint64=(v:unknown):v is string=>typeof v==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(v)&&BigInt(v)<=18446744073709551615n;
export function parseFileAudit(a:unknown,now:number):FileAuditSnapshot|null{
 if(!a||typeof a!=='object')return null;
 const x=a as Record<string,unknown>;
 if((x.schema!==1&&x.schema!==2)||x.mode!=='fixture'||!count(x.time)||x.time>now||!Array.isArray(x.counts)||x.counts.length!==5||!x.counts.every(count)||!count(x.received)||!count(x.lost)||!Array.isArray(x.records)||x.records.length!==Math.min(100,x.received))return null;
 const denies=x.counts[2]+x.counts[3]+x.counts[4];
 const missing=x.schema===2?x.unaccounted:0;
 if(!count(missing)||!Number.isSafeInteger(denies)||!Number.isSafeInteger(x.received+x.lost+missing)||denies!==x.received+x.lost+missing)return null;
 const records:Event[]=[];
 for(const r of x.records){
  if(!r||typeof r!=='object'||!uint64(r.generation)||r.generation==='0'||!uint64(r.ino)||!count(r.dev)||r.dev>0xffffffff||!count(r.rights)||r.rights>15||![1,2,3].includes(r.verdict)||r.level!==(r.verdict===1?4:r.verdict===2?3:5))return null;
  records.push({generation:r.generation,ino:r.ino,dev:r.dev,rights:r.rights,verdict:r.verdict,level:r.level});
 }
 return {schema:x.schema,mode:'fixture',time:x.time,counts:[...x.counts],received:x.received,lost:x.lost,...(x.schema===2?{unaccounted:missing}:{}),records};
}
export function readFileAudit(path='/data/file-access-audit/status.json',now=Math.floor(Date.now()/1000)):FileAuditSnapshot|null{
 let fd:number|undefined;
 try{
  fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const st=fstatSync(fd);
  if(!st.isFile()||st.size>32768)return null;
  const b=Buffer.alloc(32769);let n=0;
  while(n<b.length){const size=readSync(fd,b,n,b.length-n,n);if(!size)break;n+=size;}
  if(n>32768)return null;
  return parseFileAudit(JSON.parse(b.subarray(0,n).toString('utf8')),now);
 }catch{return null;}finally{if(fd!==undefined)closeSync(fd);}
}
const descriptions=['읽기 접근 허용','쓰기·생성·삭제 접근 허용','대상 또는 적용 범위 확인 불가','설정된 접근 권한 위반','보호된 상위 경로 변경 위반'];
const rights=(bits:number)=>[[1,'읽기'],[2,'쓰기'],[4,'생성'],[8,'삭제']].filter(([v])=>bits&Number(v)).map(([,label])=>label).join('·')||'확인 불가';
export function fileAuditPanel(a=readFileAudit(),now=Math.floor(Date.now()/1000)):string{
 let h='<section class="panel"><h2>실제 파일 접근 정책 판정</h2>';
 if(!a)return h+'<p>수집본 없음 · 보호 엔진 활성 여부를 확인할 수 없습니다.</p></section>';
 h+='<p><strong>격리 시험 수집본 · 운영 보호 미확인</strong> · '+esc(formatKst(a.time*1000))+' (KST)'+(now-a.time>180?' · 오래된 기록':'')+'</p><div class="grid">'+descriptions.map((desc,i)=>'<div class="panel risk-grade risk-'+(i+1)+'"><strong>L'+(i+1)+' · '+desc+'</strong><p class="risk-count">'+esc(a.counts[i])+'건</p></div>').join('')+'</div>';
 h+='<p>거부 상세 수집 '+esc(a.received)+'건 · 커널 버퍼 누락 '+esc(a.lost)+'건'+(a.schema===2?' · 수집 이력 미확인 '+esc(a.unaccounted)+'건':'')+' · 최근 표시 '+esc(a.records.length)+'건</p><p>커널 검사 단위의 정책 판정입니다. 파일 작업의 최종 성공 여부가 아니며, 실제 경로·내용·명령어를 저장하지 않습니다.</p>';
 const rows=[...a.records].reverse().map(r=>'<tr><td>L'+esc(r.level)+'</td><td>'+esc(r.generation)+'</td><td>'+esc(r.dev)+'</td><td>'+esc(r.ino==='0'?'미확인':r.ino)+'</td><td>'+esc(rights(r.rights))+'</td><td>'+esc(r.verdict===2?'확인 불가로 거부':'정책 거부')+'</td></tr>').join('');
 return h+'<div class="table-wrap"><table><thead><tr><th>등급</th><th>정책 세대</th><th>장치 ID</th><th>파일 ID</th><th>접근</th><th>판정</th></tr></thead><tbody>'+(rows||'<tr><td colspan="6">기록 없음</td></tr>')+'</tbody></table></div></section>';
}
