import { PRIVACY_MODEL_BYTES, canPrivacyAction, type PrivacyStatus, type PrivacyAction } from 'brc-shared';
import { esc } from './html.js';

export interface PrivacyDeviceView {
  id:string; name:string; platform:string|null; online:boolean; paused:boolean; status?:PrivacyStatus; stale:boolean; filePermissions?:boolean;
}
const labels:Record<PrivacyAction,string>={download:'모델 다운로드',remove:'모델 제거',enable:'기능 켜기',disable:'기능 끄기'};
const busyLabels:Record<PrivacyAction,string>={download:'다운로드 중',remove:'모델 제거 중',enable:'모델 확인 중',disable:'기능 끄는 중'};
export function privacyCards(devices:PrivacyDeviceView[],csrf:string):string {
  if(!devices.length)return '<div class="empty">등록된 기기가 없습니다.</div>';
  return devices.map(d=>{
    const s=d.status;
    const active=d.online&&!d.paused&&!d.stale&&!!s;
    const actions:PrivacyAction[]=s?(s.installed? [s.enabled?'disable':'enable','remove'] : s.enabled?['disable','remove']:s.error?['download','remove']:['download']):['download'];
    const button=(action:PrivacyAction)=>`<form method="post" action="/brc/privacy/action"${action==='remove'?' data-confirm="모델을 제거하면 개인정보보호 기능도 꺼집니다. 제거하시겠습니까?"':''}><input type="hidden" name="csrf" value="${esc(csrf)}"><input type="hidden" name="device_id" value="${esc(d.id)}"><button class="secondary${action==='remove'?' danger':''}" name="action" value="${action}"${active&&s&&canPrivacyAction(s,action)?'':' disabled'}>${labels[action]}</button></form>`;
    const modelState=!s?'확인되지 않음':s.busy?busyLabels[s.busy]:s.error?'오류':s.installed?'설치됨':'미설치';
    const protection=!s?'확인되지 않음':s.enabled?(s.error?'켜짐 · 보호 결과 반환 제한':'켜짐'):'꺼짐';
    return `<div class="device"><div class="device-top"><div><strong>${esc(d.name)}</strong><p>${esc(d.platform??'')}</p></div><span class="pill ${d.online&&!d.paused?'ok':'err'}">${d.paused?'일시 중지':d.online?'온라인':'오프라인'}</span></div>
<p>개인정보보호: <strong class="${s?.enabled&&!s.error?'ok':''}">${protection}</strong></p><p>모델: <strong>${modelState}</strong>${s?.installed?' · '+(PRIVACY_MODEL_BYTES/1_000_000).toFixed(1)+' MB':''}</p>
${s?.busy==='download'?'<progress max="100" value="'+s.progress+'" style="width:100%"></progress><p>'+s.progress+'%</p>':''}
${d.stale&&s?'<p class="muted">마지막 확인 상태</p>':''}${d.online&&!s?'<p class="muted">개인정보보호를 지원하는 에이전트로 업데이트하세요.</p>':''}
<div class="actions">${actions.map(button).join('')}${(['folder','file'] as const).map(k=>'<form method="get" action="/brc/file-permissions"><input type="hidden" name="device_id" value="'+esc(d.id)+'"><input type="hidden" name="kind" value="'+k+'"><button class="secondary"'+(d.online&&!d.paused&&d.filePermissions?'':' disabled')+'>'+(k==='folder'?'폴더':'파일')+' 권한 관리</button></form>').join('')}</div></div>`;
  }).join('');
}
export function privacySection(devices:PrivacyDeviceView[],csrf:string):string {
  return '<div class="section" id="privacy"><div class="section-head"><div><h2>개인정보보호</h2></div></div><p><strong>Newmean PII Large Q4</strong> — 이름, 전화번호, 이메일, 주소, 개인 식별번호, 금융정보 및 인증정보를 탐지하는 다국어 모델입니다. 기기에서 로컬로 실행되며 외부 AI 서비스에 개인정보를 전송하지 않습니다.</p><p class="muted">Apache 2.0 · 21.5 MB · <a href="https://huggingface.co/newmean-ai/pii-large" target="_blank" rel="noopener noreferrer">모델 정보 ↗</a></p><p class="muted">탐지된 개인정보를 가리며 안전하게 처리할 수 없는 결과는 반환하지 않습니다. 모든 개인정보 탐지를 보장하지 않으며, 명령이나 프로그램의 자체 외부 통신을 제한하지는 않습니다.</p><div class="device-grid" data-privacy-cards>'+privacyCards(devices,csrf)+'</div></div>';
}
