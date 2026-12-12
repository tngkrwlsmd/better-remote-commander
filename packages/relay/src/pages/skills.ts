import { layout, esc, uiMessage } from './html.js';
import { fileNames, skillFile, type SkillRow, type SkillRequest } from '../features/skills.js';

/** Every dynamic value goes through esc(). POST forms get their CSRF field from app.ts (withCsrfFields). */
export function skillsPage(v: { skills: SkillRow[]; requests: SkillRequest[]; prefill: string; error?: string; notice?: string }): string {
  const head = `<div class="section-head"><div><h1>스킬 라이브러리</h1><p>AI 클라이언트에 제공할 승인된 SKILL.md 지침입니다. 스킬은 텍스트이며 자동 실행이나 설치가 이루어지지 않습니다. 관리자만 승인할 수 있습니다.</p></div><a class="btn secondary" href="/admin">돌아가기</a></div>`;
  const message = v.error ? `<div class="panel err" role="alert">${esc(uiMessage(v.error))}</div>` : v.notice ? `<div class="panel" role="status">${esc(v.notice)}</div>` : '';
  const cards = v.skills.map((s) => `<div class="device"><div class="device-top"><div><h2>${esc(s.name)}</h2><p>${esc(s.description)}</p></div><span class="pill ok">승인됨</span></div>
<p><code>${esc(s.id)}</code> - ${fileNames(s).length}개 파일${s.source ? ' - ' + esc(s.source) : ''}</p>
<details><summary>SKILL.md 보기</summary><pre style="white-space:pre-wrap;word-break:break-word;max-height:340px">${esc(skillFile(s))}</pre></details>
<form method="post" action="/admin/skills/delete"><input type="hidden" name="id" value="${esc(s.id)}"><div class="actions"><button class="secondary danger" onclick="return confirm('이 스킬을 삭제하시겠습니까?')">삭제</button></div></form></div>`).join('');
  const pending = v.requests.map((r) => `<div class="device"><div class="device-top"><div><strong><code>${esc(r.skill_id)}</code></strong><p>요청자: ${esc(r.client)} - ${esc(new Intl.DateTimeFormat('ko-KR',{timeZone:'Asia/Seoul',dateStyle:'medium',timeStyle:'medium'}).format(r.created_at)+' (KST)')}</p><p>${esc(r.reason)}</p></div><span class="pill">검토 필요</span></div>
<div class="actions"><a class="btn secondary" href="/admin/skills?id=${encodeURIComponent(r.skill_id)}#import">검토 및 가져오기</a>
<form method="post" action="/admin/skills/reject"><input type="hidden" name="id" value="${esc(r.id)}"><button class="secondary danger">거절</button></form></div></div>`).join('');
  const manual = `<div class="section" id="import"><div class="section-head"><div><h2>검토한 스킬 가져오기</h2><p>신뢰할 수 있는 출처의 SKILL.md를 붙여넣으세요. 텍스트만 저장됩니다.</p></div></div>
<div class="panel"><form method="post" action="/admin/skills/import">
<label for="sk-id">스킬 ID</label><input id="sk-id" name="id" value="${esc(v.prefill)}" placeholder="owner/repository/skill-name" maxlength="160" required>
<label for="sk-name">표시 이름</label><input id="sk-name" name="name" maxlength="100" required>
<label for="sk-src">출처 URL 또는 저작자</label><input id="sk-src" name="source" maxlength="400">
<label for="sk-desc">간단한 설명</label><input id="sk-desc" name="description" maxlength="600">
<label for="sk-md">SKILL.md 내용</label><textarea id="sk-md" name="markdown" required maxlength="60000" rows="12"></textarea>
<label><input type="checkbox" name="trust" value="yes" required> AI 클라이언트에 제공할 이 지침을 검토했고 승인합니다.</label>
<div class="row"><button class="primary">스킬 가져오기</button></div></form></div></div>`;
  return layout('Skills', head + message
    + `<div class="section"><div class="section-head"><div><h2>승인된 스킬</h2><p>연결된 MCP 클라이언트에서 사용 가능한 스킬 ${v.skills.length}개</p></div></div><div class="device-grid">${cards || '<div class="empty">승인된 스킬이 없습니다.</div>'}</div></div>`
    + (pending ? `<div class="section"><div class="section-head"><div><h2>검토 대기 요청</h2></div></div><div class="device-grid">${pending}</div></div>` : '')
    + manual, 'wide');
}
