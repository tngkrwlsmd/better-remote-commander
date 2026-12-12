/**
 * Admin pages for plugins: per-device plugin lists (in /admin), pending AI install requests,
 * the MCP Registry marketplace and the install form. Server-rendered, no JS needed.
 * Every value that came from an agent, the registry or an AI client is passed through esc().
 */
import type { PluginStatusSummary } from 'brc-shared';
import type { RegistryEntry, RegistryInput } from '../plugins/registry.js';
import type { PluginRequestRow } from '../store/sqlite.js';
import { layout, esc } from './html.js';

export interface PluginDeviceView {
  device_id: string;
  name: string;
  online: boolean;
  /** Agent supports plugin admin (sent a `plugins` report on this connection). */
  supported: boolean;
  plugins: PluginStatusSummary[];
  /** True when the list is the last-known copy from sqlite (device offline). */
  stale: boolean;
  updatedAt?: number;
}

export interface TargetDevice { device_id: string; name: string; online: boolean; supported: boolean }

const ago = (t: number | null | undefined) => {
  if (!t) return '기록 없음';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  return s < 60 ? `${s}초 전` : s < 3600 ? `${Math.round(s / 60)}분 전` : s < 86_400 ? `${Math.round(s / 3600)}시간 전` : `${Math.round(s / 86_400)}일 전`;
};

const statusLabel=(status:string)=>({installed:'설치됨',failed:'실패',unsupported:'지원하지 않음',disabled:'비활성화',pending:'대기 중',approved:'승인됨',rejected:'거부됨',installing:'설치 중',ready:'준비됨',missing:'미설치',configured:'설정됨',error:'오류'} as Record<string,string>)[status]??status;
const typeLabel=(type:string)=>({binary:'실행 파일',npm:'npm',pypi:'PyPI',command:'명령줄',remote:'원격 서버',stdio:'표준 입출력'} as Record<string,string>)[type]??type;
const csrfField = (csrf: string) => `<input type="hidden" name="csrf" value="${esc(csrf)}">`;

/** Only http(s) links from untrusted data (no javascript: etc.). */
const safeLink = (url: string | undefined, label: string) => {
  if (!url) return '';
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
  } catch { return ''; }
  return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer nofollow">${esc(label)}</a>`;
};

function statusPill(p: PluginStatusSummary): string {
  const cls = p.status === 'installed' ? 'ok' : p.status === 'failed' || p.status === 'unsupported' ? 'err' : 'muted';
  return `<span class="pill ${cls}">${esc(statusLabel(p.status))}</span>${p.enabled ? '' : ' <span class="pill muted">비활성화</span>'}`;
}

export function flashBanner(msg?: string, ok = true): string {
  return msg ? `<div class="panel" role="status"><p class="${ok ? 'ok' : 'err'}" style="margin:0">${esc(msg)}</p></div>` : '';
}

function envForm(d: PluginDeviceView, p: PluginStatusSummary, csrf: string): string {
  const keys = p.envKeys.map((k) => `<div class="kv"><label>${esc(k)}</label><input type="password" aria-label="${esc(k)}" name="set_${esc(k)}" autocomplete="off" placeholder="변경하지 않음">
<label class="inline"><input type="checkbox" name="unset_${esc(k)}" value="1"> 삭제</label></div>`).join('');
  return `<details><summary>환경 변수 (${p.envKeys.length})</summary>
<form method="post" action="/admin/plugins/env">${csrfField(csrf)}<input type="hidden" name="device_id" value="${esc(d.device_id)}"><input type="hidden" name="plugin_id" value="${esc(p.id)}">
<p class="muted">값은 해당 기기에 직접 전달되며 릴레이에 저장되지 않습니다. 기존 값을 유지하려면 비워 두세요.</p>
${keys}${extraEnvRows(2)}<div class="actions"><button class="secondary" type="submit">환경 변수 저장</button></div></form></details>`;
}

function pluginRow(d: PluginDeviceView, p: PluginStatusSummary, csrf: string): string {
  const canAct = d.online && d.supported;
  const problem = p.userAction ? `<p class="err">사용자 확인 필요: ${esc(p.userAction)}</p>` : p.error ? `<p class="err">${esc(p.error)}</p>` : '';
  // confirm() text is static: never interpolate agent-supplied data into inline JS.
  const act = (action: string, label: string, cls = 'secondary', confirm = false) =>
    `<button class="${cls}" name="action" value="${action}"${canAct ? '' : ' disabled'}${confirm ? ` onclick="return confirm('이 기기에서 플러그인을 삭제하시겠습니까?')"` : ''}>${label}</button>`;
  const binary = p.type === 'binary';
  return `<div class="plugin" data-plugin="${esc(p.id)}"><div class="device-top"><div><strong>${esc(p.name)}</strong> <code>${esc(p.id)}</code>
<p>${esc(typeLabel(p.type))}${p.package ? ` · <code>${esc(p.package)}</code>` : ''}${p.registryName ? ` · 레지스트리 <code>${esc(p.registryName)}</code>` : ''}${p.toolCount !== undefined ? ` · 도구 ${p.toolCount}개` : ''}${p.origin ? ` · ${esc(p.origin)}` : ''}</p></div><div>${statusPill(p)}</div></div>
${problem}<form method="post" action="/admin/plugins/action">${csrfField(csrf)}<input type="hidden" name="device_id" value="${esc(d.device_id)}"><input type="hidden" name="plugin_id" value="${esc(p.id)}">
<div class="actions">${p.enabled ? act('disable', '비활성화') : act('enable', '활성화')}${binary ? '' : act('refresh', '도구 새로고침')}${act('remove', '삭제', 'secondary danger', true)}</div></form>
${binary || !canAct ? '' : envForm(d, p, csrf)}</div>`;
}

/** "Plugins" section of /admin. */
export function pluginsSection(devices: PluginDeviceView[], csrf: string): string {
  const blocks = devices.map((d) => {
    const head = `<div class="section-head"><div><h2>${esc(d.name)}</h2><p>${d.online ? (d.supported ? `플러그인 ${d.plugins.length}개` : '에이전트가 플러그인 정보를 제공하지 않습니다. (brc-agent 업데이트 필요)') : `오프라인${d.updatedAt ? ` · 마지막 확인 ${ago(d.updatedAt)}` : ''}`}</p></div>
${d.online && d.supported ? `<a class="btn secondary" href="/admin/marketplace?device=${encodeURIComponent(d.device_id)}">플러그인 추가</a>` : ''}</div>`;
    const list = d.plugins.length ? d.plugins.map((p) => pluginRow(d, p, csrf)).join('') : '<p class="muted">플러그인이 없습니다.</p>';
    return `<div class="panel" id="plugins-${esc(d.device_id)}" style="margin-bottom:12px">${head}${list}</div>`;
  }).join('');
  return `<div class="section" id="plugins"><div class="section-head"><div><h2>플러그인</h2><p>등록된 기기의 플러그인을 관리합니다.</p></div><a class="btn primary" href="/admin/marketplace">마켓</a></div>
${blocks || '<div class="panel"><p>등록된 기기가 없습니다.</p></div>'}</div>`;
}

function requestWhat(r: PluginRequestRow): string {
  return r.registry_name ? `레지스트리 <code>${esc(r.registry_name)}</code>` : `사용자 지정 ${esc(r.custom_type ?? '?')} <code>${esc(r.custom_spec ?? '')}</code>`;
}

/** Pending AI requests (and the latest decided ones) for /admin. */
export function requestsSection(requests: PluginRequestRow[], deviceNames: Map<string, string>, csrf: string): string {
  if (!requests.length) return '';
  const rows = requests.map((r) => {
    const dev = r.device_id ? esc(deviceNames.get(r.device_id) ?? r.device_id) : '모든 기기';
    const actions = r.status === 'pending'
      ? `<div class="actions"><a class="btn primary" href="/admin/plugins/request?id=${encodeURIComponent(r.id)}">검토 및 승인</a>
<form method="post" action="/admin/plugins/request/reject" style="display:inline">${csrfField(csrf)}<input type="hidden" name="id" value="${esc(r.id)}"><button class="secondary danger">거부</button></form></div>`
      : `<p class="muted">${esc(statusLabel(r.status))} ${ago(r.decided_at)}${r.result ? ` · ${esc(r.result)}` : ''}</p>`;
    return `<div class="plugin" data-request="${esc(r.id)}" data-status="${esc(r.status)}"><p><strong>${requestWhat(r)}</strong> · 대상: ${dev}</p>
<p>요청자: <code>${esc(r.client ?? '?')}</code> ${ago(r.created_at)} · 사유: ${esc(r.reason)}</p>${actions}</div>`;
  }).join('');
  const n = requests.filter((r) => r.status === 'pending').length;
  return `<div class="section" id="plugin-requests"><div class="section-head"><div><h2>플러그인 요청</h2><p>승인 대기 ${n}건. AI 클라이언트는 요청만 할 수 있으며, 관리자 승인 전에는 설치되지 않습니다.</p></div></div><div class="panel">${rows}</div></div>`;
}

function deviceChoices(devices: TargetDevice[], selected: Set<string>): string {
  if (!devices.length) return '<p class="err">등록된 기기가 없습니다.</p>';
  return devices.map((d) => {
    const usable = d.online && d.supported;
    const why = !d.online ? ' (오프라인)' : !d.supported ? ' (에이전트 업데이트 필요)' : '';
    return `<label class="inline"><input type="checkbox" name="device_id" value="${esc(d.device_id)}"${usable ? '' : ' disabled'}${usable && (selected.has(d.device_id) || (selected.size === 0 && devices.filter((x) => x.online && x.supported).length === 1)) ? ' checked' : ''}> ${esc(d.name)}${why}</label>`;
  }).join('');
}

function extraEnvRows(n: number): string {
  let out = '';
  for (let i = 1; i <= n; i++) out += `<div class="kv"><input name="xenv_name_${i}" placeholder="NEW_VARIABLE" autocomplete="off" aria-label="변수 이름"><input type="password" name="xenv_value_${i}" placeholder="값" autocomplete="off" aria-label="변수 값"></div>`;
  return out;
}

const STYLE = `<style>.plugin{border-top:1px solid var(--line);padding:12px 0}.plugin:first-of-type{border-top:0}.kv{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:8px;align-items:center;margin:6px 0}.kv label{margin:0}label.inline{display:inline-flex;gap:6px;align-items:center;margin:4px 14px 4px 0;font-weight:500;color:inherit}label.inline input{width:auto}details{margin-top:8px}summary{cursor:pointer;color:var(--muted);font-size:12px}select{padding:9px 10px;border:1px solid var(--line);border-radius:10px;font:inherit;background:inherit;color:inherit}button[disabled]{opacity:.45;cursor:not-allowed;transform:none}.results{display:grid;gap:12px}.entry h3{margin:0;font-size:15px}.tags{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}@media(max-width:760px){.kv{grid-template-columns:1fr}}</style>`;
export const pluginStyles = STYLE;

export interface MarketplaceView {
  q: string;
  entries: RegistryEntry[];
  nextCursor?: string;
  error?: string;
  registrySource: string;
  devices: TargetDevice[];
  selectedDevice?: string;
  csrf: string;
}

export function marketplacePage(v: MarketplaceView): string {
  const dq = v.selectedDevice ? `&device=${encodeURIComponent(v.selectedDevice)}` : '';
  const results = v.entries.map((e) => {
    const install = e.option
      ? `<a class="btn primary" href="/admin/marketplace/install?name=${encodeURIComponent(e.name)}${dq}">설치…</a>`
      : `<span class="pill err">${esc(e.unsupported ?? '지원하지 않음')}</span>`;
    return `<div class="panel entry" data-name="${esc(e.name)}"><div class="device-top"><div><h3>${esc(e.title || e.name)}</h3>
<p><code>${esc(e.name)}</code> · 게시자 <code>${esc(e.namespace)}</code> · v${esc(e.version)}</p></div>${install}</div>
<p>${esc(e.description)}</p><div class="tags">${e.kinds.map((k) => `<span class="pill">${esc(k)}</span>`).join('')}${e.option ? `<span class="pill ok">${esc(e.option.label)}</span>` : ''}</div>
${e.requiredInputs.length ? `<p>필수 입력: ${e.requiredInputs.map((n) => `<code>${esc(n)}</code>`).join(' ')}</p>` : ''}
<p>${safeLink(e.repositoryUrl, '소스')} ${safeLink(e.websiteUrl, '웹사이트')}</p></div>`;
  }).join('');
  const more = v.nextCursor ? `<div class="row"><a class="btn secondary" href="/admin/marketplace?q=${encodeURIComponent(v.q)}&cursor=${encodeURIComponent(v.nextCursor)}${dq}">결과 더 보기</a></div>` : '';
  const selected = new Set(v.selectedDevice ? [v.selectedDevice] : []);
  return layout('Marketplace', `${STYLE}<div class="section-head"><div><h1>플러그인 마켓</h1><p>공식 MCP 레지스트리에서 서버를 검색하고 기기에 설치합니다. 외부 개발자가 게시한 서버이므로 설치 전 소스를 확인하세요.</p></div><a class="btn secondary" href="/admin">관리 화면으로</a></div>
<form method="get" action="/admin/marketplace" class="row" style="margin-top:0">${v.selectedDevice ? `<input type="hidden" name="device" value="${esc(v.selectedDevice)}">` : ''}<input name="q" aria-label="플러그인 검색" value="${esc(v.q)}" placeholder="서버 검색 (예: playwright, github, filesystem)" style="flex:1;min-width:200px" maxlength="100"><button class="primary" type="submit">검색</button></form>
<p class="muted" style="font-size:12px">출처: ${esc(v.registrySource)}</p>
${v.error ? `<p class="err">${esc(v.error)}</p>` : ''}
<div class="results section">${results || (v.q && !v.error ? '<p>검색 결과가 없습니다.</p>' : '')}</div>${more}
<div class="section panel" id="custom"><details><summary>사용자 지정 플러그인 (고급)</summary><p>레지스트리에 없는 플러그인을 설치합니다. npm: <code>package@1.2.3</code> · PyPI: <code>package==1.2.3</code> · 명령줄: <code>node C:\\tools\\server.mjs --flag</code> · 원격 서버: <code>https://host/mcp</code></p>
<form method="post" action="/admin/plugins/install">${csrfField(v.csrf)}<input type="hidden" name="source" value="custom">
<label>유형</label><select name="custom_type" aria-label="설치 유형"><option value="npm">npm 패키지</option><option value="pypi">PyPI 패키지</option><option value="command">명령줄</option><option value="remote">원격 서버 (HTTPS)</option></select>
<label>설치 대상</label><input name="custom_spec" aria-label="설치 대상" required maxlength="4096" autocomplete="off">
<div class="kv"><div><label>플러그인 ID (a-z, 0-9, -)</label><input name="plugin_id" aria-label="플러그인 ID" pattern="[a-z0-9][a-z0-9-]{0,62}" maxlength="64" placeholder="설치 대상에서 자동 생성"></div><div><label>표시 이름</label><input name="name" aria-label="표시 이름" maxlength="120"></div></div>
<label>환경 변수 (기기에만 전달)</label>${extraEnvRows(4)}
<label>기기</label>${deviceChoices(v.devices, selected)}
<div class="row"><button class="primary" type="submit">설치</button></div></form></details></div>`, 'wide');
}

function inputField(i: RegistryInput): string {
  const field = `in_${i.kind}_${i.name}`;
  const kindLabel = i.kind === 'env' ? '환경 변수' : i.kind === 'header' ? 'HTTP 헤더' : i.kind === 'var' ? 'URL 변수' : '인수';
  return `<label>${esc(i.name)} <span class="muted">(${kindLabel}${i.required ? ', 필수' : ''}${i.secret ? ', 비밀값' : ''})</span></label>
<input name="${esc(field)}" aria-label="${esc(i.name)}" ${i.secret ? 'type="password" autocomplete="off"' : 'autocomplete="off"'}${i.required && !i.default ? ' required' : ''}${i.default && !i.secret ? ` value="${esc(i.default)}"` : ''}${i.placeholder ? ` placeholder="${esc(i.placeholder)}"` : ''}>
${i.description ? `<p style="font-size:12px;margin-top:4px">${esc(i.description)}</p>` : ''}`;
}

export interface InstallView {
  csrf: string;
  devices: TargetDevice[];
  selectedDevice?: string;
  entry?: RegistryEntry;
  custom?: { type: string; spec: string; pluginId?: string };
  request?: PluginRequestRow;
  error?: string;
}

export function installPage(v: InstallView): string {
  const selected = new Set(v.selectedDevice ? [v.selectedDevice] : []);
  const req = v.request ? `<div class="panel"><p><strong>승인할 요청</strong> <code>${esc(v.request.id)}</code> · 요청자 <code>${esc(v.request.client ?? '?')}</code></p><p>요청 사유: ${esc(v.request.reason)}</p></div>
<input type="hidden" name="request_id" value="${esc(v.request.id)}">` : '';
  let body: string;
  if (v.entry) {
    const e = v.entry;
    const opt = e.option;
    body = `<h1>${esc(e.title || e.name)} 설치</h1><p><code>${esc(e.name)}</code> · 게시자 <code>${esc(e.namespace)}</code> · v${esc(e.version)}</p><p>${esc(e.description)}</p>
<p>${safeLink(e.repositoryUrl, '소스')} ${safeLink(e.websiteUrl, '웹사이트')}</p>
${opt ? `<form method="post" action="/admin/plugins/install">${csrfField(v.csrf)}${req}<input type="hidden" name="source" value="registry"><input type="hidden" name="registry_name" value="${esc(e.name)}">
<p>설치 유형 <span class="pill ok">${esc(opt.label)}</span></p>
<div class="kv"><div><label>플러그인 ID (a-z, 0-9, -)</label><input name="plugin_id" aria-label="플러그인 ID" value="${esc(v.request?.plugin_id ?? e.suggestedId)}" pattern="[a-z0-9][a-z0-9-]{0,62}" maxlength="64" required></div><div><label>표시 이름</label><input name="name" aria-label="표시 이름" value="${esc(e.title ?? '')}" maxlength="120"></div></div>
${opt.inputs.map(inputField).join('')}
<details><summary>추가 환경 변수</summary>${extraEnvRows(3)}</details>
<label>기기</label>${deviceChoices(v.devices, selected)}
<p class="muted">비밀값은 선택한 기기에만 전달되며 릴레이에 저장되지 않습니다.</p>
<div class="row"><button class="primary" type="submit">${v.request ? '승인 및 설치' : '설치'}</button><a class="btn secondary" href="${v.request ? '/admin#plugin-requests' : '/admin/marketplace'}">취소</a></div></form>`
      : `<p class="err">BRC로 설치할 수 없습니다: ${esc(e.unsupported ?? '지원하지 않음')}</p>`}`;
  } else if (v.custom) {
    const c = v.custom;
    body = `<h1>사용자 지정 플러그인 설치</h1><form method="post" action="/admin/plugins/install">${csrfField(v.csrf)}${req}<input type="hidden" name="source" value="custom">
<label>유형</label><select name="custom_type" aria-label="설치 유형">${['npm', 'pypi', 'command', 'remote'].map((t) => `<option value="${t}"${t === c.type ? ' selected' : ''}>${esc(typeLabel(t))}</option>`).join('')}</select>
<label>설치 대상</label><input name="custom_spec" aria-label="설치 대상" value="${esc(c.spec)}" required maxlength="4096" autocomplete="off">
<div class="kv"><div><label>플러그인 ID</label><input name="plugin_id" aria-label="플러그인 ID" value="${esc(c.pluginId ?? '')}" pattern="[a-z0-9][a-z0-9-]{0,62}" maxlength="64" placeholder="설치 대상에서 자동 생성"></div><div><label>표시 이름</label><input name="name" aria-label="표시 이름" maxlength="120"></div></div>
<label>환경 변수 (기기에만 전달)</label>${extraEnvRows(4)}
<label>기기</label>${deviceChoices(v.devices, selected)}
<div class="row"><button class="primary" type="submit">${v.request ? '승인 및 설치' : '설치'}</button><a class="btn secondary" href="/admin">취소</a></div></form>`;
  } else {
    body = '<h1>플러그인 설치</h1>';
  }
  return layout('Install plugin', `${STYLE}${v.error ? `<p class="err">${esc(v.error)}</p>` : ''}${body}`);
}

export interface InstallOutcomeView { device: string; ok: boolean; message: string }

export function installResultPage(title: string, outcomes: InstallOutcomeView[], error?: string): string {
  const rows = outcomes.map((o) => `<li><strong>${esc(o.device)}</strong>: <span class="${o.ok ? 'ok' : 'err'}">${esc(o.message)}</span></li>`).join('');
  return layout('Plugin install', `${STYLE}<h1>${esc(title)}</h1>${error ? `<p class="err">${esc(error)}</p>` : ''}${rows ? `<ul>${rows}</ul>` : ''}
<div class="row"><a class="btn primary" href="/admin#plugins">관리 화면으로</a><a class="btn secondary" href="/admin/marketplace">마켓</a></div>`);
}
