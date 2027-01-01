/**
 * Privacy protection policy for tool results (pure, model-agnostic and unit-testable).
 *
 * - deterministic patterns (emails, phones, IDs, secrets) always run on every string.
 * - a local PII model (`modelRedact`) is applied through the caller; when it is supplied the
 *   result is masked fail-closed exactly as before.
 * - GUI results produced by the trusted GUI pipeline under Privacy Mode carry an in-process
 *   attestation (`gui.trusted`): their structural metadata (frameId/windowId/screenHash/...)
 *   is preserved, a verified pre-encoded redacted image block may pass, and standard UIA
 *   button/operator labels are not misread as person names.
 * - everything else (legacy/unredacted images, extra images, non-text blocks, unknown GUI
 *   results) is still withheld fail-closed as `incomplete`.
 */
import type { ToolResult } from 'brc-shared';

export type ModelRedact = (prepared: string) => Promise<string>;

// Only these known unsupported text inputs permit a local field replacement.
// Unexpected inference errors still reject the entire result.
export class UnprocessablePrivacyText extends Error {}

const credentialPatterns: [RegExp,string][] = [
  [/-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/g,'[SECRET]'],
  [/\b(?:brc_(?:dev|ak|link)_|sk-(?:proj-)?|gh[pousr]_|github_pat_)[A-Za-z0-9_-]{8,}\b/g,'[SECRET]'],
  [/\bBearer\s+[A-Za-z0-9._~+\/-]{8,}={0,2}/gi,'Bearer [SECRET]'],
  [/\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,'[EMAIL]'],
  [/(?<!\d)(?:\+82[ -]?(?:0)?|0)1[016789][ -]?\d{3,4}[ -]?\d{4}(?!\d)/g,'[PHONE]'],
  [/(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)/g,'[ID_NUMBER]'],
  // Payment card numbers (13-19 digits, usually grouped 4-4-4-4): leading 3-6 keeps epoch timestamps intact.
  [/(?<!\d)[3-6](?:\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,4}|\d{11,15})(?!\d)/g,'[FINANCIAL]'],
];
const technicalValue = /^(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const technicalFields=new Set(['sha256','expected_sha256','id','callId','jobId','revision','commit','hash']);
export function deterministic(text:string):string {
  for (const [pattern,replacement] of credentialPatterns) text=text.replace(pattern,replacement);
  return text.replace(/\b((?:[A-Za-z0-9]+[_-])*?(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|private[_-]?key|device[_-]?token|client[_-]?secret|authorization|token)["']?\s*[:=]\s*)("(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;}\]]+)/gi,(_all,prefix:string,value:string)=>prefix+((value[0]==='"'||value[0]==="'")?value[0]+'[SECRET]'+value[0]:'[SECRET]'));
}

// Standard UIA button/operator labels (Windows Calculator included) that the local PII model
// otherwise misreads as person names ("일치" -> [PERSON], "나누기" -> [PERSON], "±" -> [PERSON]).
// Only exact short UI action labels on `controlType: "button"` controls are exempt from the model;
// the deterministic email/phone/ID/secret patterns ALWAYS run first on every label.
export const UI_BUTTON_LABELS = new Set([
  '일치','나누기','더하기','빼기','곱','곱하기','지우기','공','소수점','백스페이스','초기화','삭제','결과',
  '확인','취소','닫기','최소화','최대화','복원','저장','열기','보내기','전송','검색','설정','메뉴','홈',
  '새로고침','뒤로','앞으로','위로','아래로','접기','펼치기','더보기','전체선택','복사','잘라내기','붙여넣기',
  '실행취소','다시실행','확대','축소','도움말','정보','공유','인쇄','편집','추가','제거','로그인','로그아웃',
  '가입','회원가입','예','아니요','좋아요','계산','변환','단위','기록','공학용','표준','프로그래머','날짜',
  '에너지','통화','부피','길이','무게','온도','시간','데이터','속도','넓이','각도','제곱','제곱근','루트',
  '역수','백분율','퍼센트','반올림','메모리','메모리 추가','메모리 지우기','메모리 불러오기','메모리 저장',
  '메모리 빼기','날짜 계산','통화 변환','이전','다음','적용','완료','재시도','중지','시작','일시정지','재생',
  '꺼내기','종료','나가기','돌아가기','새로 만들기','이름 바꾸기','속성','필터','정렬','새 창','새 탭',
  '표준 계산기','공학용 계산기','프로그래머 계산기','기본','기본 모드','낮은 우선 순위','높은 우선 순위',
  'equals','plus','minus','multiply','divide','clear','backspace','percent','square','square root',
  'memory','memory clear','memory recall','memory add','memory subtract','memory store',
  'standard','scientific','programmer','date calculation','convert','history','settings','search','menu',
  'back','forward','up','down','close','cancel','ok','save','open','send','copy','cut','paste','undo','redo',
  'help','info','share','print','edit','add','remove','login','logout','sign in','sign up','next','previous',
  'apply','done','retry','stop','start','pause','play','exit','minimize','maximize','restore','refresh',
  'c','ce','ac','mc','mr','m+','m-','ms','x²','x³','xʸ','1/x','√x','x!','2nd','pi','e','mod',
]);
const UI_SYMBOL_LABEL = /^[\p{P}\p{S}\p{N}\s]+$/u;

// Exact standard Windows/browser UI labels seen misread as person/financial names in live
// multi-app E2E runs (Explorer sidebar "갤러리", Notepad "굵게(Ctrl+B)", window buttons, column
// headers). Only exact matches on interactive control types are exempt from the person model;
// the deterministic email/phone/card/RRN/secret patterns ALWAYS run first, and labels carrying
// long digit sequences are never exempt.
export const UI_STANDARD_LABELS = new Set([
  '갤러리', '굵게', '굵게(ctrl+b)', '최소화', '최대화', '복원', '유형', '종류', '수정한 날짜', '이름', '크기',
]);
const UI_LABEL_EXEMPTION_CONTROL_TYPES = new Set([
  'button', 'menuitem', 'listitem', 'treeitem', 'tabitem', 'checkbox', 'radiobutton', 'splitbutton',
]);

// Long digit sequences (8+ digits, optionally separated) may be card/account numbers, so such a
// label is never treated as a benign UI symbol and goes through the PII model.
const LONG_DIGIT_SEQUENCE = /\d(?:[ -]?\d){7,}/;
export function isBenignButtonLabel(text: string, controlType = 'button'): boolean {
  const trimmed = text.trim();
  if (!trimmed || trimmed.length > 48) return false;
  if (LONG_DIGIT_SEQUENCE.test(trimmed)) return false;
  const ctl = controlType.trim().toLowerCase();
  const normalized = trimmed.replace(/\s+/g, ' ').toLowerCase();
  if (ctl === 'button' && UI_SYMBOL_LABEL.test(trimmed)) return true;
  if (!UI_LABEL_EXEMPTION_CONTROL_TYPES.has(ctl)) return false;
  if (UI_BUTTON_LABELS.has(normalized) || UI_STANDARD_LABELS.has(normalized)) return true;
  // Shortcut-suffixed standard labels such as "굵게(Ctrl+B)" or "최소화(S)".
  const base = normalized.replace(/\([^)]{1,24}\)$/, '').trim();
  return !!base && base !== normalized && (UI_STANDARD_LABELS.has(base) || UI_BUTTON_LABELS.has(base));
}

const secretKey = /^(?:.*[_-])?(?:password|passwd|passphrase|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|private[_-]?key|authorization|credential|cookie|device[_-]?token|token)(?:[_-].*)?$/i;
// GUI structural keys/types/coordinates are preserved as-is (never [SECRET]/[PERSON]); values are
// still checked against strict patterns so a PII-shaped value under such a key is masked.
const STRUCTURAL_KEYS=new Set('content text type error code message retryable recovery automaticRetry suggestion truncated count result results status success ok name path files file matches offset length size sha256 expected_sha256 nextRange column exitCode signal durationMs timedOut cancelled commandExecuted platform shell cwd cwdProvided raw outputTruncated completionUnconfirmed maxOutputCharsApplied executionMode commandFailed callId agentQueueMs stdout stderr output id action jobs job steps state progress startedAt finishedAt createdAt updatedAt start end line lineNumber lines tool description value key data frameId windowId screenHash coordSpace width height x y w h controlType errorCode sinceFrameId baseFrameId windowMatched isPassword imageMeta uiaControls controls included encodedBytes capturedAt delivery region screen cursor mode requestedMode driver role focused enabled children tree treeTruncated diff treeDelta added removed changed changedPixels dirtyRects note notes timing observation executed executedCount stoppedEarly escalation history omitted mimeType scanMs total overlay armed visible controlBarVisible cursorVisible barState excludeFromCapture paused explicit triggered available resumeSeq windows windowTitle title isForeground minimized rect bounds matched centerX centerY posted lease active remainingMs result errorText'.split(' '));
const STRUCTURAL_NUMBER_KEYS=new Set('capturedAt startedAt finishedAt createdAt updatedAt observeMs executeMs preCheckMs helperCaptureMs helperEncodeMs helperTotalMs helperProbeMs executeMs x y width height w h ms scanMs total encodedBytes changedPixels resumeSeq pid exitCode offset length size lineNumber column agentQueueMs durationMs centerX centerY remainingMs'.split(' '));
const STRUCTURAL_PATTERNS: Record<string,RegExp> = {
  frameId: /^f_[0-9a-f]{8,64}$/,
  sinceFrameId: /^f_[0-9a-f]{8,64}$/,
  baseFrameId: /^f_[0-9a-f]{8,64}$/,
  screenHash: /^[0-9a-f]{64}$/i,
  windowId: /^\d{1,20}$/,
  controlType: /^[a-z][a-z_]{1,39}$/,
  role: /^[a-z][a-z_]{1,39}$/,
  errorCode: /^[A-Z][A-Z0-9_]{2,60}$/,
  coordSpace: /^[a-z0-9_.-]{1,32}$/i,
  driver: /^[a-z0-9_.-]{1,40}$/i,
  platform: /^[a-z0-9_.\/-]{1,40}$/i,
  mode: /^[a-z0-9_.-]{1,24}$/i,
  requestedMode: /^[a-z0-9_.-]{1,24}$/i,
  mimeType: /^image\/[a-z0-9.+-]{1,30}$/i,
  delivery: /^[a-z0-9_.-]{1,24}$/i,
  omitted: /^[a-z0-9_.-]{1,40}$/i,
  source: /^[a-z0-9_.-]{1,24}$/i,
  format: /^[a-z0-9_.-]{1,16}$/i,
  status: /^[a-z0-9_.-]{1,24}$/i,
};
function structuralValue(key:string,value:string):boolean {
  if (technicalFields.has(key)&&technicalValue.test(value)) return true;
  const pattern = STRUCTURAL_PATTERNS[key];
  return !!pattern && pattern.test(value);
}

export interface GuiPrivacyFlags { trusted?: boolean; imageRedacted?: boolean }
export interface PrivacyPolicyOptions {
  /** Hard cap on text analyzed in one call (worker model window). */
  maxTextChars?: number;
}
export interface RedactionPolicy {
  maskText(text: string): Promise<string>;
  maskControlLabel(text: string, controlType: string): Promise<string>;
  /** Memoized label classification (analyze + protect share the same cached result). */
  maskControlLabelCached(text: string, controlType: string): Promise<string>;
  protect(result: ToolResult, gui?: GuiPrivacyFlags): Promise<{ result: ToolResult; incomplete: boolean }>;
}

export function createRedactionPolicy(model: ModelRedact, options: PrivacyPolicyOptions = {}): RedactionPolicy {
  const maxTextChars = options.maxTextChars ?? 32_768;
  const labelMemo = new Map<string,string>();
  async function maskText(text: string): Promise<string> {
    if (!text) return text;
    if (/data:[^;\s]+;base64,/i.test(text) || /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{256,}={0,2}(?![A-Za-z0-9+/])/.test(text)) {
      throw new UnprocessablePrivacyText('Encoded content');
    }
    const prepared = deterministic(text);
    // Refuse rather than truncate if input is too large.
    if (prepared.length > maxTextChars) throw new UnprocessablePrivacyText('Text too large');
    return model(prepared);
  }
  async function maskControlLabel(text: string, controlType: string): Promise<string> {
    if (!text) return text;
    const prepared = deterministic(text);
    if (isBenignButtonLabel(prepared, controlType)) return prepared;
    return maskText(prepared);
  }
  async function maskControlLabelCached(text: string, controlType: string): Promise<string> {
    if (text.length > 200) return maskControlLabel(text, controlType);
    const key = controlType.trim().toLowerCase() + '\u0000' + text;
    const hit = labelMemo.get(key);
    if (hit !== undefined) return hit;
    const out = await maskControlLabel(text, controlType);
    if (labelMemo.size < 4096) labelMemo.set(key, out);
    return out;
  }
  async function protect(result: ToolResult, gui?: GuiPrivacyFlags): Promise<{ result: ToolResult; incomplete: boolean }> {
    if (!result || !Array.isArray(result.content)) throw new Error('Invalid result');
    const trustedGui = gui?.trusted === true;
    let allowImageSlot = gui?.imageRedacted === true;
    let budget = 64_000, nodes = 0, incomplete = false;
    const withhold = () => { incomplete = true; return '[SECRET]'; };
    const cached = new Map<string,string>();
    const maskOnce = async (text: string) => { const prior = cached.get(text); if (prior !== undefined) return prior; const safe = await maskText(text); cached.set(text, safe); return safe; };
    async function visit(value: unknown, depth = 0, key = ''): Promise<unknown> {
      if (++nodes > 4000 || depth > 24) throw new Error('Result too complex');
      if (secretKey.test(key) && value !== null && value !== undefined) return '[SECRET]';
      if (typeof value === 'string') {
        budget -= value.length; if (budget < 0) throw new Error('Result too large');
        if (structuralValue(key, value)) return value;
        if (/^(?:base64|imageData|audioData|binaryData|fileData)$/i.test(key) && value) return withhold();
        try { return await maskOnce(value); }
        catch (e) { if (e instanceof UnprocessablePrivacyText) return withhold(); throw e; }
      }
      if (typeof value === 'number' && Number.isSafeInteger(value) && Math.abs(value) >= 100_000_000_000) {
        // Epoch timestamps and geometry/counter metadata (capturedAt, ...) stay numeric so the
        // JSON text block matches structuredContent instead of turning into [ID_NUMBER]/[PHONE].
        if (STRUCTURAL_NUMBER_KEYS.has(key)) return value;
        const text = String(value); const masked = deterministic(text); if (masked !== text) return masked;
      }
      if (value === null || typeof value === 'number' || typeof value === 'boolean') return value;
      if (Array.isArray(value)) { const out = []; for (const v of value) out.push(await visit(v, depth + 1)); return out; }
      if (typeof value === 'object' && value) {
        if ((value as Record<string,unknown>).type === 'Buffer' && Array.isArray((value as Record<string,unknown>).data)) return withhold();
        const record = value as Record<string, unknown>;
        // UIA control entries in trusted GUI results: classify `name` with the control's type so a
        // standard button/operator label is not misread as [PERSON], while deterministic patterns
        // still mask any email/phone/ID/secret inside any label.
        const controlType = trustedGui && typeof record.controlType === 'string' && typeof record.isPassword === 'boolean'
          ? record.controlType : undefined;
        const out: Record<string, unknown> = Object.create(null);
        for (const [k, v] of Object.entries(value)) {
          budget -= k.length; if (budget < 0) throw new Error('Result too large');
          const safeKey = /^[a-z][A-Za-z0-9_]{0,63}$/.test(k) && STRUCTURAL_KEYS.has(k) ? k : await maskOnce(k);
          if (Object.hasOwn(out, safeKey)) throw new Error('Redacted key collision');
          if (controlType !== undefined && k === 'name' && typeof v === 'string') {
            budget -= v.length; if (budget < 0) throw new Error('Result too large');
            try { out[safeKey] = await maskControlLabelCached(v, controlType); }
            catch (e) { if (e instanceof UnprocessablePrivacyText) out[safeKey] = withhold(); else throw e; }
            continue;
          }
          out[safeKey] = await visit(v, depth + 1, k);
        }
        return out;
      }
      throw new Error('Unsupported result');
    }
    const content: ToolResult['content'] = [];
    for (const c of result.content) {
      if (c && c.type === 'text' && typeof c.text === 'string' && Object.keys(c).every(k => k === 'type' || k === 'text')) {
        if (trustedGui && /^\s*\{/.test(c.text)) {
          // The GUI text block is the same JSON summary as structuredContent; scan it structurally
          // so control labels get the same button/operator handling and structural fields stay intact.
          let parsed: unknown;
          try { parsed = JSON.parse(c.text); } catch { parsed = undefined; }
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            content.push({ type: 'text', text: JSON.stringify(await visit(parsed)) });
            continue;
          }
        }
        content.push({ type: 'text', text: await visit(c.text) as string });
        continue;
      }
      // Only one GUI image block may pass, and only when the trusted GUI pipeline attested that
      // the helper painted privacy boxes into the framebuffer BEFORE encoding. Everything else
      // stays fail-closed: unredacted/legacy tools, extra images and non-text blocks -> [SECRET].
      if (allowImageSlot && c && c.type === 'image' && typeof c.data === 'string' && typeof c.mimeType === 'string'
        && Object.keys(c).every(k => k === 'type' || k === 'data' || k === 'mimeType')
        && /^image\/(?:jpeg|png)$/.test(c.mimeType) && c.data.length > 0) {
        allowImageSlot = false;
        content.push({ type: 'image', data: c.data, mimeType: c.mimeType });
        continue;
      }
      content.push({ type: 'text', text: withhold() });
    }
    const protectedResult = {
      content,
      ...(result.isError === true ? { isError: true } : {}),
      ...(result.structuredContent ? { structuredContent: await visit(result.structuredContent) as Record<string, unknown> } : {}),
      ...(result._meta ? { _meta: await visit(result._meta) as Record<string, unknown> } : {}),
    };
    return { result: protectedResult, incomplete };
  }
  return { maskText, maskControlLabel, maskControlLabelCached, protect };
}
