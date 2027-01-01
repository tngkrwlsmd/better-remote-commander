// Privacy Mode (ARC-style box redaction) for GUI tools: policy unit tests, trusted attestation
// through PrivacyManager's worker thread, fail-closed legacy images, and WindowsNativeDriver
// redaction-rect collection against the fake GUI helper.
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, test } from 'node:test';

const tempDirs = [];
function tempDir(prefix) {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

process.env.BRC_HOME = tempDir('brc-gui-privacy-home-');
const { createRedactionPolicy } = await import('../dist/transport/privacy-policy.js');
const { PrivacyManager } = await import('../dist/transport/privacy.js');
const { markGuiRedactedResult, guiRedactionOf, preserveGuiRedaction, setObservationPrivacy, observationPrivacyOf } = await import('../dist/transport/gui-redaction.js');
const { observationResult, withGuiTiming } = await import('../dist/tools/gui-tools.js');
const { withCallContext } = await import('../dist/context.js');
const { WindowsNativeDriver } = await import('../dist/runtime/gui-drivers/windows-native-driver.js');
const { callTool } = await import('../dist/dispatcher.js');
const { setGuiBackend: setBackend } = await import('../dist/runtime/gui-drivers/index.js');
const { resetGuiRunner: resetRunner } = await import('../dist/runtime/gui-runner.js');

const fixtureHelper = fileURLToPath(new URL('./fixtures/fake-gui-helper.mjs', import.meta.url));
const policyWorkerScript = new URL('./fixtures/privacy-worker-policy.mjs', import.meta.url);

after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
});

const fakeModel = async (text) => text
  .replaceAll('김민지', '[PERSON]')
  .replaceAll('일치', '[PERSON]')
  .replaceAll('나누기', '[PERSON]')
  .replace(/\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b/g, '[FINANCIAL]')
  .replace(/\b\d{12,19}\b/g, '[FINANCIAL]');

const SCREEN_HASH = 'b'.repeat(64);
const FRAME_ID = 'f_' + 'b'.repeat(16);
const IMG_DATA = Buffer.from([0xff, 0xd8, 0xff, 0xd9, 1, 2, 3, 4]).toString('base64');

function guiData(controls = [
  { name: '일치', controlType: 'button', isPassword: false },
  { name: '나누기', controlType: 'button', isPassword: false },
  { name: '더하기', controlType: 'button', isPassword: false },
  { name: '±', controlType: 'button', isPassword: false },
  { name: '7', controlType: 'button', isPassword: false },
  { name: '[password]', controlType: 'edit', isPassword: true },
  { name: 'fixture@example.org', controlType: 'button', isPassword: false },
  { name: '김민지', controlType: 'text', isPassword: false },
]) {
  return {
    status: 'ok', driver: 'windows-native',
    observation: {
      frameId: FRAME_ID, screenHash: SCREEN_HASH, windowId: '123456', windowTitle: '계산기',
      mode: 'image', requestedMode: 'image', platform: 'win32', coordSpace: 'screen-px',
      capturedAt: 1700000000000, screen: { width: 1366, height: 768, scale: 1 },
      imageMeta: { width: 1366, height: 768, encodedBytes: 8, mimeType: 'image/jpeg', delivery: 'full' },
      uiaControls: { controls, windowId: '123456', windowTitle: '계산기', windowMatched: true, total: controls.length, truncated: false },
    },
    image: { included: true, mimeType: 'image/jpeg', width: 1366, height: 768, encodedBytes: 8 },
  };
}
function guiResult(data = guiData()) {
  return {
    content: [{ type: 'text', text: JSON.stringify(data) }, { type: 'image', mimeType: 'image/jpeg', data: IMG_DATA }],
    structuredContent: data,
  };
}

test('policy: Korean calculator button labels are not flagged as PII but deterministic and model PII are masked', async () => {
  const policy = createRedactionPolicy(fakeModel);
  for (const label of ['일치', '나누기', '더하기', '빼기', '곱', '지우기', '±', '7', '8', '%', '√x', 'x²']) {
    assert.equal(await policy.maskControlLabel(label, 'button'), label, `button label ${label} must stay readable`);
  }
  // The model still runs for non-button control types (same word, different control type).
  assert.equal(await policy.maskControlLabel('일치', 'text'), '[PERSON]');
  // Deterministic patterns always apply, even on buttons, and real names are masked by the model.
  assert.equal(await policy.maskControlLabel('fixture@example.org', 'button'), '[EMAIL]');
  assert.equal(await policy.maskControlLabel('010-1234-5678', 'button'), '[PHONE]');
  assert.equal(await policy.maskControlLabel('Email fixture@example.org', 'button'), 'Email [EMAIL]');
  assert.equal(await policy.maskControlLabel('김민지', 'button'), '[PERSON]');
  // Card numbers are masked deterministically (4111…) or through the model (1234…), never waved
  // through as benign digits; single calculator digits stay readable.
  assert.equal(await policy.maskControlLabel('4111-1111-1111-1111', 'button'), '[FINANCIAL]');
  assert.equal(await policy.maskControlLabel('1234-5678-9012-3456', 'button'), '[FINANCIAL]');
  assert.equal(await policy.maskControlLabel('1234567890123456', 'button'), '[FINANCIAL]');
  // The same label is memoized (analyze + protect passes give identical answers).
  assert.equal(await policy.maskControlLabel('일치', 'button'), '일치');
});

test('policy: trusted redacted GUI result passes with image, metadata and Korean labels intact while PII is masked', async () => {
  const policy = createRedactionPolicy(fakeModel);
  const { result, incomplete } = await policy.protect(guiResult(), { trusted: true, imageRedacted: true });
  assert.equal(incomplete, false);
  assert.equal(result.isError, undefined);
  assert.equal(result.content.length, 2);
  assert.equal(result.content[0].type, 'text');
  assert.equal(result.content[1].type, 'image');
  assert.equal(result.content[1].mimeType, 'image/jpeg');
  assert.equal(result.content[1].data, IMG_DATA, 'the pre-redacted JPEG block passes unchanged');
  const summary = JSON.parse(result.content[0].text);
  assert.equal(summary.observation.frameId, FRAME_ID);
  assert.equal(summary.observation.screenHash, SCREEN_HASH);
  assert.equal(summary.observation.windowId, '123456');
  assert.equal(summary.observation.coordSpace, 'screen-px');
  assert.equal(summary.observation.capturedAt, 1700000000000);
  assert.deepEqual(summary.observation.screen, { width: 1366, height: 768, scale: 1 });
  const names = summary.observation.uiaControls.controls.map((c) => c.name);
  for (const kept of ['일치', '나누기', '더하기', '±', '7', '[password]']) assert.ok(names.includes(kept), `expected ${kept} in ${names}`);
  assert.ok(names.includes('[EMAIL]'));
  assert.ok(names.includes('[PERSON]'));
  assert.ok(!names.includes('fixture@example.org'));
  assert.ok(!names.includes('김민지'));
  assert.ok(!JSON.stringify(result).includes('fixture@example.org'));
  assert.ok(!JSON.stringify(result).includes('김민지'));
  // structuredContent mirrors the same rules (ids/hashes/control types untouched).
  const sc = result.structuredContent;
  assert.equal(sc.observation.frameId, FRAME_ID);
  assert.equal(sc.observation.screenHash, SCREEN_HASH);
  assert.equal(sc.observation.windowId, '123456');
  assert.equal(sc.observation.uiaControls.controls[0].name, '일치');
  assert.equal(sc.observation.uiaControls.controls[0].controlType, 'button');
  assert.equal(sc.observation.uiaControls.controls[6].name, '[EMAIL]');
});

test('policy: unredacted/legacy images stay fail-closed, including trusted GUI results without redaction', async () => {
  const policy = createRedactionPolicy(fakeModel);
  // Legacy tool result (exec/read_files style) with an image block: never returned.
  const legacy = await policy.protect({ content: [{ type: 'text', text: 'ok' }, { type: 'image', mimeType: 'image/png', data: 'AA==' }] });
  assert.equal(legacy.incomplete, true);
  assert.equal(legacy.result.content[1].type, 'text');
  assert.equal(legacy.result.content[1].text, '[SECRET]');
  assert.ok(!JSON.stringify(legacy.result).includes('AA=='));
  // Trusted GUI result whose helper did NOT attest redaction: the image is withheld.
  const unredactedGui = await policy.protect(guiResult(), { trusted: true, imageRedacted: false });
  assert.equal(unredactedGui.incomplete, true);
  assert.ok(unredactedGui.result.content.every((c) => c.type === 'text'));
  assert.ok(!JSON.stringify(unredactedGui.result).includes(IMG_DATA));
  // Only one image block may pass; a second image is withheld fail-closed.
  const twoImages = guiResult();
  twoImages.content.push({ type: 'image', mimeType: 'image/jpeg', data: IMG_DATA });
  const doubled = await policy.protect(twoImages, { trusted: true, imageRedacted: true });
  assert.equal(doubled.incomplete, true);
  assert.equal(doubled.result.content[1].type, 'image');
  assert.equal(doubled.result.content[2].text, '[SECRET]');
  // Model/inference failure rejects the result (PrivacyManager turns this into PRIVACY_BLOCKED).
  const broken = createRedactionPolicy(async () => { throw new Error('inference crashed'); });
  await assert.rejects(() => broken.protect(guiResult(), { trusted: true, imageRedacted: true }));
});

test('policy: trusted-only structural handling does not hide PII-shaped values under structural keys', async () => {
  const policy = createRedactionPolicy(fakeModel);
  const result = {
    content: [{ type: 'text', text: JSON.stringify({ frameId: 'fixture@example.org', screenHash: '0123456789abcdef'.repeat(4), windowId: 'fixture@example.org' }) }],
  };
  const out = await policy.protect(result, { trusted: true, imageRedacted: true });
  assert.match(out.result.content[0].text, /\[EMAIL\]/);
  assert.ok(!out.result.content[0].text.includes('fixture@example.org'));
});

async function startPolicyManager(t) {
  const root = tempDir('brc-privacy-gui-');
  mkdirSync(path.join(root, 'privacy-model'));
  writeFileSync(path.join(root, 'privacy.json'), JSON.stringify({ enabled: true }));
  const m = new PrivacyManager(() => {}, root, { hasModel: () => true, workerScript: policyWorkerScript });
  m.start();
  t.after(() => m.stop());
  for (let i = 0; i < 200 && m.status().error; i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(m.status().enabled, true);
  assert.equal(m.status().error, false);
  return m;
}

test('PrivacyManager: analyzeControl classifies labels and a branded redacted GUI result passes through the worker thread', async (t) => {
  const m = await startPolicyManager(t);
  assert.equal(await m.analyzeControl('일치', 'button'), false);
  assert.equal(await m.analyzeControl('나누기', 'button'), false);
  assert.equal(await m.analyzeControl('fixture@example.org', 'button'), true);
  assert.equal(await m.analyzeControl('김민지', 'text'), true);

  const branded = markGuiRedactedResult(guiResult(), { imageRedacted: true });
  const attestation = guiRedactionOf(branded);
  assert.ok(attestation);
  const ok = await m.protect(branded, { guiRedaction: attestation });
  assert.equal(ok.isError, undefined, JSON.stringify(ok).slice(0, 500));
  assert.equal(ok.content[1].type, 'image');
  assert.equal(ok.content[1].data, IMG_DATA);
  assert.ok(ok.content[0].text.includes('"frameId":"' + FRAME_ID + '"'));
  assert.ok(ok.content[0].text.includes('"screenHash":"' + SCREEN_HASH + '"'));
  assert.ok(ok.content[0].text.includes('"name":"일치"'));
  assert.ok(ok.content[0].text.includes('"name":"나누기"'));
  assert.ok(!ok.content[0].text.includes('fixture@example.org'));
  assert.ok(!JSON.stringify(ok).includes('김민지'));
});

test('PrivacyManager: forged attestation, unbranded legacy images and a worker down all fail closed', async (t) => {
  const m = await startPolicyManager(t);
  // A plain copied object with forged fields has no in-process brand -> treated as unredacted.
  const forged = { ...guiResult() };
  const blocked = await m.protect(forged, { guiRedaction: { trustedGui: true, imageRedacted: true } });
  assert.equal(blocked.isError, true);
  assert.equal(blocked.structuredContent.error.code, 'PRIVACY_BLOCKED');
  assert.equal(blocked.structuredContent.redactionIncomplete, true);
  assert.ok(!JSON.stringify(blocked).includes(IMG_DATA));
  // Unbranded legacy image block is still blocked.
  const legacy = await m.protect({ content: [{ type: 'text', text: 'ok' }, { type: 'image', mimeType: 'image/png', data: 'AA==' }] });
  assert.equal(legacy.isError, true);
  assert.equal(legacy.structuredContent.error.code, 'PRIVACY_BLOCKED');
  assert.ok(!JSON.stringify(legacy).includes('AA=='));
  // Worker unavailable: analyzeControl returns null and protect stays fail-closed even for branded results.
  await m.action('disable');
  const root = tempDir('brc-privacy-gui-down-');
  writeFileSync(path.join(root, 'privacy.json'), JSON.stringify({ enabled: true }));
  const down = new PrivacyManager(() => {}, root, { hasModel: () => false, workerScript: policyWorkerScript });
  t.after(() => down.stop());
  down.start();
  assert.equal(await down.analyzeControl('일치', 'button'), null);
  const downResult = await down.protect(markGuiRedactedResult(guiResult(), { imageRedacted: true }), { guiRedaction: guiRedactionOf(markGuiRedactedResult(guiResult(), { imageRedacted: true })) });
  assert.equal(downResult.isError, true);
  assert.equal(downResult.structuredContent.error.code, 'PRIVACY_BLOCKED');
});

test('gui-tools: observation privacy attestation survives observationResult + withGuiTiming and carries imageRedacted', () => {
  const baseObservation = {
    frameId: FRAME_ID, screenHash: SCREEN_HASH, mode: 'image', requestedMode: 'image', driver: 'windows-native',
    platform: 'win32', windowId: '123456', screen: { width: 1366, height: 768 }, capturedAt: 1700000000000,
    image: { data: IMG_DATA, mimeType: 'image/jpeg', width: 1366, height: 768, encodedBytes: 8 },
  };
  const plain = observationResult({ ...baseObservation });
  assert.equal(guiRedactionOf(plain), undefined);
  const withPrivacy = setObservationPrivacy({ ...baseObservation }, { trustedGui: true, imageRedacted: true });
  const spread = { ...withPrivacy };
  assert.deepEqual(observationPrivacyOf(spread), { trustedGui: true, imageRedacted: true });
  const marked = withGuiTiming(observationResult(withPrivacy), { observeMs: 12.5 });
  const att = guiRedactionOf(marked);
  assert.ok(att, 'attestation must survive withGuiTiming');
  assert.equal(att.imageRedacted, true);
  assert.equal(marked.content[1].type, 'image');
  // Unredacted observation (imageRedacted:false) still brands as trusted but without image passthrough.
  const noImage = observationResult(setObservationPrivacy({ ...baseObservation }, { trustedGui: true, imageRedacted: false }));
  assert.equal(guiRedactionOf(noImage)?.imageRedacted, false);
  // Spread copies (dispatcher callTool adds _meta) must preserve the attestation.
  const dispatched = preserveGuiRedaction(marked, { ...marked, _meta: { ...(marked._meta ?? {}), callId: 'call-1', durationMs: 5 } });
  assert.equal(guiRedactionOf(dispatched)?.imageRedacted, true);
  assert.equal(dispatched._meta.callId, 'call-1');
});

function makeDriver(extraEnv = {}, extraOptions = {}) {
  const logDir = tempDir('brc-gui-privacy-helper-');
  const logPath = path.join(logDir, 'log.jsonl');
  const env = { ...process.env, FAKE_GUI_HELPER_UIA_MODE: 'pii', FAKE_GUI_HELPER_LOG: logPath, ...extraEnv };
  const driver = new WindowsNativeDriver({ platform: 'win32', env, helperPath: fixtureHelper, ...extraOptions });
  return { driver, logPath };
}
const readLog = (p) => existsSync(p) ? readFileSync(p, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
const guardFor = (sensitive = new Set(['fixture@example.org', '김민지'])) => ({
  analyzeControl: async (name, controlType) => (controlType === 'button' && ['일치', '나누기', '더하기'].includes(name) ? false : sensitive.has(name)),
});
const callWithGuard = (privacy, fn) => withCallContext({ id: 'gui-privacy-test', client: null, remote: true, ...(privacy ? { privacy } : {}) }, fn);

test('WindowsNativeDriver: Privacy Mode scans UIA bounds and sends PII/password boxes to the helper capture', async () => {
  const { driver, logPath } = makeDriver();
  try {
    const obs = await callWithGuard(guardFor(), () => driver.observe({ mode: 'image', includeImage: true }));
    const log = readLog(logPath);
    const listReq = log.find((e) => e.cmd === 'uia_list');
    assert.equal(listReq.includeBounds, true);
    const capture = log.find((e) => e.cmd === 'capture');
    assert.equal(capture.redactPasswords, true);
    assert.deepEqual(capture.redactRects, [
      { x: 280, y: 320, w: 50, h: 30 }, // IsPassword control bounds (secret edit)
      { x: 340, y: 360, w: 50, h: 30 }, // fixture@example.org button
      { x: 400, y: 400, w: 50, h: 30 }, // 김민지 text control
    ]);
    assert.deepEqual(observationPrivacyOf(obs), { trustedGui: true, imageRedacted: true });
    assert.ok(obs.image?.data, 'image included after verified redaction');
  } finally { driver.dispose(); }
});

test('WindowsNativeDriver: helper that did not apply redaction or an unavailable classifier yields no attestation (fail closed)', async () => {
  // Helper reports redaction.applied=false.
  const { driver: noRedact, logPath } = makeDriver({ FAKE_GUI_HELPER_MODE: 'no-redact' });
  try {
    const obs = await callWithGuard(guardFor(), () => noRedact.observe({ mode: 'image', includeImage: true }));
    assert.equal(observationPrivacyOf(obs), undefined);
    assert.ok((obs.notes ?? []).some((n) => /Privacy Mode redaction could not be fully verified/.test(n)));
    assert.equal(readLog(logPath).find((e) => e.cmd === 'capture').redactPasswords, true);
  } finally { noRedact.dispose(); }
  // PII worker unavailable (analyzeControl -> null): capture still requests password boxes but no attestation.
  const { driver: down } = makeDriver();
  try {
    const obs = await callWithGuard({ analyzeControl: async () => null }, () => down.observe({ mode: 'image', includeImage: true }));
    assert.equal(observationPrivacyOf(obs), undefined);
  } finally { down.dispose(); }
  // No Privacy Mode context at all: ordinary capture request carries no redaction fields.
  const { driver: plain, logPath: plainLog } = makeDriver();
  try {
    const obs = await plain.observe({ mode: 'image', includeImage: true });
    assert.equal(observationPrivacyOf(obs), undefined);
    const capture = readLog(plainLog).find((e) => e.cmd === 'capture');
    assert.equal('redactRects' in capture, false);
    assert.equal('redactPasswords' in capture, false);
  } finally { plain.dispose(); }
});

// ---------------------------------------------------------------------------
// P0-1 regressions: standard-label exemptions, metadata numbers, >512 control scan
// ---------------------------------------------------------------------------
test('P0-1 policy: standard UI labels stay readable on interactive controls; PII patterns and text controls still mask', async () => {
  const model = async (text) => text
    .replaceAll('갤러리', '[PERSON]')
    .replaceAll('굵게', '[PERSON]')
    .replaceAll('최소화', '[PERSON]')
    .replaceAll('최대화', '[PERSON]')
    .replaceAll('일치', '[PERSON]');
  const policy = createRedactionPolicy(model);
  for (const [label, controlType] of [
    ['갤러리', 'listitem'], ['굵게', 'button'], ['굵게(Ctrl+B)', 'button'], ['최소화', 'button'], ['최대화', 'button'],
  ]) {
    assert.equal(await policy.maskControlLabel(label, controlType), label, `${label} on ${controlType} must stay readable`);
  }
  // Same words on a non-interactive text control are still classified by the model.
  assert.equal(await policy.maskControlLabel('갤러리', 'text'), '[PERSON]');
  assert.equal(await policy.maskControlLabel('굵게', 'text'), '[PERSON]');
  // Deterministic PII patterns always win, even on exempt control types.
  assert.equal(await policy.maskControlLabel('fixture@example.org', 'listitem'), '[EMAIL]');
  assert.equal(await policy.maskControlLabel('010-1234-5678', 'listitem'), '[PHONE]');
  assert.equal(await policy.maskControlLabel('900101-1234567', 'listitem'), '[ID_NUMBER]');
  assert.equal(await policy.maskControlLabel('4111-1111-1111-1111', 'listitem'), '[FINANCIAL]');
  assert.equal(await policy.maskControlLabel('4111111111111111', 'listitem'), '[FINANCIAL]');
});

test('P0-1 policy: capturedAt and overlay/window metadata stay intact in the text block and structuredContent', async () => {
  const digitModel = async (text) => text.replace(/\d{10,}/g, '[ID_NUMBER]');
  const policy = createRedactionPolicy(digitModel);
  const data = {
    status: 'ok', driver: 'windows-native',
    overlay: { armed: true, visible: true, controlBarVisible: true, cursorVisible: true, barState: 'active' },
    executed: [{ index: 0, action: { type: 'list_windows' }, ok: true, ms: 1, result: { count: 1, foregroundWindowId: '123456', windows: [{ windowId: '123456', title: 'Notepad', rect: { x: 0, y: 0, width: 800, height: 600 }, isForeground: true }] } }],
    observation: {
      frameId: FRAME_ID, screenHash: SCREEN_HASH, windowId: '123456',
      capturedAt: 1700000000000, screen: { width: 1366, height: 768, scale: 1 },
      imageMeta: { width: 1366, height: 768, encodedBytes: 8, mimeType: 'image/jpeg', delivery: 'full', omitted: 'privacy_unverified' },
    },
  };
  const { result, incomplete } = await policy.protect({
    content: [{ type: 'text', text: JSON.stringify(data) }],
    structuredContent: data,
  }, { trusted: true, imageRedacted: false });
  assert.equal(incomplete, false);
  assert.equal(result.isError, undefined);
  const summary = JSON.parse(result.content[0].text);
  assert.equal(summary.observation.capturedAt, 1700000000000);
  assert.equal(summary.observation.frameId, FRAME_ID);
  assert.equal(summary.observation.screenHash, SCREEN_HASH);
  assert.deepEqual(JSON.parse(JSON.stringify(summary.overlay)), data.overlay);
  assert.equal(summary.executed[0].result.count, 1);
  assert.equal(summary.executed[0].result.windows[0].isForeground, true);
  assert.equal(result.structuredContent.observation.capturedAt, 1700000000000);
  assert.deepEqual(JSON.parse(JSON.stringify(result.structuredContent.overlay)), data.overlay);
});

test('P0-1 WindowsNativeDriver: >512 controls classifies/dedupes labels, boxes all PII, withholds image and returns clean metadata (no PRIVACY_BLOCKED)', async (t) => {
  const { driver, logPath } = makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'overflow', FAKE_GUI_HELPER_UIA_COUNT: '520' });
  const calls = [];
  const guard = {
    analyzeControl: async (name) => { calls.push(name); return name === '김민지'; },
  };
  try {
    const obs = await callWithGuard(guard, () => driver.observe({ mode: 'image', includeImage: true }));
    const log = readLog(logPath);
    const listReq = log.find((e) => e.cmd === 'uia_list');
    assert.equal(listReq.includeBounds, true);
    assert.equal(listReq.maxControls, 512);
    // 520 controls cycle through 4 distinct labels -> the guard is asked once per distinct label.
    assert.deepEqual([...calls].sort(), ['김민지', '항목 1', '항목 2', '항목 3'].sort());
    const capture = log.find((e) => e.cmd === 'capture');
    const expectedBoxes = Math.floor(512 / 4);
    assert.equal(capture.redactRects.length, expectedBoxes, 'every scanned sensitive control gets a redaction box');
    assert.equal(obs.image, undefined, 'unverified full-tree screenshot is withheld');
    assert.equal(obs.imageMeta?.omitted, 'privacy_unverified');
    assert.ok((obs.notes ?? []).some((n) => /uia_truncated: 520>512/.test(n)), JSON.stringify(obs.notes));
    assert.deepEqual(observationPrivacyOf(obs), { trustedGui: true, imageRedacted: false });

    // Through the real PrivacyManager worker the result stays clean metadata (no PRIVACY_BLOCKED, no image block).
    const m = await startPolicyManager(t);
    const branded = observationResult(obs, { status: 'ok', driver: 'windows-native' });
    assert.equal(guiRedactionOf(branded)?.imageRedacted, false);
    const protectedResult = await m.protect(branded, { guiRedaction: guiRedactionOf(branded) });
    assert.equal(protectedResult.isError, undefined, JSON.stringify(protectedResult).slice(0, 400));
    assert.ok(protectedResult.content.every((c) => c.type === 'text'), 'no image block is returned when the scan is truncated');
    assert.ok(!JSON.stringify(protectedResult).includes(IMG_DATA));
    const text = JSON.parse(protectedResult.content[0].text);
    const sc = protectedResult.structuredContent;
    assert.equal(text.observation.frameId, sc.observation.frameId);
    assert.equal(text.observation.screenHash, sc.observation.screenHash);
    assert.equal(text.observation.capturedAt, sc.observation.capturedAt);
    assert.ok(text.observation.notes.join(' ').includes('uia_truncated: 520>512'));
  } finally { driver.dispose(); }
});

test('P0-1 WindowsNativeDriver: one uia_list per capture (summary reuses the privacy scan) and uiaControls carry bounds', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { driver, logPath } = makeDriver();
  try {
    setBackend(driver);
    resetRunner();
    const scope = withCallContext({ id: 'p0-1-cache', client: null, remote: true, privacy: guardFor() }, () => callTool('gui_observe', { mode: 'image', includeImage: true }));
    const out = await scope;
    assert.ok(!out.isError, JSON.stringify(out.content).slice(0, 400));
    const log = readLog(logPath);
    assert.equal(log.filter((e) => e.cmd === 'uia_list').length, 1, 'privacy scan and summary share one helper uia_list call');
    const controls = out.structuredContent.observation.uiaControls.controls;
    assert.ok(controls.length >= 4);
    assert.deepEqual(controls[0].bounds, { x: 100, y: 200, width: 50, height: 30 });
    assert.match(out.content[0].text, /"bounds":\{"x":100/);
  } finally {
    driver.dispose();
    setBackend(null);
    resetRunner();
    delete process.env.BRC_GUI_ENABLED;
  }
});

test('P0-1 WindowsNativeDriver: missing password bounds or a failed privacy worker stays hard fail-closed (PRIVACY_BLOCKED)', async (t) => {
  process.env.BRC_GUI_ENABLED = '1';
  // Password control without bounds -> hard failure, no attestation, image present but blocked.
  const { driver: noBounds, logPath } = makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'password-nobounds' });
  try {
    const obs = await callWithGuard(guardFor(new Set(['fixture@example.org', '김민지'])), () => noBounds.observe({ mode: 'image', includeImage: true }));
    assert.equal(observationPrivacyOf(obs), undefined);
    assert.ok((obs.notes ?? []).some((n) => /password_bounds_unavailable/.test(n) && /Privacy Mode redaction could not be fully verified/.test(n)));
    assert.ok(obs.image?.data, 'image stays attached so the transport fails closed');
    const raw = readLog(logPath).find((e) => e.cmd === 'capture');
    assert.equal(raw.redactPasswords, true);
    // Unbranded result through the real PrivacyManager -> PRIVACY_BLOCKED (never leaked).
    const m = await startPolicyManager(t);
    const plain = observationResult(obs, { status: 'ok' });
    assert.equal(guiRedactionOf(plain), undefined);
    const blocked = await m.protect(plain);
    assert.equal(blocked.isError, true);
    assert.equal(blocked.structuredContent.error.code, 'PRIVACY_BLOCKED');
    assert.ok(!JSON.stringify(blocked).includes(IMG_DATA));
  } finally { noBounds.dispose(); }
  // Privacy worker unavailable during the scan -> hard failure with a clear reason.
  const { driver: down } = makeDriver();
  try {
    const obs = await callWithGuard({ analyzeControl: async () => null }, () => down.observe({ mode: 'image', includeImage: true }));
    assert.equal(observationPrivacyOf(obs), undefined);
    assert.ok((obs.notes ?? []).some((n) => /privacy_worker_unavailable/.test(n)));
  } finally { down.dispose(); }
  delete process.env.BRC_GUI_ENABLED;
});
