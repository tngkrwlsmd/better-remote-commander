// Fake brc-gui-helper used by gui-windows-native.test.mjs.
// Speaks the same length-prefixed stdio protocol as native/win-gui (request [u32 LE len][JSON];
// response [u32 LE len][JSON header][u8 hasPayload][payload]) so the TypeScript driver can be
// tested on Linux without the Windows binary.
//
// Env switches:
//   FAKE_GUI_HELPER_MODE   normal | session0 | password | crash-once | hang | big-frame | interrupt | paused | user_button
//   FAKE_GUI_HELPER_FIND_MODE  normal | notfound | window-changed | password  (find_color)
//   FAKE_GUI_HELPER_UIA_MODE   normal | notfound | window-changed | password  (uia_find, uia_list)
//   FAKE_GUI_HELPER_LOG    append every received request as one JSON line
//   FAKE_GUI_HELPER_STATE  marker file for crash-once
import { appendFileSync, existsSync, writeFileSync } from 'node:fs';

const mode = process.env.FAKE_GUI_HELPER_MODE ?? 'normal';
const logPath = process.env.FAKE_GUI_HELPER_LOG;
const statePath = process.env.FAKE_GUI_HELPER_STATE;

const TINY_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64',
);
const SCREEN_HASH = 'b'.repeat(64);
const FRAME_ID = 'f_' + 'b'.repeat(16);
const SESSION_OK = { sessionId: 2, activeConsoleSessionId: 2, interactive: true, desktopAccessible: true, reason: null };
const SESSION_ZERO = {
  sessionId: 0, activeConsoleSessionId: 2, interactive: false, desktopAccessible: false,
  reason: 'The helper is running in session 0 (non-interactive service session) and cannot capture or inject desktop input. Run the BRC agent in the logged-in user session.',
};

function send(header, payload) {
  const finalHeader = { ...header };
  if (payload && payload.length) finalHeader.payloadBytes = payload.length;
  const json = Buffer.from(JSON.stringify(finalHeader), 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32LE(json.length, 0);
  const flag = Buffer.from([payload && payload.length ? 1 : 0]);
  process.stdout.write(Buffer.concat([len, json, flag, ...(payload && payload.length ? [payload] : [])]));
}

function frameHeader(extra = {}) {
  return {
    windowId: '123456', windowTitle: 'Notepad', windowRect: { x: 0, y: 0, width: 800, height: 600 },
    pid: 4321, isPassword: mode === 'password', isPasswordKnown: true,
    screen: { width: 1366, height: 768, scale: 1 }, cursor: { x: 100, y: 200 },
    ...extra,
  };
}

let bigFramePromise;

async function bigFrame() {
  if (!bigFramePromise) {
    bigFramePromise = (async () => {
      const sharp = (await import('sharp')).default;
      sharp.concurrency(1);
      const width = 900, height = 700;
      const raw = Buffer.alloc(width * height * 3);
      let seed = 123456789;
      for (let i = 0; i < raw.length; i++) {
        seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
        raw[i] = (seed >>> 16) & 0xff;
      }
      const png = await sharp(raw, { raw: { width, height, channels: 3 } }).png().toBuffer();
      return { width, height, payload: png };
    })();
  }
  return bigFramePromise;
}

function guardOverlay() {
  if (mode === 'paused') return { cursorVisible: false, controlBarVisible: true, barState: 'paused', excludeFromCapture: true };
  if (mode === 'user_button') return { cursorVisible: false, controlBarVisible: false, barState: 'hidden', excludeFromCapture: false };
  return { cursorVisible: true, controlBarVisible: true, barState: 'active', excludeFromCapture: true };
}

function guardState() {
  const paused = mode === 'paused';
  const triggered = mode === 'interrupt' || mode === 'user_button';
  return {
    ok: true, armed: true, explicit: true, triggered,
    reason: mode === 'user_button' ? 'user_button' : (mode === 'interrupt' ? 'esc_double' : 'none'),
    paused, resumeSeq: paused ? 0 : 1, available: true, escWindowMs: 1000, mouseDeadzonePx: 12, note: null,
    overlay: guardOverlay(), ms: 0.2,
  };
}

async function handle(req) {
  if (logPath) appendFileSync(logPath, JSON.stringify(req) + '\n');
  const okSession = mode !== 'session0';
  const session = okSession ? SESSION_OK : SESSION_ZERO;
  switch (req.cmd) {
    case 'status':
      return send({
        ok: true, version: '0.1.0', protocol: 1, session, screen: { width: 1366, height: 768, scale: 1 }, cursor: { x: 100, y: 200 },
        options: { showCursor: true, glideMs: 150, clickRipple: true }, interrupt: guardState(), overlay: guardOverlay(), ms: 0.4,
      });
    case 'probe':
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      return send({
        ok: true, ...frameHeader(), session, frameId: FRAME_ID, screenHash: SCREEN_HASH,
        changed: true, ms: 1.2,
      });
    case 'capture': {
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      const includeImage = req.includeImage !== false;
      const requestedRects = Array.isArray(req.redactRects) ? req.redactRects : [];
      const redactionRequested = Array.isArray(req.redactRects) || req.redactPasswords === true;
      let redactionHeader = {};
      if (redactionRequested) {
        const width = 1366, height = 768;
        const clamp = (r) => {
          const x = Math.max(0, Math.min(width, Math.round(Number(r.x) || 0)));
          const y = Math.max(0, Math.min(height, Math.round(Number(r.y) || 0)));
          const w = Math.max(0, Math.min(width, Math.round(Number(r.w ?? r.width) || 0)));
          const h = Math.max(0, Math.min(height, Math.round(Number(r.h ?? r.height) || 0)));
          return { x, y, width: Math.min(w, width - x), height: Math.min(h, height - y) };
        };
        const applied = requestedRects.map(clamp).filter((r) => r.width > 0 && r.height > 0);
        if (mode === 'password' && req.redactPasswords === true) applied.push({ x: 300, y: 400, width: 200, height: 30 });
        const appliedOk = mode !== 'no-redact';
        redactionHeader = {
          redacted: appliedOk,
          redaction: { requested: true, applied: appliedOk, rects: appliedOk ? applied : [], fingerprint: 'fixture', passwordScan: true, passwordRects: mode === 'password' ? 1 : 0 },
        };
      }
      if (mode === 'big-frame') {
        const { width, height, payload } = await bigFrame();
        return send({
          ok: true, ...frameHeader(), ...redactionHeader, width, height, format: 'png', mimeType: 'image/png', quality: 75,
          encodedBytes: includeImage ? payload.length : 0, screenHash: SCREEN_HASH, frameId: FRAME_ID, changed: true,
          dirtyRects: [{ x: 0, y: 0, width, height }], source: 'dxgi', cached: false, includeImage,
          hasPayload: includeImage, payloadBytes: includeImage ? payload.length : 0,
          captureMs: 4.2, encodeMs: 6.1, totalMs: 10.5, session, ms: 12,
        }, includeImage ? payload : undefined);
      }
      return send({
        ok: true, ...frameHeader(), ...redactionHeader, width: 1366, height: 768, format: 'jpeg', mimeType: 'image/png', quality: 75,
        encodedBytes: includeImage ? TINY_PNG.length : 0, screenHash: SCREEN_HASH, frameId: FRAME_ID, changed: true,
        dirtyRects: [{ x: 10, y: 20, width: 30, height: 40 }], source: 'dxgi', cached: false, includeImage,
        hasPayload: includeImage, payloadBytes: includeImage ? TINY_PNG.length : 0,
        captureMs: 3.1, encodeMs: 5.2, totalMs: 9.4, session, ms: 11,
      }, includeImage ? TINY_PNG : undefined);
    }
    case 'action': {
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      if (mode === 'hang') return new Promise(() => {});
      if (mode === 'interrupt') {
        return send({
          ok: false, interrupted: true, reason: 'esc_double', outcomes: [], totalMs: 0.6, session,
          error: { code: 'GUI_USER_INTERRUPTED', message: 'The local user interrupted GUI control (esc_double); the batch was aborted and held inputs were released.' },
        });
      }
      if (mode === 'user_button') {
        return send({
          ok: false, interrupted: true, reason: 'user_button', outcomes: [], totalMs: 0.6, session, overlay: guardOverlay(),
          error: { code: 'GUI_USER_INTERRUPTED', message: 'The local user interrupted GUI control (user_button); the batch was aborted and held inputs were released.' },
        });
      }
      if (mode === 'paused') {
        return send({
          ok: false, paused: true, resumeSeq: 0, interrupted: false, outcomes: [], totalMs: 0.3, session, overlay: guardOverlay(),
          error: { code: 'GUI_PAUSED', message: 'The local user paused GUI control from the floating bar; wait for [재개] (resume) and re-observe the screen.' },
        });
      }
      if (mode === 'crash-once' && statePath && !existsSync(statePath)) {
        writeFileSync(statePath, 'crashed\n');
        process.exit(1);
      }
      const actions = Array.isArray(req.actions) ? req.actions : [];
      const outcomes = actions.map((action, index) => {
        if (action && action.type === 'type' && typeof action.text === 'string' && action.text.includes('boom')) {
          return { index, ok: false, ms: 0.3, error: 'fixture action failure' };
        }
        return { index, ok: true, ms: 0.5 };
      });
      return send({ ok: true, outcomes, interrupted: false, totalMs: 1.5, session });
    }
    case 'options':
      return send({ ok: true, options: { showCursor: req.showCursor === true, glideMs: 150, clickRipple: req.showCursor === true }, ms: 0.2 });
    case 'interrupt_arm':
      return send({ ...guardState(), explicit: true, ms: 0.3 });
    case 'interrupt_disarm': {
      const state = guardState();
      return send({ ...state, armed: false, explicit: false, paused: false, overlay: { cursorVisible: false, controlBarVisible: false, barState: 'hidden', excludeFromCapture: false } });
    }
    case 'interrupt_status':
      return send(guardState());
    case 'release_all':
      return send({ ok: true, released: 259, ms: 0.6 });
    case 'find_color': {
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      const findMode = process.env.FAKE_GUI_HELPER_FIND_MODE ?? 'normal';
      const matches = findMode === 'notfound'
        ? []
        : [{ x: 400, y: 300, pixels: 120, bbox: { x: 360, y: 260, width: 80, height: 80 } }];
      return send({
        ok: true, found: matches.length > 0, matches,
        frameId: FRAME_ID, screenHash: SCREEN_HASH, changed: true, source: 'dxgi',
        width: 1366, height: 768, scanMs: 1.1, sampledPixels: 1366 * 768, matchedPixels: matches.length ? 120 : 0,
        stride: req.stride ?? 1, clusterRadius: req.clusterRadius ?? 8,
        ...frameHeader(), windowId: findMode === 'window-changed' ? '999999' : '123456',
        isPassword: findMode === 'password', session, ms: 4.2,
      });
    }
    case 'uia_find': {
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      const uiaMode = process.env.FAKE_GUI_HELPER_UIA_MODE ?? 'normal';
      const windowChanged = uiaMode === 'window-changed';
      const matches = (uiaMode === 'normal' || uiaMode === 'password')
        ? [{
          name: typeof req.name === 'string' && req.name ? req.name : 'Save', controlType: 'button',
          x: 100, y: 200, width: 80, height: 30, centerX: 140, centerY: 215, enabled: true,
          isPassword: uiaMode === 'password',
        }]
        : [];
      return send({
        ok: true, windowId: windowChanged ? '999999' : '123456', windowTitle: 'Notepad',
        windowMatched: !windowChanged, matches, visited: 12, scanMs: 0.9, session, ms: 2.1,
      });
    }
    case 'uia_list': {
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      const uiaMode = process.env.FAKE_GUI_HELPER_UIA_MODE ?? (mode === 'password' ? 'password' : 'normal');
      const windowChanged = uiaMode === 'window-changed';
      const includeBounds = req.includeBounds === true;
      const baseControls = [
        { name: '7', controlType: 'button', isPassword: false },
        { name: '더하기', controlType: 'button', isPassword: false },
        { name: '일치', controlType: 'button', isPassword: false },
        ...(uiaMode === 'password' || uiaMode === 'pii' ? [{ name: 'secret123', controlType: 'edit', isPassword: true }] : []),
        ...(uiaMode === 'pii' ? [
          { name: 'fixture@example.org', controlType: 'button', isPassword: false },
          { name: '김민지', controlType: 'text', isPassword: false },
        ] : []),
      ];
      const controls = (uiaMode === 'notfound' || windowChanged)
        ? []
        : baseControls.map((c, i) => includeBounds ? { ...c, x: 100 + i * 60, y: 200 + i * 40, width: 50, height: 30 } : c);
      const maxControls = Number.isInteger(req.maxControls) ? req.maxControls : controls.length;
      const capped = controls.slice(0, Math.max(1, maxControls));
      return send({
        ok: true, windowId: windowChanged ? '999999' : '123456', windowTitle: 'Notepad', windowMatched: !windowChanged,
        ...(includeBounds ? { includeBounds: true } : {}),
        controls: capped, count: capped.length, total: controls.length, truncated: capped.length < controls.length,
        visited: 12, scanMs: 0.8, session, ms: 1.7,
      });
    }
    default:
      return send({ ok: false, error: { code: 'INVALID_REQUEST', message: `unknown command ${String(req.cmd)}` } });
  }
}

let rx = Buffer.alloc(0);
let chain = Promise.resolve();
process.stdin.on('data', (chunk) => {
  rx = Buffer.concat([rx, chunk]);
  for (;;) {
    if (rx.length < 4) break;
    const len = rx.readUInt32LE(0);
    if (rx.length < 4 + len) break;
    const body = rx.subarray(4, 4 + len);
    rx = rx.subarray(4 + len);
    let request;
    try { request = JSON.parse(body.toString('utf8')); } catch { process.exit(2); }
    chain = chain.then(() => handle(request)).catch(() => { /* keep serving */ });
  }
});
process.stdin.on('end', () => { chain.finally(() => process.exit(0)); });
