// Fake brc-gui-helper used by gui-windows-native.test.mjs.
// Speaks the same length-prefixed stdio protocol as native/win-gui (request [u32 LE len][JSON];
// response [u32 LE len][JSON header][u8 hasPayload][payload]) so the TypeScript driver can be
// tested on Linux without the Windows binary.
//
// Env switches:
//   FAKE_GUI_HELPER_MODE   normal | session0 | password | crash-once | hang | big-frame | interrupt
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

async function handle(req) {
  if (logPath) appendFileSync(logPath, JSON.stringify(req) + '\n');
  const okSession = mode !== 'session0';
  const session = okSession ? SESSION_OK : SESSION_ZERO;
  switch (req.cmd) {
    case 'status':
      return send({ ok: true, version: '0.1.0', protocol: 1, session, screen: { width: 1366, height: 768, scale: 1 }, cursor: { x: 100, y: 200 }, ms: 0.4 });
    case 'probe':
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      return send({
        ok: true, ...frameHeader(), session, frameId: FRAME_ID, screenHash: SCREEN_HASH,
        changed: true, ms: 1.2,
      });
    case 'capture': {
      if (!okSession) return send({ ok: false, error: { code: 'GUI_NEEDS_USER', message: SESSION_ZERO.reason }, session });
      const includeImage = req.includeImage !== false;
      if (mode === 'big-frame') {
        const { width, height, payload } = await bigFrame();
        return send({
          ok: true, ...frameHeader(), width, height, format: 'png', mimeType: 'image/png', quality: 75,
          encodedBytes: includeImage ? payload.length : 0, screenHash: SCREEN_HASH, frameId: FRAME_ID, changed: true,
          dirtyRects: [{ x: 0, y: 0, width, height }], source: 'dxgi', cached: false, includeImage,
          hasPayload: includeImage, payloadBytes: includeImage ? payload.length : 0,
          captureMs: 4.2, encodeMs: 6.1, totalMs: 10.5, session, ms: 12,
        }, includeImage ? payload : undefined);
      }
      return send({
        ok: true, ...frameHeader(), width: 1366, height: 768, format: 'jpeg', mimeType: 'image/png', quality: 75,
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
      return send({ ok: true, armed: true, explicit: true, triggered: false, reason: 'none', available: true, escWindowMs: 1000, mouseDeadzonePx: 12, note: null, ms: 0.3 });
    case 'interrupt_disarm': {
      const triggered = mode === 'interrupt';
      return send({ ok: true, armed: false, explicit: false, triggered, reason: triggered ? 'esc_double' : 'none', available: true, escWindowMs: 1000, mouseDeadzonePx: 12, note: null, ms: 0.2 });
    }
    case 'interrupt_status': {
      const triggered = mode === 'interrupt';
      return send({ ok: true, armed: true, explicit: true, triggered, reason: triggered ? 'esc_double' : 'none', available: true, escWindowMs: 1000, mouseDeadzonePx: 12, note: null, ms: 0.2 });
    }
    case 'release_all':
      return send({ ok: true, released: 259, ms: 0.6 });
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
