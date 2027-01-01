// Phase 4: hybrid reflex architecture (local find_color / uia_find fast paths + VLM planner).
// Covers normalized 0-1000 coordinate conversion (Gemini), CLICK_COLOR / CLICK_UIA parsing,
// local reflex execution inside gui_run with only one VLM call, hand-back to the VLM on
// not_found / window_changed / max, sensitive-label and IsPassword guards, GUI_PAUSED and
// GUI_USER_INTERRUPTED handling, telemetry and the WindowsNativeDriver helper plumbing.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, test } from 'node:test';

const home = mkdtempSync(path.join(os.tmpdir(), 'brc-gui-reflex-'));
process.env.BRC_HOME = home;
process.env.BRC_GUI_PAUSE_POLL_MS = '5';
for (const key of ['BRC_GUI_ENABLED', 'BRC_GUI_RUN', 'BRC_GUI_ALLOW_SENSITIVE', 'BRC_GUI_STREAMING', 'BRC_GUI_PLANNER',
  'BRC_GUI_VLM_BASE_URL', 'BRC_GUI_VLM_MODEL', 'BRC_GUI_VLM_API_KEY', 'BRC_GUI_VLM_COORD_SPACE', 'BRC_GUI_OBSERVE', 'BRC_GUI_ACT',
  'FAKE_GUI_HELPER_MODE', 'FAKE_GUI_HELPER_FIND_MODE', 'FAKE_GUI_HELPER_UIA_MODE', 'FAKE_GUI_HELPER_LOG']) {
  delete process.env[key];
}
// Shorten the bounded post-click settle wait so the regression tests stay fast.
process.env.BRC_GUI_REFLEX_SETTLE_MS = '40';
process.env.BRC_GUI_REFLEX_SETTLE_POLL_MS = '5';

const fixture = fileURLToPath(new URL('./fixtures/fake-gui-helper.mjs', import.meta.url));
const { callTool } = await import('../dist/dispatcher.js');
const { configManager } = await import('../dist/core/config-manager.js');
const { setGuiBackend } = await import('../dist/runtime/gui-drivers/index.js');
const { WindowsNativeDriver } = await import('../dist/runtime/gui-drivers/windows-native-driver.js');
const { runGuiLoop, medianMs, guiReflexSettleConfig, isSameReflexFrame, isSameReflexPoint, isStaleReflexScan, GUI_FALSE_DONE_GUARD, buildUiaNotFoundFeedback } = await import('../dist/runtime/gui-loop.js');
const { resetGuiRunner } = await import('../dist/runtime/gui-runner.js');
const { setGuiPlanner, OpenAiCompatibleGuiPlanner, createGuiPlannerFromEnv } = await import('../dist/runtime/gui-planner.js');
const { GuiLineStreamParser, parseGuiLineProtocol, parseClickColorLine, parseClickUiaLine, GUI_REFLEX_LIMITS } = await import('../dist/runtime/gui-line-parser.js');
const { resolveGuiCoordSpace, normalizeGuiCoordSpaceOption, convertGuiActionCoords, convertGuiRoiCoords, observationScreenSize } = await import('../dist/runtime/gui-coords.js');
const { resolveGuiPolicy } = await import('../dist/runtime/gui-policy.js');
const { scanGuiReflexLabel } = await import('brc-shared');
const { AgentError } = await import('../dist/runtime/errors.js');

const drivers = [];

after(async () => {
  for (const driver of drivers) { try { driver.dispose(); } catch { /* ignore */ } }
  setGuiPlanner(null);
  setGuiBackend(null);
  resetGuiRunner();
  await configManager.close().catch(() => {});
  rmSync(home, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/** Scripted streaming planner: each call yields the next script (array of line-protocol lines). */
function scriptedPlanner(scripts, calls) {
  return {
    name: 'scripted-stream',
    async plan() { throw new Error('buffered plan() must not be used in these tests'); },
    async *planStream(input, options = {}) {
      const index = calls.plannerCalls.length;
      calls.plannerCalls.push({ at: Date.now(), step: input.step, coordSpace: options.coordSpace ?? null, systemPrompt: null });
      const script = scripts[Math.min(index, scripts.length - 1)];
      const lines = typeof script === 'function' ? script(input, options) : script;
      for (const line of lines) {
        if (options.signal?.aborted) throw options.signal.reason ?? new DOMException('Aborted.', 'AbortError');
        if (line && typeof line === 'object') { yield line; continue; }
        for (const event of parseGuiLineProtocol(String(line) + '\n', { maxActions: 50 })) yield event;
      }
    },
  };
}

function makeBackend(spec = {}) {
  const calls = { observe: [], execute: [], executeAt: [], release: 0, findColor: [], uiaFind: [], uiaList: [], interrupt: [], probe: [] };
  let obsCount = 0;
  let findIndex = 0;
  let clickCount = 0;
  let interruptPoll = 0;
  const state = { paused: false, triggered: false, resumeSeq: 0, reason: undefined, windowId: spec.windowId ?? 'win-1' };
  const backend = {
    id: 'fake-reflex',
    async capabilities() {
      return { driver: 'fake-reflex', platform: 'linux', status: 'ready', display: true, tree: false, image: true, input: true, permissions: 'granted' };
    },
    async observe(req = {}) {
      calls.observe.push(req);
      const idx = obsCount++;
      return {
        frameId: `f_${String(idx + 1).padStart(4, '0')}_frame`, screenHash: 'a'.repeat(63) + String(idx % 10),
        mode: 'image', requestedMode: req.mode ?? 'hybrid', driver: 'fake-reflex', platform: 'linux', windowId: state.windowId,
        screen: spec.screen ?? { width: 1366, height: 768 }, capturedAt: Date.now(),
      };
    },
    async execute(actions) {
      calls.executeAt.push({ at: Date.now(), actions });
      calls.execute.push(...actions);
      clickCount += actions.length;
      if (spec.onExecute) {
        const result = await spec.onExecute(actions, { calls, state, clickCount });
        if (result) return result;
      }
      return actions.map((action, i) => ({ index: i, action, ok: true, ms: 0.6 }));
    },
    async releaseAllInputs() { calls.release += 1; },
    async interruptStatus() {
      calls.interrupt.push(Date.now());
      interruptPoll += 1;
      if (spec.onInterrupt) {
        const override = spec.onInterrupt({ calls, state, poll: interruptPoll });
        if (override) return override;
      }
      return {
        armed: true, explicit: true, triggered: state.triggered, paused: state.paused, resumeSeq: state.resumeSeq,
        ...(state.reason ? { reason: state.reason } : {}), available: true,
      };
    },
  };
  if (spec.findColor !== null) {
    backend.findColor = async (request) => {
      calls.findColor.push(request);
      const index = findIndex++;
      if (spec.findColor) return spec.findColor(request, { calls, state, index });
      return { found: false, matches: [] };
    };
  }
  if (spec.uiaFind !== null) {
    backend.uiaFind = async (request) => {
      calls.uiaFind.push(request);
      if (spec.uiaFind) return spec.uiaFind(request, { calls, state });
      return { matches: [] };
    };
  }
  if (spec.uiaList) {
    backend.uiaList = async (request = {}) => {
      calls.uiaList.push(request);
      return spec.uiaList(request, { calls, state });
    };
  }
  if (spec.probe) {
    backend.probe = async () => {
      calls.probe.push(Date.now());
      if (spec.probe) return spec.probe({ calls, state, index: calls.probe.length - 1 });
      return { isPassword: false, windowId: state.windowId, capturedAt: Date.now() };
    };
  }
  return { backend, calls, state };
}

const colorMatch = (x, y, extra = {}) => ({
  found: true,
  matches: [{ x, y, pixels: 60, bbox: { x: x - 10, y: y - 10, width: 20, height: 20 } }],
  frameId: 'scan_frame', screenHash: 'h', source: 'dxgi', width: 1366, height: 768,
  windowId: 'win-1', isPassword: false, isPasswordKnown: true,
  ...extra,
});

const uiaMatch = (name = 'Save', extra = {}) => ({
  name, controlType: 'button', x: 100, y: 200, width: 80, height: 30, centerX: 140, centerY: 215, isPassword: false, enabled: true,
  ...extra,
});

// ---------------------------------------------------------------------------
// 1) coordSpace resolution + conversion
// ---------------------------------------------------------------------------

test('coordSpace auto detects Gemini endpoints and converts 0-1000 to screen pixels', () => {
  assert.equal(resolveGuiCoordSpace('auto', 'https://generativelanguage.googleapis.com/v1beta/openai'), 'normalized1000');
  assert.equal(resolveGuiCoordSpace(undefined, 'https://generativelanguage.googleapis.com/v1beta'), 'normalized1000');
  assert.equal(resolveGuiCoordSpace('auto', 'https://api.openai.com/v1'), 'pixel');
  assert.equal(resolveGuiCoordSpace('auto', 'http://127.0.0.1:11434/v1'), 'pixel');
  assert.equal(resolveGuiCoordSpace('pixel', 'https://generativelanguage.googleapis.com/v1beta'), 'pixel');
  assert.equal(resolveGuiCoordSpace('normalized1000', 'https://api.openai.com/v1'), 'normalized1000');
  assert.equal(normalizeGuiCoordSpaceOption('normalized1000'), 'normalized1000');
  assert.equal(normalizeGuiCoordSpaceOption('  PIXEL '), 'pixel');
  assert.equal(normalizeGuiCoordSpaceOption('bogus'), 'auto');
  assert.equal(normalizeGuiCoordSpaceOption(undefined), 'auto');

  const screen = { width: 1366, height: 768 };
  assert.deepEqual(convertGuiActionCoords({ type: 'click', x: 311, y: 419, button: 'left' }, 'normalized1000', screen),
    { type: 'click', x: 425, y: 322, button: 'left' });
  // pixel space and missing screen leave actions untouched
  assert.deepEqual(convertGuiActionCoords({ type: 'click', x: 311, y: 419, button: 'left' }, 'pixel', screen),
    { type: 'click', x: 311, y: 419, button: 'left' });
  assert.deepEqual(convertGuiActionCoords({ type: 'click', x: 311, y: 419, button: 'left' }, 'normalized1000', undefined),
    { type: 'click', x: 311, y: 419, button: 'left' });
  // 1000 clamps to the last pixel
  assert.deepEqual(convertGuiActionCoords({ type: 'move', x: 1000, y: 1000 }, 'normalized1000', screen), { type: 'move', x: 1365, y: 767 });
  // drag, scroll, double click
  assert.deepEqual(convertGuiActionCoords({ type: 'drag', fromX: 0, fromY: 0, toX: 500, toY: 500 }, 'normalized1000', screen),
    { type: 'drag', fromX: 0, fromY: 0, toX: 683, toY: 384 });
  assert.deepEqual(convertGuiActionCoords({ type: 'scroll', direction: 'down', amount: 500, x: 500, y: 500 }, 'normalized1000', screen),
    { type: 'scroll', direction: 'down', amount: 384, x: 683, y: 384 });
  assert.deepEqual(convertGuiActionCoords({ type: 'scroll', direction: 'right', amount: 500 }, 'normalized1000', screen),
    { type: 'scroll', direction: 'right', amount: 683 });
  assert.deepEqual(convertGuiActionCoords({ type: 'type', text: 'hi' }, 'normalized1000', screen), { type: 'type', text: 'hi' });
  assert.deepEqual(convertGuiActionCoords({ type: 'key', keys: 'enter' }, 'normalized1000', screen), { type: 'key', keys: 'enter' });
  // ROI conversion
  assert.deepEqual(convertGuiRoiCoords({ x: 100, y: 200, width: 300, height: 400 }, 'normalized1000', screen),
    { x: 137, y: 154, width: 410, height: 307 });
  assert.deepEqual(observationScreenSize({ screen: { width: 1366, height: 768 } }), { width: 1366, height: 768 });
  assert.deepEqual(observationScreenSize({ image: { width: 800, height: 600 } }), { width: 800, height: 600 });
});

test('policy and planner env expose BRC_GUI_VLM_COORD_SPACE', () => {
  assert.equal(resolveGuiPolicy({ guiEnabled: true }, { BRC_GUI_VLM_COORD_SPACE: 'pixel' }).coordSpace, 'pixel');
  const gemini = createGuiPlannerFromEnv({
    BRC_GUI_PLANNER: 'openai-compatible', BRC_GUI_VLM_BASE_URL: 'https://generativelanguage.googleapis.com/v1beta/openai',
    BRC_GUI_VLM_MODEL: 'gemini-2.5-flash', BRC_GUI_VLM_API_KEY: 'k',
  });
  assert.equal(gemini.coordSpace, 'normalized1000');
  const other = createGuiPlannerFromEnv({
    BRC_GUI_PLANNER: 'openai-compatible', BRC_GUI_VLM_BASE_URL: 'https://api.openai.com/v1',
    BRC_GUI_VLM_MODEL: 'gpt', BRC_GUI_VLM_API_KEY: 'k',
  });
  assert.equal(other.coordSpace, 'pixel');
  const forced = createGuiPlannerFromEnv({
    BRC_GUI_PLANNER: 'openai-compatible', BRC_GUI_VLM_BASE_URL: 'https://api.openai.com/v1',
    BRC_GUI_VLM_MODEL: 'gpt', BRC_GUI_VLM_API_KEY: 'k', BRC_GUI_VLM_COORD_SPACE: 'normalized1000',
  });
  assert.equal(forced.coordSpace, 'normalized1000');
});

async function startSseServer(linesByCall) {
  const state = { requests: [], call: 0 };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      let body = null;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { /* ignore */ }
      state.requests.push({ body });
      const lines = linesByCall(state.call++);
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      for (const line of lines) {
        res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: line + '\n' } }] })}\n\n`);
      }
      res.write('data: [DONE]\n\n');
      res.end();
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return { url: `http://127.0.0.1:${port}/chat/completions`, state, close: () => new Promise((resolve) => server.close(resolve)) };
}

test('Gemini SSE planner converts 0-1000 coordinates before the runner (311,419 -> 425,322)', async () => {
  const server = await startSseServer(() => ['C 311 419', 'DONE clicked']);
  try {
    const calls = { plannerCalls: [] };
    const planner = new OpenAiCompatibleGuiPlanner({
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
      model: 'gemini-2.5-flash', apiKey: 'test-key',
      fetchImpl: (url, init) => fetch(server.url, init),
    });
    assert.equal(planner.coordSpace, 'normalized1000');
    const { backend, calls: backendCalls } = makeBackend({ screen: { width: 1366, height: 768 } });
    const result = await runGuiLoop({ goal: 'click', maxSteps: 2, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'done');
    assert.deepEqual(backendCalls.execute, [{ type: 'click', x: 425, y: 322, button: 'left' }]);
    // The system prompt in normalized mode tells the model about 0-1000 coordinates.
    const systemMessage = server.state.requests[0].body.messages.find((m) => m.role === 'system');
    assert.match(systemMessage.content, /0 to 1000/);
    assert.match(systemMessage.content, /CLICK_COLOR/);
    assert.equal(calls.plannerCalls.length, 0);
  } finally {
    await server.close();
  }
});

test('non-Gemini SSE planner keeps pixel coordinates and sends the pixel prompt', async () => {
  const server = await startSseServer(() => ['C 311 419', 'DONE clicked']);
  try {
    const planner = new OpenAiCompatibleGuiPlanner({
      baseUrl: server.url.replace(/\/chat\/completions$/, ''),
      model: 'local-vlm', apiKey: 'test-key',
    });
    assert.equal(planner.coordSpace, 'pixel');
    const { backend, calls: backendCalls } = makeBackend({ screen: { width: 1366, height: 768 } });
    const result = await runGuiLoop({ goal: 'click', maxSteps: 2, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'done');
    assert.deepEqual(backendCalls.execute, [{ type: 'click', x: 311, y: 419, button: 'left' }]);
    const systemMessage = server.state.requests[0].body.messages.find((m) => m.role === 'system');
    assert.match(systemMessage.content, /Coordinates are pixels/);
  } finally {
    await server.close();
  }
});

test('normalized CLICK_COLOR ROI is converted to screen pixels on Gemini', async () => {
  const server = await startSseServer((call) => (call === 0 ? ['CLICK_COLOR 255,0,0 tol=20 roi=100,200,300,400 max=3'] : ['DONE']));
  try {
    const planner = new OpenAiCompatibleGuiPlanner({
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
      model: 'gemini-2.5-flash', apiKey: 'test-key',
      fetchImpl: (url, init) => fetch(server.url, init),
    });
    let n = 0;
    const { backend, calls: backendCalls } = makeBackend({
      screen: { width: 1366, height: 768 },
      findColor: () => (n++ < 1 ? colorMatch(500, 400) : { found: false, matches: [], windowId: 'win-1' }),
    });
    const result = await runGuiLoop({ goal: 'aim', maxSteps: 3, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'done');
    assert.deepEqual(backendCalls.findColor[0].roi, { x: 137, y: 154, width: 410, height: 307 });
    assert.deepEqual(backendCalls.findColor[0].rgb, [255, 0, 0]);
    assert.equal(backendCalls.findColor[0].tolerance, 20);
  } finally {
    await server.close();
  }
});

// ---------------------------------------------------------------------------
// 2) CLICK_COLOR / CLICK_UIA parser (strict, fail-closed)
// ---------------------------------------------------------------------------

test('CLICK_COLOR parser accepts defaults and full options', () => {
  assert.deepEqual(parseClickColorLine('CLICK_COLOR 255,0,0'), {
    rgb: [255, 0, 0], tolerance: 24, minPixels: 4, maxClicks: 10, clusterRadius: 8, prefer: 'largest',
  });
  assert.deepEqual(parseClickColorLine('CLICK_COLOR 12,34,56 tol=10 roi=1,2,300,400 min=9 max=50 radius=4 prefer=nearest_center'), {
    rgb: [12, 34, 56], tolerance: 10, minPixels: 9, maxClicks: 50, clusterRadius: 4, prefer: 'nearest_center',
    roi: { x: 1, y: 2, width: 300, height: 400 },
  });
  assert.equal(GUI_REFLEX_LIMITS.maxClicksCap, 50);
  const events = parseGuiLineProtocol('CLICK_COLOR 1,2,3 tol=5\nDONE ok');
  assert.equal(events.length, 2);
  assert.equal(events[0].type, 'reflex_color');
  assert.equal(events[1].type, 'done');
  assert.deepEqual(events[0].target.rgb, [1, 2, 3]);
});

test('CLICK_COLOR rejects malformed arguments fail-closed', () => {
  const invalidLines = [
    'CLICK_COLOR',
    'CLICK_COLOR 255,0',
    'CLICK_COLOR 300,0,0',
    'CLICK_COLOR 1,2,3,4',
    'CLICK_COLOR 1,2,3 tol=999',
    'CLICK_COLOR 1,2,3 tol=-1',
    'CLICK_COLOR 1,2,3 max=51',
    'CLICK_COLOR 1,2,3 max=0',
    'CLICK_COLOR 1,2,3 min=0',
    'CLICK_COLOR 1,2,3 radius=999',
    'CLICK_COLOR 1,2,3 bogus=1',
    'CLICK_COLOR 1,2,3 roi=1,2,3',
    'CLICK_COLOR 1,2,3 roi=1,2,0,4',
    'CLICK_COLOR 1,2,3 tol=1 tol=2',
    'CLICK_COLOR 1,2,3 prefer=closest',
    'CLICK_COLOR 1,2,3 tol',
    'CLICK_COLOR 1,2,3 =5',
  ];
  for (const line of invalidLines) {
    const events = parseGuiLineProtocol(`${line}\nC 1 1`);
    assert.equal(events.length, 1, line);
    assert.equal(events[0].type, 'invalid', line);
    assert.equal(events[0].code, 'INVALID_GUI_ACTION', line);
  }
  // A reflex line counts toward the per-step action cap.
  const parser = new GuiLineStreamParser({ maxActions: 1 });
  const events = [...parser.push('CLICK_COLOR 1,2,3\nCLICK_COLOR 4,5,6\n'), ...parser.end()];
  assert.equal(events[0].type, 'reflex_color');
  assert.equal(events[1].type, 'invalid');
  assert.equal(events[1].code, 'TOO_MANY_ACTIONS');
});

test('CLICK_UIA parser accepts quoted names and strict options', () => {
  assert.deepEqual(parseClickUiaLine('CLICK_UIA "Save"'), { name: 'Save', exact: false });
  assert.deepEqual(parseClickUiaLine('CLICK_UIA "Save As" type=Button exact=1'), { name: 'Save As', exact: true, controlType: 'Button' });
  assert.deepEqual(parseClickUiaLine("CLICK_UIA '파일 저장' type=Edit"), { name: '파일 저장', exact: false, controlType: 'Edit' });
  assert.deepEqual(parseClickUiaLine('CLICK_UIA "Say \\"hi\\""'), { name: 'Say "hi"', exact: false });
  assert.deepEqual(parseClickUiaLine('CLICK_UIA "OK" type=50000 exact=0'), { name: 'OK', exact: false, controlType: '50000' });
  const events = parseGuiLineProtocol('CLICK_UIA "Save" type=Button\nDONE saved');
  assert.equal(events[0].type, 'reflex_uia');
  assert.equal(events[0].target.name, 'Save');
  assert.equal(events[0].target.controlType, 'Button');
  assert.equal(events[1].type, 'done');
});

test('CLICK_UIA rejects malformed arguments fail-closed', () => {
  const invalidLines = [
    'CLICK_UIA',
    'CLICK_UIA Save',
    'CLICK_UIA "Save',
    'CLICK_UIA ""',
    'CLICK_UIA "   "',
    `CLICK_UIA "${'x'.repeat(300)}"`,
    'CLICK_UIA "Save" type=',
    'CLICK_UIA "Save" type=Bu tton',
    'CLICK_UIA "Save" exact=maybe',
    'CLICK_UIA "Save" bogus=1',
    'CLICK_UIA "Save" exact=1 exact=0',
  ];
  for (const line of invalidLines) {
    const events = parseGuiLineProtocol(`${line}\nC 1 1`);
    assert.equal(events.length, 1, line);
    assert.equal(events[0].type, 'invalid', line);
    assert.equal(events[0].code, 'INVALID_GUI_ACTION', line);
  }
});

test('scanGuiReflexLabel classifies Korean/English payment and destructive labels', () => {
  for (const label of ['결제하기', '삭제', '계좌이체', 'Delete file', 'Purchase now', 'Reset settings']) {
    const finding = scanGuiReflexLabel(label);
    assert.equal(finding.sensitive, true, label);
    assert.ok(finding.reasons.includes('gui_destructive_label'), label);
  }
  for (const label of ['Save', 'Cancel', '확인', '저장', 'Next >']) {
    assert.equal(scanGuiReflexLabel(label).sensitive, false, label);
  }
});

test('buildUiaNotFoundFeedback bounds names and respects allowSensitive/password masking', () => {
  const controls = [
    { name: '7', controlType: 'button', isPassword: false },
    { name: '결제하기', controlType: 'button', isPassword: false },
    { name: 'secret', controlType: 'edit', isPassword: true },
    ...Array.from({ length: 60 }, (_, i) => ({ name: `버튼${i}`, controlType: 'button', isPassword: false })),
  ];
  const normal = buildUiaNotFoundFeedback('equals', controls, { total: controls.length });
  assert.match(normal, /"7"/);
  assert.ok(!normal.includes('결제하기'));
  assert.ok(!normal.includes('secret'));
  assert.ok(normal.length < 500);
  assert.match(normal, /\(\+\d+ more\)/);
  const allowed = buildUiaNotFoundFeedback('equals', controls, { allowSensitive: true, total: controls.length });
  assert.match(allowed, /"결제하기"/);
  assert.ok(!allowed.includes('secret'));
  assert.match(buildUiaNotFoundFeedback('x', []), /no interactive controls/);
  assert.match(buildUiaNotFoundFeedback('x', [{ name: '결제하기', controlType: 'button' }]), /no clickable non-sensitive controls/);
});

// ---------------------------------------------------------------------------
// 3) hybrid loop: local reflex clicks, hand-back to VLM, guards, telemetry
// ---------------------------------------------------------------------------

test('CLICK_COLOR performs 12 local clicks inside ONE VLM call, then hands back to the VLM on not_found', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 tol=20 min=4 max=25'],
    ['DONE target cleared'],
  ], calls);
  const clock = { t: 1_000_000 };
  const now = () => clock.t;
  const { backend, calls: backendCalls } = makeBackend({
    screen: { width: 1366, height: 768 },
    findColor: (_request, { index }) => {
      clock.t += 7;
      return index < 12 ? colorMatch(100 + index * 10, 200) : { found: false, matches: [], windowId: 'win-1' };
    },
    onExecute: () => { clock.t += 2; return undefined; },
  });
  const result = await runGuiLoop({ goal: 'hit targets', maxSteps: 4, timeoutMs: 15_000, planner, backend, now });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 2, 'only 2 VLM calls: one plan + one after the reflex handed back');
  assert.equal(backendCalls.findColor.length, 13);
  assert.equal(backendCalls.execute.length, 12);
  assert.deepEqual(backendCalls.execute.map((a) => [a.x, a.y]), Array.from({ length: 12 }, (_, i) => [100 + i * 10, 200]));
  assert.equal(backendCalls.findColor[0].rgb[0], 255);
  assert.equal(backendCalls.findColor[0].tolerance, 20);
  assert.equal(backendCalls.findColor[0].minPixels, 4);
  assert.equal(backendCalls.findColor[0].maxResults, 1);
  // all 12 clicks happened before the second VLM call
  const lastClickAt = backendCalls.executeAt[backendCalls.executeAt.length - 1].at;
  assert.ok(lastClickAt <= calls.plannerCalls[1].at);
  // telemetry
  const timing = result.timing;
  assert.equal(timing.vlmCalls, 2);
  assert.equal(timing.reflexActions, 1);
  assert.equal(timing.reflexHits, 12);
  assert.equal(timing.reflexMisses, 1);
  assert.equal(timing.reflexTotalMs, 12 * 9, 'each reflex round trip measured 7ms find + 2ms click');
  assert.equal(timing.reflexMedianMs, 9);
  assert.equal(timing.actionsExecuted, 12);
  assert.equal(result.executedActions, 12);
  assert.equal(result.history.length, 2);
  assert.equal(result.history[0].ok, true);
  assert.match(result.history[0].actions[0], /^click_color\(255,0,0/);
  assert.match(result.history[0].actions[0], /12 click\(s\).*\[not_found\]/);
  assert.equal(result.history[0].timing.reflexHits, 12);
  assert.equal(result.history[0].timing.reflexMisses, 1);
  assert.equal(result.history[0].timing.vlmCalls, 1);
  assert.ok(result.history[0].timing.reflexMedianMs >= 0);
});

test('CLICK_UIA resolves a control and clicks it locally with 0 extra VLM calls', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([['CLICK_UIA "Save" type=Button', 'DONE saved']], calls);
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: () => ({ matches: [uiaMatch('Save')], windowId: 'win-1', windowMatched: true }),
  });
  const result = await runGuiLoop({ goal: 'save', maxSteps: 3, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 1, 'no extra VLM call for the UIA click');
  assert.equal(backendCalls.uiaFind.length, 1);
  assert.deepEqual(backendCalls.uiaFind[0], { name: 'Save', exact: false, controlType: 'Button', windowId: 'win-1', maxResults: 1 });
  assert.deepEqual(backendCalls.execute, [{ type: 'click', x: 140, y: 215, button: 'left' }]);
  assert.equal(result.timing.vlmCalls, 1);
  assert.equal(result.timing.reflexActions, 1);
  assert.equal(result.timing.reflexHits, 1);
  assert.equal(result.timing.reflexMisses, 0);
  assert.equal(result.history[0].timing.reflexHits, 1);
});

test('CLICK_UIA hands control back to the VLM when no control matches (one confirming DONE re-plan)', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "Missing"', 'DONE must not be read after a miss'],
    ['DONE replanned'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({ uiaFind: () => ({ matches: [], windowId: 'win-1', windowMatched: true }) });
  const result = await runGuiLoop({ goal: 'click missing', maxSteps: 5, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  // One VLM plan + the fresh re-plan that confirmed DONE (the immediate DONE was rejected once).
  assert.equal(calls.plannerCalls.length, 3);
  assert.equal(backendCalls.observe.length, 3);
  assert.equal(backendCalls.execute.length, 0);
  assert.equal(result.timing.reflexMisses, 1);
  assert.equal(result.timing.reflexHits, 0);
  assert.match(result.history[0].actions[0], /click_uia\("Missing"\) \[not_found\]/);
  assert.match(result.history[0].note, /No visible enabled control/);
  assert.equal(result.history[1].doneRejected, true);
  assert.match(result.history[1].note, /DONE was not accepted/);
  assert.equal(result.reason, 'replanned');
});

test('CLICK_UIA blocks sensitive labels, sensitive matched controls and password fields', async () => {
  // 1) The requested label itself is sensitive: uiaFind is never called.
  {
    const calls = { plannerCalls: [] };
    const planner = scriptedPlanner([['CLICK_UIA "결제하기"', 'DONE']], calls);
    const { backend, calls: backendCalls } = makeBackend({ uiaFind: () => ({ matches: [uiaMatch('결제하기')], windowId: 'win-1' }) });
    const result = await runGuiLoop({ goal: 'pay', maxSteps: 2, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'escalated');
    assert.equal(result.escalationCode, 'GUI_CONFIRMATION_REQUIRED');
    assert.equal(backendCalls.uiaFind.length, 0);
    assert.equal(backendCalls.execute.length, 0);
  }
  // 2) The matched control's real name is sensitive even though the request label was generic.
  {
    const calls = { plannerCalls: [] };
    const planner = scriptedPlanner([['CLICK_UIA "Continue"']], calls);
    const { backend, calls: backendCalls } = makeBackend({ uiaFind: () => ({ matches: [uiaMatch('삭제하기')], windowId: 'win-1' }) });
    const result = await runGuiLoop({ goal: 'continue', maxSteps: 2, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'escalated');
    assert.equal(result.escalationCode, 'GUI_CONFIRMATION_REQUIRED');
    assert.equal(backendCalls.execute.length, 0);
    assert.match(result.reason, /gui_destructive_label/);
  }
  // 3) UIA IsPassword flag on the control blocks the click.
  {
    const calls = { plannerCalls: [] };
    const planner = scriptedPlanner([['CLICK_UIA "Code"']], calls);
    const { backend, calls: backendCalls } = makeBackend({ uiaFind: () => ({ matches: [uiaMatch('Code', { isPassword: true })], windowId: 'win-1' }) });
    const result = await runGuiLoop({ goal: 'x', maxSteps: 2, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'escalated');
    assert.equal(result.escalationCode, 'GUI_CONFIRMATION_REQUIRED');
    assert.equal(backendCalls.execute.length, 0);
    assert.equal(backendCalls.uiaFind.length, 1);
    assert.match(result.reason, /password field/);
  }
  // 4) With allowSensitive=true the owner approved the click.
  {
    const calls = { plannerCalls: [] };
    const planner = scriptedPlanner([['CLICK_UIA "결제하기"', 'DONE paid']], calls);
    const { backend, calls: backendCalls } = makeBackend({ uiaFind: () => ({ matches: [uiaMatch('결제하기')], windowId: 'win-1' }) });
    const result = await runGuiLoop({ goal: 'pay', maxSteps: 2, timeoutMs: 10_000, planner, backend, allowSensitive: true });
    assert.equal(result.status, 'done');
    assert.equal(backendCalls.execute.length, 1);
  }
});

test('CLICK_COLOR stops when a password field is focused without allowSensitive', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=10'],
    ['DONE replanned'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    findColor: () => colorMatch(400, 300, { isPassword: true }),
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 0);
  assert.equal(result.timing.reflexMisses, 1);
  assert.match(result.history[0].actions[0], /\[sensitive\]/);
  assert.equal(calls.plannerCalls.length, 2);
});

test('colour reflex stops at the max safety cap and returns control to the VLM', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 0,255,0 max=3'],
    ['DONE capped'],
  ], calls);
  let n = 0;
  const { backend, calls: backendCalls } = makeBackend({
    // Each scan sees a freshly repainted frame (frameId changes), so the debounce does not fire.
    findColor: () => colorMatch(200 + (n++) * 5, 150, { frameId: `scan_${n}` }),
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 3);
  assert.equal(backendCalls.findColor.length, 3);
  assert.equal(result.timing.reflexHits, 3);
  assert.equal(result.timing.reflexMisses, 0);
  assert.match(result.history[0].actions[0], /3 click\(s\).*\[max\]/);
  assert.equal(calls.plannerCalls.length, 2);
});

test('reflex halts immediately on GUI_PAUSED and resumes with a fresh VLM plan', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=10'],
    ['DONE resumed'],
  ], calls);
  /** @type {{ paused: boolean; resumeSeq: number }} */
  const pauseState = { paused: false, resumeSeq: 0 };
  let pollsAfterPause = 0;
  const { backend, calls: backendCalls } = makeBackend({
    // Every target click repaints the frame (new frameId) at the same colour hotspot.
    findColor: (_request, { index }) => colorMatch(300, 300, { frameId: `scan_${index}` }),
    onExecute: (_actions, { clickCount }) => {
      if (clickCount >= 2) pauseState.paused = true; // [일시정지] pressed right after the 2nd click
      return undefined;
    },
    onInterrupt: () => {
      if (!pauseState.paused) return undefined;
      pollsAfterPause += 1;
      if (pollsAfterPause >= 2) {
        // [재개] resumes control: pending reflex rule is dropped, the loop re-observes.
        pauseState.paused = false;
        pauseState.resumeSeq += 1;
      }
      return { armed: true, explicit: true, triggered: false, paused: pauseState.paused, resumeSeq: pauseState.resumeSeq, available: true };
    },
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 2, 'the pending reflex rule must be dropped on pause (no click during pause)');
  assert.equal(result.timing.pauses, 1);
  assert.equal(calls.plannerCalls.length, 2, 'resume re-observes and re-plans');
  assert.equal(backendCalls.observe.length, 2);
  assert.equal(result.timing.reflexHits, 2);
  assert.equal(result.history[0].timing.vlmCalls, 1, 'the resumed step re-planned with one fresh VLM call');
  assert.equal(result.reason, 'resumed');
});

test('reflex halts on GUI_USER_INTERRUPTED, releases inputs and never retries', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([['CLICK_COLOR 255,0,0 max=10'], ['DONE must not be called']], calls);
  const { backend, calls: backendCalls } = makeBackend({
    findColor: (_request, { index }) => colorMatch(300, 300, { frameId: `scan_${index}` }),
    onExecute: (_actions, { clickCount }) => {
      if (clickCount >= 2) throw new AgentError('GUI_USER_INTERRUPTED', 'The local user interrupted GUI control (esc_double); the batch was aborted and held inputs were released.');
      return undefined;
    },
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'interrupted');
  assert.equal(result.escalationCode, 'GUI_USER_INTERRUPTED');
  assert.equal(calls.plannerCalls.length, 1, 'no retry after a local takeover');
  assert.equal(backendCalls.findColor.length, 2);
  assert.ok(backendCalls.execute.length === 2);
  assert.ok(backendCalls.release >= 1);
});

test('reflex halts when the foreground window changes mid-reflex and hands back to the VLM', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=10'],
    ['DONE replanned after window change'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    findColor: (_request, { index }) => colorMatch(300 + index * 10, 300, { windowId: index === 0 ? 'win-1' : 'win-2' }),
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 1, 'the reflex must stop as soon as the active window changes');
  assert.equal(backendCalls.findColor.length, 2);
  assert.equal(result.timing.reflexHits, 1);
  assert.equal(result.timing.reflexMisses, 1);
  assert.match(result.history[0].actions[0], /\[window_changed\]/);
  assert.match(result.history[0].note, /active window changed/);
  assert.equal(calls.plannerCalls.length, 2);
});

test('reflex directives fall back to the VLM when the driver has no local reflex', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=5', 'CLICK_UIA "Save"'],
    ['DONE replanned'],
  ], calls);
  const { backend, state } = makeBackend({ findColor: null, uiaFind: null });
  assert.equal(typeof backend.findColor, 'undefined');
  const result = await runGuiLoop({ goal: 'x', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 2);
  assert.equal(result.timing.reflexMisses, 1);
  assert.equal(result.timing.reflexHits, 0);
  assert.match(result.history[0].actions[0], /click_color/);
  assert.equal(state.paused, false);
});

test('runGuiLoop passes the policy coordSpace through to planStream', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([['DONE ok']], calls);
  const { backend } = makeBackend({});
  const result = await runGuiLoop({ goal: 'x', maxSteps: 2, timeoutMs: 10_000, planner, backend, coordSpace: 'normalized1000' });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls[0].coordSpace, 'normalized1000');
});

// ---------------------------------------------------------------------------
// 3b) duplicate-click guard + reflex stale policy (same-window repaint vs window change)
// ---------------------------------------------------------------------------

test('settle config clamps env overrides and frame/point/stale-scan helpers work on the 8px content hash rule', () => {
  assert.deepEqual(guiReflexSettleConfig({}), { pollMs: 16, capMs: 200 });
  assert.deepEqual(guiReflexSettleConfig({ BRC_GUI_REFLEX_SETTLE_MS: '5000', BRC_GUI_REFLEX_SETTLE_POLL_MS: '0' }), { pollMs: 1, capMs: 1000 });
  assert.deepEqual(guiReflexSettleConfig({ BRC_GUI_REFLEX_SETTLE_MS: 'nope', BRC_GUI_REFLEX_SETTLE_POLL_MS: '-3' }), { pollMs: 1, capMs: 200 });
  assert.equal(isSameReflexFrame({ frameId: 'f1', screenHash: 'a' }, { frameId: 'f1', screenHash: 'b' }), true);
  assert.equal(isSameReflexFrame({ frameId: 'f1' }, { frameId: 'f2' }), false);
  assert.equal(isSameReflexFrame({ screenHash: 'a' }, { screenHash: 'a' }), true);
  assert.equal(isSameReflexFrame({}, { frameId: 'f1' }), undefined);
  assert.equal(isSameReflexPoint(100, 100, 100, 100), true);
  assert.equal(isSameReflexPoint(108, 100, 100, 100), true, 'exactly 8px is inside the radius');
  assert.equal(isSameReflexPoint(109, 100, 100, 100), false);
  assert.equal(isSameReflexPoint(106, 106, 100, 100), false, 'diagonal 8.49px is outside');
  // A scan is stale only when the content hash AND the point are both unchanged.
  const anchor = { x: 700, y: 200, frameId: 'f_1', screenHash: 'a'.repeat(64) };
  assert.equal(isStaleReflexScan({ frameId: 'f_1', screenHash: 'a'.repeat(64) }, 703, 201, anchor), true, 'same frame + same spot');
  assert.equal(isStaleReflexScan({ frameId: 'f_2', screenHash: 'b'.repeat(64) }, 700, 200, anchor), false, 'repainted frame at the same spot is fresh content');
  assert.equal(isStaleReflexScan({ frameId: 'f_1', screenHash: 'a'.repeat(64) }, 709, 200, anchor), false, 'moved target is fresh content');
  assert.equal(isStaleReflexScan({}, 700, 200, anchor), true, 'no frame identity cannot prove a repaint');
});

test('CLICK_COLOR does not duplicate a click when the cached frame is still unchanged after the click', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 tol=20 max=10'],
    ['DONE replanned after the unchanged screen'],
  ], calls);
  const frozen = { frameId: 'f_frozen_frame', screenHash: 's'.repeat(64) };
  const clock = { t: 1_000_000 };
  const { backend, calls: backendCalls } = makeBackend({
    screen: { width: 1366, height: 768 },
    // Cursor-only DXGI presents report changed:true on a pixel-identical frame (the bc605b2 trap);
    // the settle must rely on the scanned frame hash only and still stop after the bounded window.
    probe: () => ({ isPassword: false, windowId: 'win-1', frameId: frozen.frameId, screenHash: frozen.screenHash, changed: true, capturedAt: Date.now() }),
    // find_color keeps returning the cached pre-click frame with the same hotspot
    findColor: () => { clock.t += 7; return colorMatch(500, 400, frozen); },
    onExecute: () => { clock.t += 2; return undefined; },
  });
  const result = await runGuiLoop({ goal: 'hit targets', maxSteps: 4, timeoutMs: 15_000, planner, backend, now: () => clock.t });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 1, 'the cached pre-click frame must never cause a second click on the same spot');
  assert.ok(backendCalls.findColor.length >= 3, `the reflex kept polling find_color until the settle window expired (${backendCalls.findColor.length} scans)`);
  assert.equal(result.timing.reflexHits, 1);
  assert.equal(result.timing.reflexMisses, 1);
  assert.equal(result.timing.reflexTotalMs, 9, 'settle polls are excluded from the reflex find+click latency');
  assert.match(result.history[0].actions[0], /^click_color\(255,0,0/);
  assert.match(result.history[0].actions[0], /1 click\(s\).*\[unchanged\]/);
  assert.match(result.history[0].note, /did not change after the reflex click/);
  assert.equal(calls.plannerCalls.length, 2, 'the burst stopped and handed control back to the VLM');
});

test('CLICK_COLOR resumes the next target on the first scan after a click when the repaint already arrived', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 tol=20 max=10'],
    ['DONE cleared'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    screen: { width: 1366, height: 768 },
    // probe() reports changed:true (cursor-only presents) but the frame hash decides.
    probe: () => ({ isPassword: false, windowId: 'win-1', changed: true, capturedAt: Date.now() }),
    findColor: (_request, { index }) => {
      if (index === 0) return colorMatch(300, 200, { frameId: 'f_first', screenHash: 'a'.repeat(64) });
      if (index === 1) return colorMatch(700, 200, { frameId: 'f_second', screenHash: 'b'.repeat(64) });
      return { found: false, matches: [], windowId: 'win-1' };
    },
  });
  const result = await runGuiLoop({ goal: 'hit targets', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.deepEqual(backendCalls.execute.map((a) => [a.x, a.y]), [[300, 200], [700, 200]]);
  assert.equal(backendCalls.findColor.length, 3, 'the already-repainted frame is clicked without extra settle polls');
  assert.equal(result.timing.reflexHits, 2);
  assert.equal(result.timing.reflexMisses, 1);
  assert.match(result.history[0].actions[0], /2 click\(s\).*\[not_found\]/);
  assert.equal(calls.plannerCalls.length, 2);
});

test('bc605b2 regression: changed:true on pixel-identical presents does not end the burst; the repaint 2-3 polls later keeps clicking in the SAME burst', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 tol=20 max=10'],
    ['DONE cleared'],
  ], calls);
  // targets: (300,200)/f_1 -> (700,200)/f_2 -> (900,300)/f_3 -> gone. After each click two scans
  // still return the cached clicked frame (the DXGI peek reported changed:true in between), the
  // third scan is the real repaint with the next target.
  const scans = [
    [300, 200, 'f_1'], [300, 200, 'f_1'], [300, 200, 'f_1'],
    [700, 200, 'f_2'], [705, 200, 'f_2'], [702, 200, 'f_2'],
    [900, 300, 'f_3'], [900, 302, 'f_3'], [903, 300, 'f_3'],
    null,
  ];
  const { backend, calls: backendCalls } = makeBackend({
    screen: { width: 1366, height: 768 },
    // probe() claims a new desktop frame was presented on every poll, yet the content is identical.
    probe: () => ({ isPassword: false, windowId: 'win-1', frameId: 'f_1', screenHash: 'a'.repeat(64), changed: true, capturedAt: Date.now() }),
    findColor: (_request, { index }) => {
      const scan = scans[Math.min(index, scans.length - 1)];
      if (!scan) return { found: false, matches: [], windowId: 'win-1', frameId: 'f_4', screenHash: 'd'.repeat(64) };
      return colorMatch(scan[0], scan[1], { frameId: scan[2], screenHash: scan[2].padEnd(64, scan[2][2]) });
    },
  });
  const result = await runGuiLoop({ goal: 'hit targets', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.deepEqual(backendCalls.execute.map((a) => [a.x, a.y]), [[300, 200], [700, 200], [900, 300]],
    'all three targets are clicked inside the one CLICK_COLOR burst, none repeated on a stale frame');
  assert.equal(backendCalls.findColor.length, scans.length);
  assert.equal(result.timing.vlmCalls, 2, 'one VLM plan for the burst + one closing plan, not one per target');
  assert.equal(result.timing.reflexActions, 1);
  assert.equal(result.timing.reflexHits, 3);
  assert.equal(result.timing.reflexMisses, 1);
  assert.equal(calls.plannerCalls.length, 2);
  assert.match(result.history[0].actions[0], /3 click\(s\).*\[not_found\]/);
});

test('CLICK_COLOR settle timeout with the same frameId/screenHash and centroid <= 8px ends with [unchanged] and 0 duplicate clicks', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=10'],
    ['DONE replanned'],
  ], calls);
  const frozen = { frameId: 'f_frozen', screenHash: 'f'.repeat(64) };
  const { backend, calls: backendCalls } = makeBackend({
    screen: { width: 1366, height: 768 },
    probe: () => ({ isPassword: false, windowId: 'win-1', frameId: frozen.frameId, screenHash: frozen.screenHash, changed: true, capturedAt: Date.now() }),
    // Every scan after the click returns the same content hash within the 8px debounce radius.
    findColor: (_request, { index }) => colorMatch(600 + (index === 0 ? 0 : (index % 2) * 6), 350 - (index % 2) * 5, frozen),
  });
  const started = Date.now();
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  const elapsed = Date.now() - started;
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 1, 'exactly one click: the unchanged frame is never clicked twice');
  assert.ok(backendCalls.findColor.length >= 3, `settle polled find_color until the 40ms cap (${backendCalls.findColor.length} scans)`);
  assert.ok(elapsed >= 30 && elapsed < 2000, `bounded settle wait (${elapsed}ms for a 40ms cap, not an unbounded spin)`);
  assert.equal(result.timing.reflexHits, 1);
  assert.equal(result.timing.reflexMisses, 1);
  assert.match(result.history[0].actions[0], /1 click\(s\).*\[unchanged\]/);
  assert.match(result.history[0].note, /did not change after the reflex click/);
  assert.equal(calls.plannerCalls.length, 2, 'control returns to the VLM after the bounded settle expires');
});

test('a changed frameId at the same hotspot allows the next CLICK_COLOR click', async () => {
  // Same hotspot coordinate but a changed frameId (the screen really repainted): the click proceeds.
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=2'],
    ['DONE capped'],
  ], calls);
  let n = 0;
  const { backend, calls: backendCalls } = makeBackend({
    screen: { width: 1366, height: 768 },
    probe: () => ({ isPassword: false, windowId: 'win-1', changed: true, capturedAt: Date.now() }),
    findColor: () => colorMatch(500, 400, { frameId: `f_${n++}`, screenHash: 'c'.repeat(64) }),
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 2);
  assert.equal(result.timing.reflexHits, 2);
  assert.match(result.history[0].actions[0], /2 click\(s\).*\[max\]/);
});

test('a same-window frame repaint during VLM inference does not staleRetry a CLICK_COLOR plan', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_COLOR 255,0,0 max=1'],
    ['DONE after reflex'],
  ], calls);
  let scan = 0;
  const { backend, calls: backendCalls } = makeBackend({
    // The frame repainted while the VLM was thinking, but the active window is the same.
    probe: () => ({ isPassword: false, windowId: 'win-1', frameId: 'f_changed_while_thinking', screenHash: 'z'.repeat(64), changed: true, capturedAt: Date.now() }),
    findColor: () => colorMatch(400 + (scan++) * 20, 300, { frameId: `scan_frame_${scan}`, windowId: 'win-1' }),
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(result.timing.staleRetries, 0, 'CLICK_COLOR re-scans the live frame, so a same-window repaint is not stale');
  assert.equal(calls.plannerCalls.length, 2, 'one VLM plan + one after the reflex handed back (no redundant retry)');
  assert.equal(backendCalls.observe.length, 2);
  assert.equal(backendCalls.execute.length, 1);
  assert.equal(result.history[0].staleRetry, undefined);
});

test('a same-window frame repaint during VLM inference does not staleRetry a CLICK_UIA plan', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "Save" type=Button', 'DONE saved'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    probe: () => ({ isPassword: false, windowId: 'win-1', frameId: 'f_changed_while_thinking', screenHash: 'z'.repeat(64), changed: true, capturedAt: Date.now() }),
    uiaFind: () => ({ matches: [uiaMatch('Save')], windowId: 'win-1', windowMatched: true }),
  });
  const result = await runGuiLoop({ goal: 'save', maxSteps: 3, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(result.timing.staleRetries, 0);
  assert.equal(calls.plannerCalls.length, 1, 'no redundant VLM re-plan for the same window');
  assert.equal(backendCalls.observe.length, 1);
  assert.equal(backendCalls.execute.length, 1);
});

test('a windowId change during VLM inference still aborts a CLICK_COLOR plan with GUI_STALE_STATE', async () => {
  const calls = { plannerCalls: [] };
  // The last script is repeated for every call: even the retry re-plans a CLICK_COLOR while the
  // active window keeps changing, which must escalate instead of clicking in the wrong window.
  const planner = scriptedPlanner([['CLICK_COLOR 255,0,0 max=5']], calls);
  const { backend, calls: backendCalls } = makeBackend({
    probe: () => ({ isPassword: false, windowId: 'win-2', frameId: 'f_other', changed: false, capturedAt: Date.now() }),
    findColor: () => colorMatch(300, 300, { windowId: 'win-1' }),
  });
  const result = await runGuiLoop({ goal: 'aim', maxSteps: 3, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'escalated');
  assert.equal(result.escalationCode, 'GUI_STALE_STATE');
  assert.match(result.reason, /active window changed/i);
  assert.equal(backendCalls.execute.length, 0, 'nothing was clicked after the active window changed');
  assert.equal(backendCalls.findColor.length, 0);
  assert.equal(result.timing.staleRetries, 1);
  assert.equal(calls.plannerCalls.length, 2, 'one retry re-plan, then escalation');
  assert.equal(backendCalls.observe.length, 2);
  assert.equal(result.history[0].error, 'GUI_STALE_STATE');
});

test('a same-window frame repaint during VLM inference still staleRetries a fixed click(x, y) plan', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['C 10 20', 'DONE first'],
    ['C 11 22', 'DONE replanned'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    probe: () => ({ isPassword: false, windowId: 'win-1', frameId: 'f_new_frame', screenHash: 'z'.repeat(64), changed: true, capturedAt: Date.now() }),
  });
  const result = await runGuiLoop({ goal: 'click', maxSteps: 2, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(result.timing.staleRetries, 1, 'fixed coordinates keep the strict frame check');
  assert.equal(calls.plannerCalls.length, 2);
  assert.equal(backendCalls.observe.length, 2);
  assert.deepEqual(backendCalls.execute, [{ type: 'click', x: 11, y: 22, button: 'left' }]);
  assert.equal(result.history[0].staleRetry, true);
});

test('medianMs computes the median for odd and even samples', () => {
  assert.equal(medianMs([5]), 5);
  assert.equal(medianMs([3, 1, 2]), 2);
  assert.equal(medianMs([4, 1, 3, 2]), 2.5);
  assert.equal(medianMs([]), undefined);
  assert.equal(medianMs([10, 2, 8]), 8);
});

// ---------------------------------------------------------------------------
// 3c) [not_found] feedback, false-DONE guard, UIA control summary and UIA batching
// ---------------------------------------------------------------------------

test('CLICK_UIA [not_found] feedback lists bounded, masked, non-sensitive foreground control names', async () => {
  const calls = { plannerCalls: [] };
  const seenInputs = [];
  const planner = scriptedPlanner([
    (input) => { seenInputs.push(input); return ['CLICK_UIA "equals"']; },
    (input) => { seenInputs.push(input); return ['DONE done']; },
    (input) => { seenInputs.push(input); return ['DONE done']; },
  ], calls);
  const controls = [
    { name: '7', controlType: 'button', isPassword: false },
    { name: '더하기', controlType: 'button', isPassword: false },
    { name: '일치', controlType: 'button', isPassword: false },
    { name: 'secret123', controlType: 'edit', isPassword: true },
    { name: '결제하기', controlType: 'button', isPassword: false },
    ...Array.from({ length: 40 }, (_, i) => ({ name: `항목 ${i}`, controlType: 'button', isPassword: false })),
  ];
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: () => ({ matches: [], windowId: 'win-1', windowMatched: true }),
    uiaList: () => ({ controls, windowId: 'win-1', windowTitle: 'Calculator', windowMatched: true, total: controls.length, truncated: false }),
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 5, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  const note = result.history[0].note;
  assert.match(note, /No visible enabled control matches "equals"/);
  assert.match(note, /Foreground controls:/);
  assert.match(note, /\[button\] "7"/);
  assert.match(note, /\[button\] "더하기"/);
  assert.match(note, /\[button\] "일치"/);
  assert.ok(!note.includes('secret123'), 'password fields are never listed in the feedback');
  assert.ok(!note.includes('결제하기'), 'sensitive labels are filtered out of the feedback');
  assert.ok(!note.includes('항목 39'), 'the name list is bounded');
  assert.match(note, /\(\+\d+ more\)/);
  assert.ok(note.length <= 500, `feedback stays within the history note budget (${note.length})`);
  // The next VLM turn sees the feedback in history AND the fresh observation's uiaControls.
  assert.ok(seenInputs[1].history[0].note.includes('[button] "일치"'));
  assert.equal(seenInputs[1].observation.uiaControls.controls[2].name, '일치');
  assert.ok(backendCalls.uiaList.some((request) => request.windowId === 'win-1' && request.maxControls === 48), 'the not_found feedback requested the bounded control list');
  // The immediate DONE was rejected once and confirmed after the fresh observation.
  assert.equal(calls.plannerCalls.length, 3);
  assert.equal(result.history[1].doneRejected, true);
  assert.match(result.history[1].note, /DONE was not accepted/);
});

test('false-DONE guard: a successful action after [not_found] clears the pending confirmation', async () => {
  const calls = { plannerCalls: [] };
  let find = 0;
  const planner = scriptedPlanner([
    ['CLICK_UIA "equals"'],
    ['CLICK_UIA "일치"', 'DONE solved'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: () => (find++ === 0
      ? { matches: [], windowId: 'win-1', windowMatched: true }
      : { matches: [uiaMatch('일치')], windowId: 'win-1', windowMatched: true }),
    uiaList: () => ({ controls: [{ name: '일치', controlType: 'button', isPassword: false }], windowId: 'win-1', windowMatched: true }),
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 5, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 2);
  assert.equal(backendCalls.execute.length, 1);
  assert.deepEqual([backendCalls.execute[0].x, backendCalls.execute[0].y], [140, 215]);
  assert.equal(result.history.length, 2);
  assert.equal(result.history[1].doneRejected, undefined);
});

test('false-DONE guard rejects at most GUI_FALSE_DONE_GUARD.maxRejectionsPerRun times (never loops forever)', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "Missing"'],
    ['DONE claimed'],
    ['CLICK_UIA "Missing"'],
    ['DONE claimed'],
    ['DONE claimed'],
    ['DONE claimed'],
  ], calls);
  const { backend } = makeBackend({ uiaFind: () => ({ matches: [], windowId: 'win-1', windowMatched: true }) });
  const result = await runGuiLoop({ goal: 'x', maxSteps: 8, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 5);
  assert.equal(result.history.filter((entry) => entry.doneRejected).length, 2);
  assert.equal(GUI_FALSE_DONE_GUARD.maxRejectionsPerRun, 2);
});

test('a buffered DONE in the same plan as a failed action is rejected once', async () => {
  // Buffered planner with a failing action + done:true in the same plan.
  const plans = [
    { actions: ['C 10 10'], done: true, note: 'claimed done' },
    { actions: [], done: true, note: 'confirmed done' },
  ];
  let call = 0;
  const planner = { name: 'buffered', plan: async () => plans[Math.min(call++, plans.length - 1)] };
  const { backend, calls: backendCalls } = makeBackend({
    onExecute: (actions) => actions.map((action, i) => ({ i, action, ok: false, ms: 1, error: 'action failed' })),
  });
  const result = await runGuiLoop({ goal: 'x', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(call, 2, 'the same-plan DONE was rejected and confirmed by a fresh re-plan');
  assert.equal(backendCalls.observe.length, 2);
  assert.equal(result.history[0].doneRejected, true);
  assert.match(result.history[0].note, /DONE was not accepted/);
  assert.equal(result.reason, 'confirmed done');
});

test('every observation carries a bounded, secret-safe UIA control summary for turn-1 localized names', async () => {
  const calls = { plannerCalls: [] };
  const seenInputs = [];
  const planner = scriptedPlanner([
    (input) => { seenInputs.push(input); return ['DONE ok']; },
  ], calls);
  const many = Array.from({ length: 80 }, (_, i) => ({ name: `버튼 ${i}`, controlType: 'button', isPassword: false }));
  const { backend, calls: backendCalls } = makeBackend({
    uiaList: () => ({
      controls: [{ name: 'secret123', controlType: 'edit', isPassword: true }, ...many],
      windowId: 'win-1', windowTitle: 'Notepad', windowMatched: true, total: 81,
    }),
  });
  const result = await runGuiLoop({ goal: 'x', maxSteps: 2, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.deepEqual(backendCalls.uiaList[0], { windowId: 'win-1', includeBounds: true, maxControls: 80 });
  const summary = seenInputs[0].observation.uiaControls;
  assert.equal(summary.windowTitle, 'Notepad');
  assert.equal(summary.windowMatched, true);
  assert.equal(summary.controls.length, 80, 'client-side count cap');
  assert.deepEqual(summary.controls[0], { name: '[password]', controlType: 'edit', isPassword: true });
  assert.ok(!JSON.stringify(summary).includes('secret123'), 'password names/values are never exposed');
  assert.ok(summary.controls.every((control) => control.name.length <= 80));
  assert.ok(!('value' in summary.controls[0]), 'control values are never present');
  assert.equal(result.observation.uiaControls.controls.length, 80);
});

test('CLICK_UIA batching: 4 UIA taps in ONE VLM turn execute in order with 0 extra VLM calls', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "7"', 'CLICK_UIA "더하기"', 'CLICK_UIA "8"', 'CLICK_UIA "일치"', 'DONE solved'],
  ], calls);
  const centers = { '7': [100, 300], '더하기': [200, 300], '8': [120, 300], '일치': [300, 400] };
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: (request) => {
      const point = centers[request.name];
      return point
        ? { matches: [uiaMatch(request.name, { centerX: point[0], centerY: point[1] })], windowId: 'win-1', windowMatched: true }
        : { matches: [], windowId: 'win-1', windowMatched: true };
    },
  });
  const result = await runGuiLoop({ goal: 'compute 7+8', maxSteps: 3, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 1, 'all four taps came from one streamed VLM reply');
  assert.equal(result.timing.vlmCalls, 1);
  assert.deepEqual(backendCalls.uiaFind.map((r) => r.name), ['7', '더하기', '8', '일치']);
  assert.deepEqual(backendCalls.execute.map((a) => [a.x, a.y]), [[100, 300], [200, 300], [120, 300], [300, 400]]);
  assert.ok(backendCalls.execute.every((a) => a.type === 'click' && a.button === 'left'));
  assert.equal(result.timing.reflexHits, 4);
  assert.equal(result.timing.reflexMisses, 0);
  assert.equal(result.history.length, 1);
  assert.equal(result.history[0].actions.length, 4);
  assert.ok(result.history[0].actions.every((summary) => /\[clicked\]/.test(summary)));
});

test('a single VLM turn can mix CLICK_UIA and input lines in order', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "7"', 'T "3"', 'K enter', 'DONE typed'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: () => ({ matches: [uiaMatch('7')], windowId: 'win-1', windowMatched: true }),
  });
  const result = await runGuiLoop({ goal: 'type', maxSteps: 3, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 1);
  assert.deepEqual(backendCalls.execute.map((a) => a.type), ['click', 'type', 'key']);
  assert.equal(backendCalls.execute[0].x, 140);
  assert.equal(backendCalls.execute[1].text, '3');
  assert.equal(backendCalls.execute[2].keys, 'enter');
});

test('CLICK_UIA batch stops at the first [not_found]: later lines are never executed', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "7"', 'CLICK_UIA "equals"', 'CLICK_UIA "8"', 'DONE solved'],
    ['CLICK_UIA "일치"', 'DONE solved'],
  ], calls);
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: (request) => {
      if (request.name === '7') return { matches: [uiaMatch('7', { centerX: 10, centerY: 20 })], windowId: 'win-1', windowMatched: true };
      if (request.name === '일치') return { matches: [uiaMatch('일치', { centerX: 30, centerY: 40 })], windowId: 'win-1', windowMatched: true };
      return { matches: [], windowId: 'win-1', windowMatched: true };
    },
    uiaList: () => ({ controls: [{ name: '일치', controlType: 'button', isPassword: false }], windowId: 'win-1', windowMatched: true }),
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 2);
  assert.deepEqual(backendCalls.uiaFind.map((r) => r.name), ['7', 'equals', '일치'], '"8" was never attempted after the miss');
  assert.deepEqual(backendCalls.execute.map((a) => [a.x, a.y]), [[10, 20], [30, 40]]);
  assert.equal(result.history[0].actions.length, 2);
  assert.match(result.history[0].actions[0], /\[clicked\]/);
  assert.match(result.history[0].actions[1], /\[not_found\]/);
  assert.match(result.history[0].note, /Foreground controls:.*"일치"/);
  assert.equal(result.timing.reflexHits, 2);
  assert.equal(result.timing.reflexMisses, 1);
});

test('CLICK_UIA batch stops immediately when the foreground window changes mid-batch', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "7"', 'CLICK_UIA "더하기"', 'CLICK_UIA "8"', 'DONE solved'],
    ['DONE replanned'],
  ], calls);
  let callsSeen = 0;
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: () => {
      callsSeen += 1;
      if (callsSeen === 1) return { matches: [uiaMatch('7', { centerX: 10, centerY: 20 })], windowId: 'win-1', windowMatched: true };
      return { matches: [], windowId: 'win-2', windowMatched: false };
    },
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(calls.plannerCalls.length, 2);
  assert.equal(backendCalls.uiaFind.length, 2, '"8" was never attempted after the window changed');
  assert.equal(backendCalls.execute.length, 1);
  assert.match(result.history[0].actions[1], /\[window_changed\]/);
  assert.equal(result.reason, 'replanned');
});

test('a CLICK_UIA batch drops its remaining lines on [일시정지] and resumes with a fresh plan', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([
    ['CLICK_UIA "7"', 'CLICK_UIA "더하기"', 'CLICK_UIA "8"', 'DONE solved'],
    ['DONE resumed'],
  ], calls);
  const pauseState = { paused: false, resumeSeq: 0 };
  let pollsAfterPause = 0;
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: (request) => ({ matches: [uiaMatch(request.name, { centerX: 10, centerY: 20 })], windowId: 'win-1', windowMatched: true }),
    onExecute: (_actions, { clickCount }) => {
      if (clickCount >= 1) pauseState.paused = true;
      return undefined;
    },
    onInterrupt: () => {
      if (!pauseState.paused) return undefined;
      pollsAfterPause += 1;
      if (pollsAfterPause >= 2) { pauseState.paused = false; pauseState.resumeSeq += 1; }
      return { armed: true, explicit: true, triggered: false, paused: pauseState.paused, resumeSeq: pauseState.resumeSeq, available: true };
    },
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'done');
  assert.equal(backendCalls.execute.length, 1, 'the pending lines of the batch were dropped on pause');
  assert.equal(result.timing.pauses, 1);
  assert.equal(calls.plannerCalls.length, 2, 'resume re-observes and re-plans');
  assert.equal(backendCalls.observe.length, 2);
  assert.equal(result.reason, 'resumed');
});

test('a CLICK_UIA batch halts on GUI_USER_INTERRUPTED, releases inputs and never retries', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([['CLICK_UIA "7"', 'CLICK_UIA "8"', 'DONE solved'], ['DONE must not be called']], calls);
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: (request) => ({ matches: [uiaMatch(request.name)], windowId: 'win-1', windowMatched: true }),
    onExecute: () => { throw new AgentError('GUI_USER_INTERRUPTED', 'The local user interrupted GUI control (esc_double); the batch was aborted and held inputs were released.'); },
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 4, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'interrupted');
  assert.equal(result.escalationCode, 'GUI_USER_INTERRUPTED');
  assert.equal(calls.plannerCalls.length, 1, 'no retry after a local takeover');
  assert.equal(backendCalls.uiaFind.length, 1);
  assert.ok(backendCalls.release >= 1);
});

test('a sensitive CLICK_UIA line in a batch blocks the remaining lines and escalates', async () => {
  const calls = { plannerCalls: [] };
  const planner = scriptedPlanner([['CLICK_UIA "7"', 'CLICK_UIA "결제하기"', 'CLICK_UIA "8"', 'DONE paid']], calls);
  const { backend, calls: backendCalls } = makeBackend({
    uiaFind: (request) => ({ matches: [uiaMatch(request.name)], windowId: 'win-1', windowMatched: true }),
  });
  const result = await runGuiLoop({ goal: 'solve', maxSteps: 3, timeoutMs: 10_000, planner, backend });
  assert.equal(result.status, 'escalated');
  assert.equal(result.escalationCode, 'GUI_CONFIRMATION_REQUIRED');
  assert.equal(backendCalls.execute.length, 1);
  assert.equal(backendCalls.uiaFind.length, 1, 'the sensitive line was rejected before uiaFind');
  assert.equal(result.history[0].executedBeforeRejection, 1);
});

test('line parser yields every CLICK_UIA line of a batch as its own reflex event', () => {
  const events = parseGuiLineProtocol('CLICK_UIA "7"\nCLICK_UIA "더하기"\nCLICK_UIA "8"\nCLICK_UIA "일치"\nDONE solved\n', { maxActions: 20 });
  assert.deepEqual(events.map((event) => event.type), ['reflex_uia', 'reflex_uia', 'reflex_uia', 'reflex_uia', 'done']);
  assert.deepEqual(events.slice(0, 4).map((event) => event.target.name), ['7', '더하기', '8', '일치']);
  const many = Array.from({ length: 12 }, (_, i) => `CLICK_UIA "${i}"`).join('\n') + '\nDONE ok\n';
  const batch = parseGuiLineProtocol(many, { maxActions: 20 });
  assert.equal(batch.filter((event) => event.type === 'reflex_uia').length, 12);
});

test('SSE planner streams a 12-line CLICK_UIA batch from ONE reply (default action cap covers it)', async () => {
  const names = Array.from({ length: 12 }, (_, i) => String(i + 1));
  const server = await startSseServer(() => [...names.map((name) => `CLICK_UIA "${name}"`), 'DONE solved']);
  try {
    const planner = new OpenAiCompatibleGuiPlanner({
      baseUrl: server.url.replace(/\/chat\/completions$/, ''), model: 'local-vlm', apiKey: 'test-key',
    });
    const { backend, calls: backendCalls } = makeBackend({
      screen: { width: 1366, height: 768 },
      uiaFind: (request) => ({ matches: [uiaMatch(request.name, { centerX: 50, centerY: 60 })], windowId: 'win-1', windowMatched: true }),
    });
    const result = await runGuiLoop({ goal: 'batch', maxSteps: 3, timeoutMs: 10_000, planner, backend });
    assert.equal(result.status, 'done');
    assert.equal(server.state.requests.length, 1, 'one VLM request carried the whole 12-line batch');
    assert.deepEqual(backendCalls.uiaFind.map((r) => r.name), names);
    assert.equal(backendCalls.execute.length, 12);
    assert.equal(result.timing.vlmCalls, 1);
  } finally {
    await server.close();
  }
});

// ---------------------------------------------------------------------------
// 4) gui_run via dispatcher: telemetry in _meta.guiTiming + policy coordSpace
// ---------------------------------------------------------------------------

test('gui_run exposes reflex telemetry in timing and _meta.guiTiming', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  process.env.BRC_GUI_RUN = '1';
  process.env.BRC_GUI_VLM_COORD_SPACE = 'normalized1000';
  try {
    const calls = { plannerCalls: [] };
    const planner = scriptedPlanner([
      ['CLICK_UIA "Save" type=Button', 'DONE saved'],
    ], calls);
    setGuiPlanner(planner);
    const { backend } = makeBackend({ uiaFind: () => ({ matches: [uiaMatch('Save')], windowId: 'win-1', windowMatched: true }) });
    setGuiBackend(backend);
    resetGuiRunner();
    const out = await callTool('gui_run', { goal: 'save the note', maxSteps: 3, timeoutMs: 10_000 });
    assert.ok(!out.isError, JSON.stringify(out.content));
    const data = out.structuredContent;
    assert.equal(data.status, 'done');
    assert.equal(data.timing.vlmCalls, 1);
    assert.equal(data.timing.reflexActions, 1);
    assert.equal(data.timing.reflexHits, 1);
    assert.equal(data.timing.reflexMisses, 0);
    assert.equal(typeof data.timing.reflexMedianMs, 'number');
    assert.equal(out._meta.guiTiming.vlmCalls, 1);
    assert.equal(out._meta.guiTiming.reflexHits, 1);
    assert.equal(out._meta.guiTiming.reflexActions, 1);
    assert.equal(out._meta.guiTiming.reflexMisses, 0);
    assert.equal(calls.plannerCalls[0].coordSpace, 'normalized1000');
  } finally {
    delete process.env.BRC_GUI_ENABLED;
    delete process.env.BRC_GUI_RUN;
    delete process.env.BRC_GUI_VLM_COORD_SPACE;
    setGuiPlanner(null);
  }
});

// ---------------------------------------------------------------------------
// 5) WindowsNativeDriver plumbing (fake helper)
// ---------------------------------------------------------------------------

function makeDriver(envExtra = {}) {
  const logPath = path.join(home, `helper-${Math.random().toString(16).slice(2)}.jsonl`);
  const env = { ...process.env, FAKE_GUI_HELPER_LOG: logPath, ...envExtra };
  const driver = new WindowsNativeDriver({ platform: 'win32', env, helperPath: fixture });
  drivers.push(driver);
  return { driver, logPath };
}

function readLog(logPath) {
  if (!existsSync(logPath)) return [];
  return readFileSync(logPath, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

test('WindowsNativeDriver.findColor maps the find_color request and response', async () => {
  const { driver, logPath } = makeDriver();
  const result = await driver.findColor({
    rgb: [255, 0, 0], tolerance: 20, roi: { x: 1, y: 2, width: 300, height: 400 }, minPixels: 4, clusterRadius: 6,
    prefer: 'nearest_center', maxResults: 1,
  });
  assert.equal(result.found, true);
  assert.deepEqual(result.matches, [{ x: 400, y: 300, pixels: 120, bbox: { x: 360, y: 260, width: 80, height: 80 } }]);
  assert.equal(result.windowId, '123456');
  assert.equal(result.isPassword, false);
  assert.equal(result.source, 'dxgi');
  assert.equal(result.frameId, 'f_' + 'b'.repeat(16));
  assert.equal(typeof result.scanMs, 'number');
  const request = readLog(logPath).find((entry) => entry.cmd === 'find_color');
  assert.deepEqual(request.rgb, [255, 0, 0]);
  assert.deepEqual(request.roi, { x: 1, y: 2, width: 300, height: 400 });
  assert.equal(request.tolerance, 20);
  assert.equal(request.minPixels, 4);
  assert.equal(request.clusterRadius, 6);
  assert.equal(request.prefer, 'nearest_center');
  assert.equal(request.maxResults, 1);
});

test('WindowsNativeDriver.findColor reports no match, window change and password focus', async () => {
  const none = await makeDriver({ FAKE_GUI_HELPER_FIND_MODE: 'notfound' }).driver.findColor({ rgb: [255, 0, 0] });
  assert.equal(none.found, false);
  assert.deepEqual(none.matches, []);
  const moved = await makeDriver({ FAKE_GUI_HELPER_FIND_MODE: 'window-changed' }).driver.findColor({ rgb: [255, 0, 0] });
  assert.equal(moved.windowId, '999999');
  const secret = await makeDriver({ FAKE_GUI_HELPER_FIND_MODE: 'password' }).driver.findColor({ rgb: [255, 0, 0] });
  assert.equal(secret.isPassword, true);
});

test('WindowsNativeDriver.uiaFind maps the uia_find request and response', async () => {
  const { driver, logPath } = makeDriver();
  const result = await driver.uiaFind({ name: 'Save', exact: true, controlType: 'Button', windowId: '123456', maxResults: 1 });
  assert.equal(result.windowId, '123456');
  assert.equal(result.windowMatched, true);
  assert.deepEqual(result.matches, [{
    name: 'Save', controlType: 'button', x: 100, y: 200, width: 80, height: 30,
    centerX: 140, centerY: 215, isPassword: false, enabled: true,
  }]);
  const request = readLog(logPath).find((entry) => entry.cmd === 'uia_find');
  assert.deepEqual(request, { cmd: 'uia_find', name: 'Save', exact: true, controlType: 'Button', windowId: '123456', maxResults: 1 });

  const missing = await makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'notfound' }).driver.uiaFind({ name: 'Gone' });
  assert.deepEqual(missing.matches, []);
  const changed = await makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'window-changed' }).driver.uiaFind({ name: 'Save' });
  assert.equal(changed.windowMatched, false);
  assert.equal(changed.windowId, '999999');
  const secret = await makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'password' }).driver.uiaFind({ name: 'Save' });
  assert.equal(secret.matches[0].isPassword, true);
});


test('WindowsNativeDriver.uiaList maps uia_list and masks password controls defensively', async () => {
  const { driver, logPath } = makeDriver();
  const listed = await driver.uiaList({ windowId: '123456', maxControls: 10 });
  assert.equal(listed.windowId, '123456');
  assert.equal(listed.windowMatched, true);
  assert.ok(listed.controls.some((control) => control.name === '더하기' && control.controlType === 'button' && control.isPassword === false));
  const request = readLog(logPath).find((entry) => entry.cmd === 'uia_list');
  assert.deepEqual(request, { cmd: 'uia_list', windowId: '123456', maxControls: 10 });

  const { driver: passwordDriver } = makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'password' });
  const masked = await passwordDriver.uiaList({});
  const secret = masked.controls.find((control) => control.isPassword === true);
  assert.deepEqual(secret, { name: '[password]', controlType: 'edit', isPassword: true });
  assert.ok(!JSON.stringify(masked).includes('secret123'), 'the driver masks password names even if a helper leaks them');

  const missing = await makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'notfound' }).driver.uiaList({});
  assert.deepEqual(missing.controls, []);
  const changed = await makeDriver({ FAKE_GUI_HELPER_UIA_MODE: 'window-changed' }).driver.uiaList({});
  assert.equal(changed.windowMatched, false);
  assert.equal(changed.windowId, '999999');
});
