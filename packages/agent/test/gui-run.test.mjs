// Phase 3: autonomous gui_run loop (limits, timeout, cancellation, planner escalation),
// pluggable planner/VLM hook and the native OS driver factory contract.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const home = mkdtempSync(path.join(os.tmpdir(), 'brc-gui-run-'));
process.env.BRC_HOME = home;
for (const key of ['BRC_GUI_ENABLED', 'BRC_GUI_RUN', 'BRC_GUI_ALLOW_SENSITIVE', 'BRC_GUI_ALLOW_DIFF',
  'BRC_GUI_PLANNER', 'BRC_GUI_VLM_BASE_URL', 'BRC_GUI_VLM_MODEL', 'BRC_GUI_VLM_API_KEY']) delete process.env[key];

const sharp = (await import('sharp')).default;
sharp.concurrency(1);
const { callTool, listTools } = await import('../dist/dispatcher.js');
const { withCallContext } = await import('../dist/context.js');
const { setGuiBackend, resolveGuiBackend, NATIVE_GUI_CONTRACTS } = await import('../dist/runtime/gui-drivers/index.js');
const { runGuiLoop } = await import('../dist/runtime/gui-loop.js');
const { setGuiPlanner, createGuiPlannerFromEnv, OpenAiCompatibleGuiPlanner, StubGuiPlanner, guiPlanner } = await import('../dist/runtime/gui-planner.js');
const { configManager } = await import('../dist/core/config-manager.js');

after(async () => {
  setGuiPlanner(null);
  setGuiBackend(null);
  await configManager.close().catch(() => {});
  rmSync(home, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
});

const IMAGES = [];
for (const [r, g, b] of [[0, 0, 0], [40, 0, 0], [80, 0, 0], [120, 0, 0], [160, 0, 0], [200, 0, 0]]) {
  IMAGES.push({ buffer: await sharp({ create: { width: 64, height: 32, channels: 3, background: { r, g, b } } }).png().toBuffer(), mimeType: 'image/png', width: 64, height: 32 });
}

function makeBackend(spec = {}) {
  const calls = { observe: [], execute: [], release: 0 };
  let obsCount = 0;
  const backend = {
    id: 'fake',
    async capabilities() {
      return { driver: 'fake', platform: 'linux', status: 'ready', display: true, tree: false, image: true, input: true, permissions: 'granted' };
    },
    async observe(req = {}) {
      calls.observe.push(req);
      const idx = obsCount++;
      const image = spec.images ? spec.images[Math.min(idx, spec.images.length - 1)] : IMAGES[0];
      const screenHash = createHash('sha256').update(image.buffer).digest('hex');
      const obs = {
        frameId: 'f_' + screenHash.slice(0, 16), screenHash, mode: 'image', requestedMode: req.mode ?? 'hybrid',
        driver: 'fake', platform: 'linux', screen: { width: 64, height: 32 }, capturedAt: Date.now(),
      };
      if (req.includeImage !== false) {
        obs.image = { data: image.buffer.toString('base64'), mimeType: 'image/png', width: image.width, height: image.height, encodedBytes: image.buffer.length };
        obs.imageMeta = { width: image.width, height: image.height, encodedBytes: image.buffer.length, mimeType: 'image/png', delivery: 'full' };
      }
      return obs;
    },
    async execute(actions) {
      calls.execute.push(...actions);
      return actions.map((action, i) => ({ index: i, action, ok: true, ms: 1 }));
    },
    async releaseAllInputs() { calls.release++; },
  };
  return { backend, calls };
}

const plannerOf = (fn, name = 'scripted') => ({ name, plan: async (input) => fn(input) });

test('gui_run is registered as a non-read-only tool', () => {
  const tool = listTools().find((item) => item.name === 'gui_run');
  assert.ok(tool);
  assert.equal(tool.annotations.readOnlyHint, false);
  assert.deepEqual([...tool.inputSchema.required].sort(), ['goal', 'maxSteps', 'timeoutMs']);
});

test('gui_run requires its own switch, explicit limits and a safe goal', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls } = makeBackend();
  setGuiBackend(backend);
  setGuiPlanner(null);
  const denied = await callTool('gui_run', { goal: 'open settings', maxSteps: 3, timeoutMs: 5000 });
  assert.equal(denied.isError, true);
  assert.equal(denied.structuredContent.error.code, 'GUI_RUN_DISABLED');

  process.env.BRC_GUI_RUN = '1';
  const missingLimits = await callTool('gui_run', { goal: 'open settings' });
  assert.equal(missingLimits.isError, true);
  assert.equal(missingLimits.structuredContent.error.code, 'INVALID_ARGUMENT');
  const badLimits = await callTool('gui_run', { goal: 'open settings', maxSteps: 999, timeoutMs: 5000 });
  assert.equal(badLimits.structuredContent.error.code, 'INVALID_ARGUMENT');

  const sensitiveGoal = await callTool('gui_run', { goal: 'type the admin password into the field', maxSteps: 3, timeoutMs: 5000 });
  assert.equal(sensitiveGoal.isError, true);
  assert.equal(sensitiveGoal.structuredContent.error.code, 'GUI_CONFIRMATION_REQUIRED');
  assert.equal(calls.observe.length, 0);
  assert.equal(calls.execute.length, 0);
  delete process.env.BRC_GUI_RUN;
  delete process.env.BRC_GUI_ENABLED;
});

test('default stub planner escalates with opt-in configuration guidance', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  process.env.BRC_GUI_RUN = '1';
  setGuiPlanner(null);
  const forked = createGuiPlannerFromEnv({});
  assert.ok(forked instanceof StubGuiPlanner);
  assert.equal(guiPlanner({}).name, 'stub');
  const { backend, calls } = makeBackend();
  setGuiBackend(backend);
  const out = await callTool('gui_run', { goal: 'open the settings window', maxSteps: 3, timeoutMs: 5000 });
  assert.ok(!out.isError, JSON.stringify(out.content));
  assert.equal(out.structuredContent.status, 'escalated');
  assert.equal(out.structuredContent.escalationCode, 'GUI_PLANNER_ESCALATED');
  assert.equal(out.structuredContent.planner, 'stub');
  assert.match(out.structuredContent.reason, /BRC_GUI_PLANNER=openai-compatible/);
  assert.equal(calls.execute.length, 0);
  assert.equal(out.structuredContent.history.length, 1);
  delete process.env.BRC_GUI_RUN;
  delete process.env.BRC_GUI_ENABLED;
});

test('gui_run executes planner actions and completes on done', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  process.env.BRC_GUI_RUN = '1';
  const { backend, calls } = makeBackend({ images: [IMAGES[0], IMAGES[1], IMAGES[1]] });
  setGuiBackend(backend);
  let round = 0;
  setGuiPlanner(plannerOf(() => (++round === 1
    ? { actions: ['C 10 20', 'W 5', 'K enter'], note: 'click the button' }
    : { actions: [], done: true, note: 'settings opened' })));
  const out = await callTool('gui_run', { goal: 'open settings', maxSteps: 4, timeoutMs: 10_000 });
  assert.ok(!out.isError, JSON.stringify(out.content));
  assert.equal(out.structuredContent.status, 'done');
  assert.equal(out.structuredContent.steps, 2);
  assert.equal(out.structuredContent.executedActions, 3);
  assert.equal(out.structuredContent.reason, 'settings opened');
  assert.equal(out.structuredContent.history.length, 2);
  assert.deepEqual(out.structuredContent.history[0].actions, ['click(10,20,left)', 'wait(5ms)', 'key(enter)']);
  assert.equal(out.structuredContent.history[0].ok, true);
  assert.equal(out.structuredContent.history[1].ok, true);
  assert.deepEqual(calls.execute, [
    { type: 'click', x: 10, y: 20, button: 'left' },
    { type: 'key', keys: 'enter' },
  ]);
  assert.equal(out.structuredContent.observation.changed, true, 'second observation reports the screen change');
  assert.ok(out.content.some((block) => block.type === 'image'), 'final observation image is returned');
  setGuiPlanner(null);
  delete process.env.BRC_GUI_RUN;
  delete process.env.BRC_GUI_ENABLED;
});

test('maxSteps stops the loop even when the planner keeps proposing actions', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  process.env.BRC_GUI_RUN = '1';
  const { backend, calls } = makeBackend({ images: IMAGES });
  setGuiBackend(backend);
  let planned = 0;
  setGuiPlanner(plannerOf((input) => { planned++; return { actions: [`C ${input.step * 2} 5`] }; }));
  const out = await callTool('gui_run', { goal: 'scroll through the list', maxSteps: 2, timeoutMs: 10_000 });
  assert.equal(out.structuredContent.status, 'max_steps');
  assert.equal(out.structuredContent.steps, 2);
  assert.equal(out.structuredContent.executedActions, 2);
  assert.equal(planned, 2);
  assert.equal(calls.observe.length, 2);
  assert.equal(calls.execute.length, 2);
  assert.match(out.structuredContent.reason, /maxSteps limit \(2\)/);
  setGuiPlanner(null);
  delete process.env.BRC_GUI_RUN;
  delete process.env.BRC_GUI_ENABLED;
});

test('timeout between planning and acting stops without executing the planned action', async () => {
  const { backend, calls } = makeBackend({ images: IMAGES });
  const slowPlanner = plannerOf(async () => { await new Promise((resolve) => setTimeout(resolve, 80)); return { actions: ['C 1 1'] }; });
  const started = Date.now();
  const result = await runGuiLoop({ backend, planner: slowPlanner, goal: 'wait', maxSteps: 5, timeoutMs: 30, checkCancelled: () => {} });
  assert.equal(result.status, 'timeout');
  assert.equal(result.steps, 0);
  assert.equal(result.executedActions, 0);
  assert.match(result.reason, /timed out after 30 ms/);
  assert.equal(calls.execute.length, 0);
  assert.ok(Date.now() - started < 1500);
});

test('a hanging planner is bounded by timeoutMs and timeout during an action releases inputs', async () => {
  const { backend, calls } = makeBackend({ images: IMAGES });
  const hang = { name: 'hang', plan: () => new Promise(() => {}) };
  const started = Date.now();
  const stalled = await runGuiLoop({ backend, planner: hang, goal: 'g', maxSteps: 3, timeoutMs: 40, checkCancelled: () => {} });
  assert.equal(stalled.status, 'timeout');
  assert.equal(stalled.steps, 0);
  assert.match(stalled.reason, /timed out after 40 ms/);
  assert.ok(Date.now() - started < 600);

  const waiter = plannerOf(() => ({ actions: ['W 500'] }));
  const before = Date.now();
  const interrupted = await runGuiLoop({ backend, planner: waiter, goal: 'g', maxSteps: 3, timeoutMs: 40, checkCancelled: () => {} });
  assert.equal(interrupted.status, 'timeout');
  assert.equal(interrupted.executedActions, 0);
  assert.match(interrupted.reason, /timed out after 40 ms/);
  assert.ok(Date.now() - before < 600);
  assert.ok(calls.release >= 1);
});

test('planner escalation and planner failure are reported without executing actions', async () => {
  const { backend, calls } = makeBackend();
  const escalated = await runGuiLoop({ backend, planner: plannerOf(() => ({ actions: [], escalate: true, escalationReason: 'need the user to log in' })), goal: 'g', maxSteps: 3, timeoutMs: 5000, checkCancelled: () => {} });
  assert.equal(escalated.status, 'escalated');
  assert.equal(escalated.escalationCode, 'GUI_PLANNER_ESCALATED');
  assert.equal(escalated.reason, 'need the user to log in');
  assert.equal(calls.execute.length, 0);

  const failed = await runGuiLoop({ backend, planner: plannerOf(() => { throw new Error('vlm endpoint down'); }), goal: 'g', maxSteps: 3, timeoutMs: 5000, checkCancelled: () => {} });
  assert.equal(failed.status, 'error');
  assert.match(failed.reason, /vlm endpoint down/);
  assert.equal(calls.execute.length, 0);

  const sensitive = await runGuiLoop({ backend, planner: plannerOf(() => ({ actions: ['K alt+f4'] })), goal: 'g', maxSteps: 3, timeoutMs: 5000, allowSensitive: false, checkCancelled: () => {} });
  assert.equal(sensitive.status, 'escalated');
  assert.equal(sensitive.escalationCode, 'GUI_CONFIRMATION_REQUIRED');
  assert.equal(calls.execute.length, 0);
});

test('a repeat loop inside gui_run escalates after the repeat limit', async () => {
  const { backend, calls } = makeBackend({ images: [IMAGES[0]] });
  const result = await runGuiLoop({ backend, planner: plannerOf(() => ({ actions: ['C 5 5'] })), goal: 'g', maxSteps: 10, timeoutMs: 5000, repeatLimit: 3, checkCancelled: () => {} });
  assert.equal(result.status, 'escalated');
  assert.equal(result.escalationCode, 'GUI_REPEAT_LOOP');
  assert.equal(result.steps, 4);
  assert.equal(calls.execute.length, 3);
  assert.ok(calls.release >= 1);
});

test('cancellation mid-run releases inputs and returns CANCELLED', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  process.env.BRC_GUI_RUN = '1';
  const { backend, calls } = makeBackend({ images: [IMAGES[0]] });
  setGuiBackend(backend);
  const controller = new AbortController();
  setGuiPlanner(plannerOf(() => {
    controller.abort(new DOMException('Cancelled by the relay.', 'AbortError'));
    return { actions: ['C 1 1'] };
  }));
  const out = await withCallContext({ id: 'run-cancel', client: null, remote: true, signal: controller.signal },
    () => callTool('gui_run', { goal: 'open settings', maxSteps: 5, timeoutMs: 5000 }));
  assert.equal(out.isError, true);
  assert.equal(out.structuredContent.error.code, 'CANCELLED');
  assert.equal(out.structuredContent.status, 'cancelled');
  assert.equal(calls.execute.length, 0);
  assert.ok(calls.release >= 1);
  setGuiPlanner(null);
  delete process.env.BRC_GUI_RUN;
  delete process.env.BRC_GUI_ENABLED;
});

test('OpenAI-compatible planner is opt-in, sends the screenshot and parses JSON replies', async () => {
  const missing = createGuiPlannerFromEnv({ BRC_GUI_PLANNER: 'openai-compatible', BRC_GUI_VLM_BASE_URL: 'https://example.invalid/v1' });
  const missingPlan = await missing.plan({ goal: 'g', step: 1, maxSteps: 1, observation: { frameId: 'f', screenHash: 'h', mode: 'image', requestedMode: 'image', driver: 'fake', platform: 'linux', capturedAt: 0 }, history: [] });
  assert.equal(missingPlan.escalate, true);
  assert.match(missingPlan.escalationReason, /BRC_GUI_VLM_MODEL/);
  assert.match(missingPlan.escalationReason, /BRC_GUI_VLM_API_KEY/);
  assert.match((await createGuiPlannerFromEnv({ BRC_GUI_PLANNER: 'weird' }).plan({ goal: 'g', step: 1, maxSteps: 1, observation: {}, history: [] })).escalationReason, /Unknown GUI planner/);

  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init, body: JSON.parse(init.body) });
    return new Response(JSON.stringify({ choices: [{ message: { content: '```json\n{"actions":["C 12 34","T \\"hello\\""],"done":false,"note":"click input"}\n```' } }] }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const planner = new OpenAiCompatibleGuiPlanner({ baseUrl: 'https://vlm.example.invalid/v1/', model: 'vlm-1', apiKey: 'fixture-key', fetchImpl });
  const image = IMAGES[0];
  const plan = await planner.plan({
    goal: 'fill the form', step: 1, maxSteps: 5,
    observation: { frameId: 'f1', screenHash: 'h1', mode: 'image', requestedMode: 'hybrid', driver: 'fake', platform: 'linux', capturedAt: 0,
      screen: { width: 64, height: 32 }, image: { data: image.buffer.toString('base64'), mimeType: 'image/png', width: 64, height: 32 } },
    history: [],
  });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, 'https://vlm.example.invalid/v1/chat/completions');
  assert.equal(requests[0].init.headers.authorization, 'Bearer fixture-key');
  assert.equal(requests[0].body.model, 'vlm-1');
  assert.equal(requests[0].body.messages[0].role, 'system');
  const userContent = requests[0].body.messages[1].content;
  assert.ok(Array.isArray(userContent));
  assert.match(userContent[0].text, /"goal":"fill the form"/);
  assert.equal(userContent[0].text.includes(image.buffer.toString('base64')), false, 'image bytes are sent as an image block, not duplicated in text');
  assert.equal(userContent[1].type, 'image_url');
  assert.equal(userContent[1].image_url.url, `data:image/png;base64,${image.buffer.toString('base64')}`);
  assert.deepEqual(plan.actions, ['C 12 34', 'T "hello"']);
  assert.equal(plan.note, 'click input');
  assert.equal(plan.done, false);

  const envPlanner = createGuiPlannerFromEnv({ BRC_GUI_PLANNER: 'openai-compatible', BRC_GUI_VLM_BASE_URL: 'https://x.invalid/v1', BRC_GUI_VLM_MODEL: 'm', BRC_GUI_VLM_API_KEY: 'k' }, fetchImpl);
  assert.equal(envPlanner.name, 'openai-compatible');
  const ctx = { goal: 'g', step: 1, maxSteps: 2, observation: { frameId: 'f', screenHash: 'h', mode: 'image', requestedMode: 'image', driver: 'f', platform: 'l', capturedAt: 0 }, history: [] };
  const parsed = await envPlanner.plan(ctx);
  assert.equal(parsed.actions.length, 2);

  const failing = new OpenAiCompatibleGuiPlanner({ baseUrl: 'https://vlm.example.invalid/v1', model: 'm', apiKey: 'k', fetchImpl: async () => new Response('nope', { status: 500 }) });
  await assert.rejects(() => failing.plan(ctx), (error) => error.code === 'GUI_PLANNER_FAILED' && /HTTP 500/.test(error.message));
  const badJson = new OpenAiCompatibleGuiPlanner({ baseUrl: 'https://vlm.example.invalid/v1', model: 'm', apiKey: 'k', fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: 'not json at all' } }] }), { status: 200 }) });
  await assert.rejects(() => badJson.plan(ctx), (error) => error.code === 'GUI_PLANNER_FAILED');
  const network = new OpenAiCompatibleGuiPlanner({ baseUrl: 'https://vlm.example.invalid/v1', model: 'm', apiKey: 'k', fetchImpl: async () => { throw new Error('ECONNREFUSED'); } });
  await assert.rejects(() => network.plan(ctx), (error) => error.code === 'GUI_PLANNER_FAILED' && /ECONNREFUSED/.test(error.message));
  assert.throws(() => new OpenAiCompatibleGuiPlanner({ baseUrl: 'x', model: '', apiKey: 'k' }));
});

test('OS backend factory contract: compatibility fallback, native contract stubs and registration', async () => {
  const ids = NATIVE_GUI_CONTRACTS.map((contract) => contract.id).sort();
  assert.deepEqual(ids, ['linux-atspi', 'macos-ax', 'windows-uia']);
  const empty = new Map();

  const fallback = resolveGuiBackend({ platform: 'linux', env: {}, providers: empty });
  assert.equal(fallback.id, 'computer-use-mcp');
  const explicitCompat = resolveGuiBackend({ platform: 'win32', env: { BRC_GUI_BACKEND: 'computer-use-mcp' }, providers: empty });
  assert.equal(explicitCompat.id, 'computer-use-mcp');
  const unknown = resolveGuiBackend({ platform: 'win32', env: { BRC_GUI_BACKEND: 'nonsense' }, providers: empty });
  assert.equal(unknown.id, 'computer-use-mcp');

  const win = resolveGuiBackend({ platform: 'win32', env: { BRC_GUI_BACKEND: 'windows-uia' }, providers: empty });
  assert.equal(win.id, 'windows-uia');
  const winCaps = await win.capabilities();
  assert.equal(winCaps.status, 'unsupported');
  assert.equal(winCaps.contractOnly, true);
  assert.ok(winCaps.notes.some((note) => /UI Automation/.test(note)));
  assert.ok(winCaps.notes.some((note) => /SendInput/.test(note)));
  assert.ok(winCaps.notes.some((note) => /DPI/.test(note)));
  await assert.rejects(() => win.observe({}), (error) => error.code === 'GUI_UNSUPPORTED');
  await win.releaseAllInputs();

  const linux = await resolveGuiBackend({ platform: 'linux', env: { BRC_GUI_BACKEND: 'linux-atspi' }, providers: empty }).capabilities();
  assert.ok(linux.notes.some((note) => /XDG RemoteDesktop Portal/.test(note)));
  assert.ok(linux.notes.some((note) => /EIS/.test(note)));
  assert.ok(linux.notes.some((note) => /ydotool\/uinput is only an explicit fallback/.test(note)));
  const mac = await resolveGuiBackend({ platform: 'darwin', env: { BRC_GUI_BACKEND: 'macos-ax' }, providers: empty }).capabilities();
  assert.ok(mac.notes.some((note) => /ScreenCaptureKit/.test(note)));
  assert.ok(mac.notes.some((note) => /AX/.test(note)));

  const fakeNative = { id: 'fake-native', platform: 'win32', create: () => makeBackend().backend };
  const withNative = new Map([[fakeNative.id, fakeNative]]);
  assert.equal(resolveGuiBackend({ platform: 'win32', env: {}, providers: withNative }).id, 'fake');
  assert.equal(resolveGuiBackend({ platform: 'win32', env: { BRC_GUI_BACKEND: 'fake-native' }, providers: withNative }).id, 'fake');
  assert.equal(resolveGuiBackend({ platform: 'linux', env: {}, providers: withNative }).id, 'computer-use-mcp');
});
