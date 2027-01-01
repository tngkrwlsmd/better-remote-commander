// Phase 1 GUI foundation: agent policy, gui_observe/gui_act handlers, capability reporting,
// compatibility driver mapping and frame budget. Runs with an isolated BRC_HOME (no display needed).
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const home = mkdtempSync(path.join(os.tmpdir(), 'brc-gui-home-'));
process.env.BRC_HOME = home;
delete process.env.BRC_GUI_ENABLED;
delete process.env.BRC_GUI_RUN;
delete process.env.BRC_GUI_ALLOW_SENSITIVE;
delete process.env.BRC_GUI_OBSERVE;
delete process.env.BRC_GUI_ACT;

const { callTool, listTools } = await import('../dist/dispatcher.js');
const { configManager } = await import('../dist/core/config-manager.js');
const { withCallContext } = await import('../dist/context.js');
const { resolveGuiPolicy } = await import('../dist/runtime/gui-policy.js');
const { setGuiBackend } = await import('../dist/runtime/gui-drivers/index.js');
const { ComputerUseDriver, normalizeKeyCombo } = await import('../dist/runtime/gui-drivers/computer-use-driver.js');
const { fitFrameToBudget } = await import('../dist/runtime/gui-drivers/gui-image.js');

after(async () => {
  setGuiBackend(null);
  await configManager.close().catch(() => {});
  rmSync(home, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
});

const PNG_1x1 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

function fakeBackend(overrides = {}) {
  const calls = { observe: [], execute: [], release: 0 };
  const state = { frameCounter: 0, hash: 'a'.repeat(64) };
  let backend;
  backend = {
    id: 'fake-driver',
    async capabilities() {
      return { driver: 'fake-driver', platform: 'linux', status: 'ready', display: true, tree: false, image: true, input: true, permissions: 'granted', ...(overrides.capabilities ?? {}) };
    },
    async observe(req = {}) {
      calls.observe.push(req);
      state.frameCounter++;
      const hash = overrides.hashFor ? overrides.hashFor(state.frameCounter) : state.hash;
      const frameId = 'f_' + hash.slice(0, 16);
      const obs = {
        frameId, screenHash: hash, mode: req.mode === 'tree' ? 'image' : (req.mode ?? 'hybrid'),
        requestedMode: req.mode ?? 'hybrid', driver: 'fake-driver', platform: 'linux',
        screen: { width: 1000, height: 800 }, windowId: overrides.windowId, capturedAt: Date.now(),
      };
      if (req.includeImage !== false) {
        obs.image = { data: PNG_1x1, mimeType: 'image/png', width: 1000, height: 800, encodedBytes: 68 };
        obs.imageMeta = { width: 1000, height: 800, encodedBytes: 68, mimeType: 'image/png', delivery: 'full' };
      }
      return obs;
    },
    async execute(actions) {
      calls.execute.push(...actions);
      return actions.map((action, i) => {
        const fail = overrides.failOn && overrides.failOn(action);
        return { index: i, action, ok: !fail, ms: 1, ...(fail ? { error: 'fixture failure' } : {}) };
      });
    },
    async releaseAllInputs() { calls.release++; },
    ...(overrides.backend ?? {}),
  };
  return { backend, calls, state };
}

test('GUI permissions are off by default and each switch is separate', () => {
  assert.deepEqual(resolveGuiPolicy({}, {}), { enabled: false, observe: false, act: false, run: false, allowSensitive: false, streaming: false, coordSpace: 'auto' });
  assert.deepEqual(resolveGuiPolicy({ guiEnabled: true }, {}), { enabled: true, observe: true, act: true, run: false, allowSensitive: false, streaming: true, coordSpace: 'auto' });
  assert.deepEqual(resolveGuiPolicy({ guiEnabled: true, guiControl: { observe: false, act: false, run: true, allowSensitive: true } }, {}),
    { enabled: true, observe: false, act: false, run: true, allowSensitive: true, streaming: true, coordSpace: 'auto' });
  assert.deepEqual(resolveGuiPolicy({}, { BRC_GUI_ENABLED: '1', BRC_GUI_RUN: '1' }), { enabled: true, observe: true, act: true, run: true, allowSensitive: false, streaming: true, coordSpace: 'auto' });
  assert.equal(resolveGuiPolicy({ guiEnabled: true }, { BRC_GUI_ACT: '0' }).act, false);
  assert.equal(resolveGuiPolicy({ guiEnabled: true }, { BRC_GUI_STREAMING: '0' }).streaming, false);
  assert.equal(resolveGuiPolicy({ guiEnabled: true, guiControl: { streaming: false } }, {}).streaming, false);
  assert.equal(resolveGuiPolicy({ guiEnabled: true }, { BRC_GUI_VLM_COORD_SPACE: 'normalized1000' }).coordSpace, 'normalized1000');
  assert.equal(resolveGuiPolicy({ guiEnabled: true, guiControl: { coordSpace: 'pixel' } }, {}).coordSpace, 'pixel');
  assert.equal(resolveGuiPolicy({}, {}).coordSpace, 'auto');
});

test('GUI tools are registered on the agent', () => {
  const names = listTools().map((tool) => tool.name);
  for (const name of ['gui_observe', 'gui_act', 'gui_run']) assert.ok(names.includes(name), name);
  const observe = listTools().find((tool) => tool.name === 'gui_observe');
  assert.equal(observe.annotations.readOnlyHint, true);
});

test('disabled GUI control rejects every GUI tool before touching the driver', async () => {
  const { backend, calls } = fakeBackend();
  setGuiBackend(backend);
  const out = await callTool('gui_observe', {});
  assert.equal(out.isError, true);
  assert.equal(out.structuredContent.error.code, 'GUI_DISABLED');
  assert.equal(calls.observe.length, 0);
  const act = await callTool('gui_act', { actions: [{ type: 'click', x: 1, y: 1 }] });
  assert.equal(act.structuredContent.error.code, 'GUI_DISABLED');
});

test('gui_observe returns frame metadata and an image block without embedding bytes in structuredContent', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls } = fakeBackend();
  setGuiBackend(backend);
  const out = await callTool('gui_observe', { mode: 'hybrid', sinceFrameId: 'f_previous' });
  assert.ok(!out.isError, JSON.stringify(out.content));
  const obs = out.structuredContent.observation;
  assert.equal(obs.frameId, 'f_' + 'a'.repeat(16));
  assert.equal(obs.screenHash, 'a'.repeat(64));
  assert.deepEqual(obs.screen, { width: 1000, height: 800 });
  assert.deepEqual(calls.observe[0], { mode: 'hybrid', includeImage: true, maxElements: 100, sinceFrameId: 'f_previous' });
  const imageBlock = out.content.find((block) => block.type === 'image');
  assert.ok(imageBlock && imageBlock.mimeType === 'image/png' && imageBlock.data === PNG_1x1);
  assert.equal(JSON.stringify(out.structuredContent).includes(PNG_1x1), false, 'structuredContent must not duplicate the image bytes');
  assert.equal(out.structuredContent.image.included, true);

  const metaOnly = await callTool('gui_observe', { includeImage: false });
  assert.ok(!metaOnly.isError);
  assert.equal(metaOnly.content.some((block) => block.type === 'image'), false);
  assert.equal(metaOnly.structuredContent.observation.image, undefined);
  delete process.env.BRC_GUI_ENABLED;
});

test('gui_observe reports unsupported and needs-user capabilities gracefully', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  setGuiBackend(fakeBackend({ capabilities: { status: 'unsupported', display: false, reason: 'No graphical display on this machine.' } }).backend);
  const unsupported = await callTool('gui_observe', {});
  assert.equal(unsupported.isError, true);
  assert.equal(unsupported.structuredContent.error.code, 'GUI_UNSUPPORTED');
  assert.equal(unsupported.structuredContent.capabilities.status, 'unsupported');
  assert.match(unsupported.content[0].text, /No graphical display/);

  setGuiBackend(fakeBackend({ capabilities: { status: 'needs-user', permissions: 'needed', reason: 'permission needed', userAction: 'Grant Screen Recording.' } }).backend);
  const needsUser = await callTool('gui_observe', {});
  assert.equal(needsUser.structuredContent.error.code, 'GUI_NEEDS_USER');
  assert.equal(needsUser.structuredContent.userAction, 'Grant Screen Recording.');
  delete process.env.BRC_GUI_ENABLED;
});

test('gui_act executes a structured batch, observes the final state and stops on error', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls, state } = fakeBackend();
  setGuiBackend(backend);
  const actions = [
    { type: 'click', x: 100, y: 200 },
    { type: 'type', text: 'hello' },
    { type: 'key', keys: 'enter' },
  ];
  const out = await callTool('gui_act', { actions, expectedFrameId: 'f_' + 'a'.repeat(16) });
  assert.ok(!out.isError, JSON.stringify(out.content));
  assert.equal(out.structuredContent.executedCount, 3);
  assert.deepEqual(out.structuredContent.executed.map((item) => item.ok), [true, true, true]);
  assert.equal(calls.execute.length, 3);
  assert.deepEqual(calls.execute[0], { type: 'click', x: 100, y: 200, button: 'left' });
  assert.ok(out.content.some((block) => block.type === 'image'), 'final screen state is returned');
  // pre-action validation captured the state first, then the final observation compared against it
  assert.equal(calls.observe.length, 2);
  assert.equal(calls.observe[0].includeImage, false);
  assert.equal(calls.observe[1].sinceFrameId, 'f_' + 'a'.repeat(16));
  assert.ok(state.frameCounter >= 2);

  const failing = fakeBackend({ failOn: (action) => action.type === 'type' && action.text === 'bad' });
  setGuiBackend(failing.backend);
  const stopped = await callTool('gui_act', { actions: [{ type: 'click', x: 1, y: 2 }, { type: 'type', text: 'bad' }, { type: 'click', x: 3, y: 4 }], observe: false });
  assert.equal(stopped.structuredContent.stoppedEarly, true);
  assert.equal(stopped.structuredContent.executed.length, 2);
  assert.equal(stopped.structuredContent.executed[1].ok, false);
  assert.equal(failing.calls.execute.length, 2, 'actions after the failure were not executed');
  delete process.env.BRC_GUI_ENABLED;
});

test('sensitive GUI actions are rejected unless the owner allowed them', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls } = fakeBackend();
  setGuiBackend(backend);
  for (const action of [{ type: 'key', keys: 'alt+f4' }, { type: 'type', text: 'password: hunter2' }, { type: 'type', text: 'rm -rf /tmp/x' }, { type: 'click', x: 1, y: 1, sensitive: true }]) {
    const out = await callTool('gui_act', { actions: [action] });
    assert.equal(out.isError, true, JSON.stringify(action));
    assert.equal(out.structuredContent.error.code, 'GUI_CONFIRMATION_REQUIRED', JSON.stringify(action));
  }
  assert.equal(calls.execute.length, 0, 'rejected actions never reach the driver');
  assert.equal(calls.observe.length, 0);

  process.env.BRC_GUI_ALLOW_SENSITIVE = '1';
  const allowed = await callTool('gui_act', { actions: [{ type: 'key', keys: 'alt+f4' }], observe: false });
  assert.ok(!allowed.isError, JSON.stringify(allowed.content));
  assert.equal(calls.execute.length, 1);
  delete process.env.BRC_GUI_ALLOW_SENSITIVE;
  delete process.env.BRC_GUI_ENABLED;
});

test('stale-state guard rejects a changed frame or window before any input', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls, state } = fakeBackend();
  setGuiBackend(backend);
  const stale = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedFrameId: 'f_stale_frame' });
  assert.equal(stale.isError, true);
  assert.equal(stale.structuredContent.error.code, 'GUI_STALE_STATE');
  assert.equal(stale.structuredContent.current.frameId, 'f_' + state.hash.slice(0, 16));
  assert.equal(calls.execute.length, 0);

  const unverifiable = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedWindowId: 'win-1' });
  assert.equal(unverifiable.structuredContent.error.code, 'GUI_STALE_STATE');
  assert.equal(unverifiable.structuredContent.current.windowId, null);
  assert.equal(calls.execute.length, 0);

  const withWindow = fakeBackend({ windowId: 'win-2' });
  setGuiBackend(withWindow.backend);
  const mismatch = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedWindowId: 'win-1' });
  assert.equal(mismatch.structuredContent.error.code, 'GUI_STALE_STATE');
  const match = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedWindowId: 'win-2', observe: false });
  assert.ok(!match.isError, JSON.stringify(match.content));
  assert.equal(withWindow.calls.execute.length, 1);
  delete process.env.BRC_GUI_ENABLED;
});

test('cancellation releases inputs and surfaces CANCELLED', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const controller = new AbortController();
  const { backend, calls } = fakeBackend({
    backend: {
      async execute(actions) {
        calls.execute.push(...actions);
        // The relay cancels while the first action is running.
        controller.abort(new DOMException('Cancelled by the relay.', 'AbortError'));
        return actions.map((action, i) => ({ index: i, action, ok: true, ms: 1 }));
      },
    },
  });
  setGuiBackend(backend);
  const out = await withCallContext({ id: 'gui-cancel', client: null, remote: true, signal: controller.signal },
    () => callTool('gui_act', { actions: [{ type: 'click', x: 1, y: 1 }, { type: 'click', x: 2, y: 2 }] }));
  assert.equal(out.isError, true);
  assert.equal(out.structuredContent.error.code, 'CANCELLED');
  assert.equal(calls.release, 1);
  assert.equal(calls.execute.length, 1, 'no further action runs after cancellation');
  delete process.env.BRC_GUI_ENABLED;
});

test('computer-use compatibility driver reports display and permission states', async () => {
  const installed = { id: 'computer-use', name: 'Computer use', source: { type: 'npm', package: 'computer-use-mcp', version: '1.8.0' }, enabled: true, status: 'installed', origin: 'default' };
  const headless = new ComputerUseDriver({ platform: 'linux', env: {}, getPluginRecord: () => installed });
  const headlessCaps = await headless.capabilities();
  assert.equal(headlessCaps.status, 'unsupported');
  assert.equal(headlessCaps.display, false);

  const mac = new ComputerUseDriver({ platform: 'darwin', env: {}, getPluginRecord: () => ({ ...installed, enabled: false }) });
  const macCaps = await mac.capabilities();
  assert.equal(macCaps.status, 'needs-user');
  assert.equal(macCaps.permissions, 'needed');
  assert.match(macCaps.userAction, /Screen Recording/);

  const missing = new ComputerUseDriver({ platform: 'win32', env: {}, getPluginRecord: () => undefined });
  assert.equal((await missing.capabilities()).status, 'unsupported');

  const ready = new ComputerUseDriver({ platform: 'win32', env: {}, getPluginRecord: () => installed });
  const readyCaps = await ready.capabilities();
  assert.equal(readyCaps.status, 'ready');
  assert.equal(readyCaps.tree, false);
  assert.equal(readyCaps.image, true);
  assert.equal(readyCaps.input, true);
});

test('computer-use driver maps actions, captures screens and hashes frames', async () => {
  const calls = [];
  const installed = { id: 'computer-use', name: 'Computer use', source: { type: 'npm', package: 'computer-use-mcp', version: '1.8.0' }, enabled: true, status: 'installed', origin: 'default' };
  const driver = new ComputerUseDriver({
    platform: 'win32', env: {}, getPluginRecord: () => installed, now: () => 1234,
    invoke: async (plugin, tool, args) => {
      calls.push({ plugin, tool, args });
      if (args.action === 'get_screenshot') {
        return { content: [{ type: 'text', text: JSON.stringify({ image_width: 1920, image_height: 1080 }) }, { type: 'image', data: PNG_1x1, mimeType: 'image/png' }] };
      }
      if (args.action === 'type' && args.text === 'boom') return { isError: true, content: [{ type: 'text', text: 'plugin exploded' }] };
      return { content: [{ type: 'text', text: JSON.stringify({ ok: true }) }] };
    },
    fitFrame: async (input) => ({ data: input.data, mimeType: input.mimeType, width: input.width, height: input.height, encodedBytes: Buffer.byteLength(input.data, 'base64'), resized: false }),
  });
  const obs = await driver.observe({ mode: 'tree', sinceFrameId: 'f_old' });
  assert.equal(obs.mode, 'image');
  assert.equal(obs.requestedMode, 'tree');
  assert.match(obs.notes.join(' '), /no accessibility tree/);
  assert.deepEqual(obs.screen, { width: 1920, height: 1080 });
  assert.equal(obs.frameId, 'f_' + createHash('sha256').update(Buffer.from(PNG_1x1, 'base64')).digest('hex').slice(0, 16));
  assert.equal(calls[0].plugin, 'computer-use');
  assert.equal(calls[0].tool, 'computer');

  calls.length = 0;
  const outcomes = await driver.execute([
    { type: 'click', x: 5, y: 6, button: 'left' },
    { type: 'click', x: 7, y: 8, button: 'right' },
    { type: 'double_click', x: 9, y: 10 },
    { type: 'drag', fromX: 1, fromY: 2, toX: 3, toY: 4 },
    { type: 'scroll', direction: 'down', amount: 240 },
    { type: 'key', keys: 'ctrl+c' },
    { type: 'type', text: 'boom' },
    { type: 'wait', ms: 1 },
  ]);
  assert.deepEqual(outcomes.map((item) => item.ok), [true, true, true, true, true, true, false, true]);
  assert.match(outcomes[6].error, /plugin exploded/);
  assert.deepEqual(calls.map((c) => c.args.action), ['left_click', 'right_click', 'double_click', 'mouse_move', 'left_click_drag', 'scroll', 'key', 'type']);
  assert.deepEqual(calls[0].args.coordinate, [5, 6]);
  assert.deepEqual(calls[4].args.coordinate, [3, 4]);
  assert.deepEqual(calls[5].args.coordinate, [960, 540]);
  assert.equal(calls[5].args.text, 'down:240');
  assert.equal(calls[6].args.text, 'Control_L+c');
  assert.equal(normalizeKeyCombo('ctrl+alt+delete'), 'Control_L+Alt_L+Delete');
  assert.equal(normalizeKeyCombo('enter'), 'Return');
  await driver.releaseAllInputs();
});

test('frame budget keeps the encoded image at or under the limit and omits unencodable frames', async () => {
  const small = await fitFrameToBudget({ data: PNG_1x1, mimeType: 'image/png', width: 1, height: 1 }, { maxBytes: 256 * 1024 });
  assert.equal(small.resized, false);
  assert.equal(small.data, PNG_1x1);

  const junk = Buffer.alloc(300 * 1024, 7).toString('base64');
  const omitted = await fitFrameToBudget({ data: junk, mimeType: 'image/png' }, { maxBytes: 64 * 1024 });
  assert.equal(omitted.data, '');
  assert.equal(omitted.omitted, 'frame_budget');

  const sharp = (await import('sharp')).default;
  sharp.concurrency(1);
  const noise = randomBytes(900 * 700 * 3);
  const big = await sharp(Buffer.from(noise), { raw: { width: 900, height: 700, channels: 3 } }).png().toBuffer();
  assert.ok(big.length > 256 * 1024, 'fixture image must exceed the budget');
  const fitted = await fitFrameToBudget({ data: big.toString('base64'), mimeType: 'image/png', width: 900, height: 700 }, { maxBytes: 128 * 1024 });
  assert.equal(fitted.resized, true);
  assert.equal(fitted.mimeType, 'image/jpeg');
  assert.ok(fitted.encodedBytes <= 128 * 1024, `encoded ${fitted.encodedBytes} bytes`);
  assert.ok(Buffer.from(fitted.data, 'base64').length <= 128 * 1024);
});
