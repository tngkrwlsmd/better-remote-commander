// Phase 1 native Windows GUI backend: Rust helper protocol through the TypeScript driver
// (fake helper script on Linux), static helper factory resolution, UIA IsPassword guard,
// probe-based expectedWindowId check, crash/timeout recovery and _meta.guiTiming.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, test } from 'node:test';

const home = mkdtempSync(path.join(os.tmpdir(), 'brc-gui-native-'));
process.env.BRC_HOME = home;
for (const key of ['BRC_GUI_ENABLED', 'BRC_GUI_RUN', 'BRC_GUI_ALLOW_SENSITIVE', 'BRC_GUI_OBSERVE', 'BRC_GUI_ACT',
  'BRC_GUI_BACKEND', 'BRC_GUI_HELPER_PATH', 'FAKE_GUI_HELPER_MODE', 'FAKE_GUI_HELPER_LOG', 'FAKE_GUI_HELPER_STATE']) {
  delete process.env[key];
}

const fixture = fileURLToPath(new URL('./fixtures/fake-gui-helper.mjs', import.meta.url));
const PNG_1X1 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
const SESSION_ZERO_TEXT = /session 0/;

const { callTool } = await import('../dist/dispatcher.js');
const { configManager } = await import('../dist/core/config-manager.js');
const drivers = await import('../dist/runtime/gui-drivers/index.js');
const { setGuiBackend: setBackend } = drivers;
const { WindowsNativeDriver, WINDOWS_NATIVE_DRIVER_ID, resolveGuiBackend, checkPasswordFieldTyping, helperAvailable } = drivers;
const { runGuiLoop } = await import('../dist/runtime/gui-loop.js');
const { resetGuiRunner: resetRunner } = await import('../dist/runtime/gui-runner.js');

const driversToDispose = [];
const tempFiles = [home];

after(async () => {
  for (const driver of driversToDispose) { try { driver.dispose(); } catch { /* ignore */ } }
  setBackend(null);
  resetRunner();
  await configManager.close().catch(() => {});
  for (const dir of tempFiles) rmSync(dir, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
});

function tempLog(name) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'brc-gui-helper-'));
  tempFiles.push(dir);
  return path.join(dir, name);
}

function readLog(logPath) {
  if (!existsSync(logPath)) return [];
  return readFileSync(logPath, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

function makeDriver(mode = 'normal', extra = {}) {
  const logPath = extra.logPath ?? tempLog(`log-${mode}.jsonl`);
  const statePath = extra.statePath;
  const env = { ...process.env, FAKE_GUI_HELPER_MODE: mode, FAKE_GUI_HELPER_LOG: logPath };
  if (statePath) env.FAKE_GUI_HELPER_STATE = statePath;
  const driver = new WindowsNativeDriver({ platform: 'win32', env, helperPath: fixture, ...extra.options });
  driversToDispose.push(driver);
  return { driver, logPath, statePath };
}

function fakeBackend(overrides = {}) {
  const calls = { observe: [], execute: [], release: 0, probe: 0 };
  const backend = {
    id: 'fake-native',
    async capabilities() {
      return { driver: 'fake-native', platform: 'win32', status: 'ready', display: true, tree: true, image: true, input: true, permissions: 'granted' };
    },
    async observe(req = {}) {
      calls.observe.push(req);
      return {
        frameId: 'f_' + 'c'.repeat(16), screenHash: 'c'.repeat(64), mode: req.mode === 'tree' ? 'image' : (req.mode ?? 'hybrid'),
        requestedMode: req.mode ?? 'hybrid', driver: 'fake-native', platform: 'win32', windowId: 'win-7',
        screen: { width: 1000, height: 800 }, capturedAt: Date.now(),
      };
    },
    async execute(actions) {
      calls.execute.push(...actions);
      return actions.map((action, index) => ({ index, action, ok: true, ms: 1 }));
    },
    async releaseAllInputs() { calls.release++; },
    ...(overrides.backend ?? {}),
  };
  return { backend, calls };
}

test('helper protocol: capabilities, probe and observe map to the GuiBackend contract', async () => {
  const { driver, logPath } = makeDriver('normal');
  const caps = await driver.capabilities();
  assert.equal(caps.status, 'ready');
  assert.equal(caps.driver, WINDOWS_NATIVE_DRIVER_ID);
  assert.equal(caps.platform, 'win32');
  assert.equal(caps.tree, true);
  assert.equal(caps.image, true);
  assert.equal(caps.input, true);
  assert.equal(caps.permissions, 'granted');
  assert.ok(caps.notes.some((note) => /DXGI/.test(note)));
  assert.ok(caps.notes.some((note) => /SendInput/.test(note)));

  const probe = await driver.probe();
  assert.equal(probe.windowId, '123456');
  assert.equal(probe.windowTitle, 'Notepad');
  assert.equal(probe.pid, 4321);
  assert.equal(probe.isPassword, false);
  assert.equal(probe.isPasswordKnown, true);
  assert.deepEqual(probe.screen, { width: 1366, height: 768, scale: 1 });
  assert.deepEqual(probe.cursor, { x: 100, y: 200 });
  assert.deepEqual(probe.windowRect, { x: 0, y: 0, width: 800, height: 600 });
  assert.equal(probe.frameId, 'f_' + 'b'.repeat(16));
  assert.equal(probe.screenHash, 'b'.repeat(64));
  assert.equal(probe.changed, true);

  const obs = await driver.observe({ mode: 'tree' });
  assert.equal(obs.driver, 'windows-native');
  assert.equal(obs.platform, 'win32');
  assert.equal(obs.mode, 'image');
  assert.equal(obs.requestedMode, 'tree');
  assert.match(obs.notes.join(' '), /no accessibility tree/);
  assert.equal(obs.windowId, '123456');
  assert.equal(obs.windowTitle, 'Notepad');
  assert.deepEqual(obs.screen, { width: 1366, height: 768, scale: 1 });
  assert.equal(obs.frameId, 'f_' + 'b'.repeat(16));
  assert.equal(obs.screenHash, 'b'.repeat(64));
  assert.equal(obs.image.data, PNG_1X1);
  assert.equal(obs.image.encodedBytes, Buffer.from(PNG_1X1, 'base64').length);
  assert.equal(obs.imageMeta.delivery, 'full');
  assert.equal(typeof obs.timing.helperCaptureMs, 'number');
  assert.equal(typeof obs.timing.helperEncodeMs, 'number');

  const metaOnly = await driver.observe({ includeImage: false });
  assert.equal(metaOnly.image, undefined);
  assert.equal(metaOnly.imageMeta, undefined);

  const requests = readLog(logPath).map((req) => req.cmd);
  assert.deepEqual(requests, ['status', 'probe', 'capture', 'capture']);
  driver.dispose();
});

test('execute maps actions, handles wait locally and releaseAllInputs sends release_all', async () => {
  const { driver, logPath } = makeDriver('normal');
  const outcomes = await driver.execute([
    { type: 'click', x: 10, y: 20, button: 'left' },
    { type: 'type', text: 'hello' },
    { type: 'key', keys: 'enter' },
    { type: 'wait', ms: 15 },
    { type: 'scroll', direction: 'down', amount: 240 },
    { type: 'type', text: 'boom' },
  ]);
  assert.deepEqual(outcomes.map((item) => item.ok), [true, true, true, true, true, false]);
  assert.deepEqual(outcomes.map((item) => item.index), [0, 1, 2, 3, 4, 5]);
  assert.ok(outcomes[3].ms >= 10, 'wait is handled locally');
  assert.match(outcomes[5].error, /fixture action failure/);

  const log = readLog(logPath);
  const actionRequests = log.filter((req) => req.cmd === 'action');
  assert.equal(actionRequests.length, 2, 'wait splits the batch and is not sent to the helper');
  assert.deepEqual(actionRequests[0].actions, [
    { type: 'click', x: 10, y: 20, button: 'left' },
    { type: 'type', text: 'hello' },
    { type: 'key', keys: 'enter' },
  ]);
  assert.deepEqual(actionRequests[1].actions, [
    { type: 'scroll', direction: 'down', amount: 240 },
    { type: 'type', text: 'boom' },
  ]);

  await driver.releaseAllInputs();
  const last = readLog(logPath).at(-1);
  assert.equal(last.cmd, 'release_all');
  driver.dispose();

  // A driver that never started a helper does not spawn one just to release inputs.
  const fresh = new WindowsNativeDriver({ platform: 'win32', env: { ...process.env, FAKE_GUI_HELPER_LOG: tempLog('unused.jsonl') }, helperPath: fixture });
  driversToDispose.push(fresh);
  await fresh.releaseAllInputs();
  assert.equal(fresh.child, undefined);
});

test('a crashing helper is restarted on the next call and inputs are released', async () => {
  const statePath = tempLog('crash-once.marker');
  const restarts = [];
  const { driver, logPath } = makeDriver('crash-once', { statePath, options: { onRestart: (reason) => restarts.push(reason) } });
  await assert.rejects(
    () => driver.execute([{ type: 'click', x: 1, y: 1, button: 'left' }]),
    (error) => error.code === 'GUI_HELPER_CRASHED',
  );
  assert.ok(existsSync(statePath), 'the first helper process crashed on the action');
  assert.ok(restarts.length >= 1, 'onRestart was notified');
  const logAfterCrash = readLog(logPath);
  assert.equal(logAfterCrash.some((req) => req.cmd === 'release_all'), true, 'a fresh helper swept held inputs');
  // The next call respawns the helper transparently.
  const probe = await driver.probe();
  assert.equal(probe.windowId, '123456');
  assert.equal(readLog(logPath).filter((req) => req.cmd === 'action').length, 1, 'the failed action was not replayed');
  driver.dispose();
});

test('a hanging helper is killed on timeout and release_all runs on a fresh helper', async () => {
  const restarts = [];
  const { driver, logPath } = makeDriver('hang', { options: { timeouts: { action: 120, release_all: 500 }, onRestart: (reason) => restarts.push(reason) } });
  const started = Date.now();
  await assert.rejects(
    () => driver.execute([{ type: 'type', text: 'abc' }]),
    (error) => error.code === 'GUI_HELPER_TIMEOUT',
  );
  assert.ok(Date.now() - started < 2000);
  assert.ok(restarts.some((reason) => reason.includes('timed out')));
  const log = readLog(logPath);
  assert.equal(log.filter((req) => req.cmd === 'action').length, 1);
  assert.equal(log.some((req) => req.cmd === 'release_all'), true, 'release_all reached a fresh helper');
  const probe = await driver.probe();
  assert.equal(probe.windowId, '123456');
  driver.dispose();
});

test('session 0 and missing helper report needs-user / unsupported with clear guidance', async () => {
  const { driver } = makeDriver('session0');
  const caps = await driver.capabilities();
  assert.equal(caps.status, 'needs-user');
  assert.equal(caps.permissions, 'needed');
  assert.match(caps.reason, SESSION_ZERO_TEXT);
  assert.match(caps.userAction, /logged-in user session/);
  await assert.rejects(() => driver.probe(), (error) => error.code === 'GUI_NEEDS_USER' && SESSION_ZERO_TEXT.test(error.message));
  await assert.rejects(() => driver.observe({}), (error) => error.code === 'GUI_NEEDS_USER');
  await assert.rejects(() => driver.execute([{ type: 'click', x: 1, y: 1, button: 'left' }]), (error) => error.code === 'GUI_NEEDS_USER');
  driver.dispose();

  const missing = new WindowsNativeDriver({ platform: 'win32', env: {}, helperPath: path.join(os.tmpdir(), 'does-not-exist', 'brc-gui-helper.exe') });
  driversToDispose.push(missing);
  const missingCaps = await missing.capabilities();
  assert.equal(missingCaps.status, 'unsupported');
  assert.match(missingCaps.reason, /not found/);
  const linux = new WindowsNativeDriver({ platform: 'linux', env: {}, helperPath: fixture });
  driversToDispose.push(linux);
  assert.equal((await linux.capabilities()).status, 'unsupported');
});

test('focused password field blocks typing in gui_act and gui_run unless allowSensitive is set', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls } = fakeBackend({
    backend: {
      async probe() {
        calls.probe++;
        return { isPassword: true, isPasswordKnown: true, windowId: 'win-7', capturedAt: Date.now() };
      },
    },
  });
  setBackend(backend);
  resetRunner();

  const blocked = await callTool('gui_act', { actions: [{ type: 'type', text: 'hello' }], observe: false });
  assert.equal(blocked.isError, true);
  assert.equal(blocked.structuredContent.error.code, 'GUI_CONFIRMATION_REQUIRED');
  assert.deepEqual(blocked.structuredContent.reasons, ['gui_secret_input']);
  assert.equal(blocked.structuredContent.passwordField, true);
  assert.equal(calls.execute.length, 0, 'no keystroke reached the driver');
  assert.equal(calls.probe, 1);

  const keyBlocked = await callTool('gui_act', { actions: [{ type: 'key', keys: 'enter' }], observe: false });
  assert.equal(keyBlocked.structuredContent.error.code, 'GUI_CONFIRMATION_REQUIRED');
  assert.equal(calls.execute.length, 0);

  // Clicking is not typing and stays allowed.
  const clickOk = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], observe: false });
  assert.ok(!clickOk.isError, JSON.stringify(clickOk.content));
  assert.equal(calls.execute.length, 1);

  process.env.BRC_GUI_ALLOW_SENSITIVE = '1';
  const allowed = await callTool('gui_act', { actions: [{ type: 'type', text: 'hello' }], observe: false });
  assert.ok(!allowed.isError, JSON.stringify(allowed.content));
  assert.equal(calls.execute.length, 2);
  delete process.env.BRC_GUI_ALLOW_SENSITIVE;

  const run = await runGuiLoop({
    backend, planner: { name: 'scripted', plan: async () => ({ actions: ['T "hello"'] }) },
    goal: 'fill the field', maxSteps: 2, timeoutMs: 5000, allowSensitive: false, checkCancelled: () => {},
  });
  assert.equal(run.status, 'escalated');
  assert.equal(run.escalationCode, 'GUI_CONFIRMATION_REQUIRED');
  assert.equal(calls.execute.length, 2, 'gui_run did not type into the password field');

  // The real driver end-to-end: helper mode "password" reports IsPassword through probe.
  const native = makeDriver('password');
  const caps = await native.driver.capabilities();
  assert.equal(caps.status, 'ready');
  const guard = await checkPasswordFieldTyping(native.driver, [{ type: 'type', text: 'x' }], false);
  assert.equal(guard.blocked, true);
  const allowedGuard = await checkPasswordFieldTyping(native.driver, [{ type: 'type', text: 'x' }], true);
  assert.equal(allowedGuard.blocked, false);
  const nativeObs = await native.driver.observe({ includeImage: false });
  assert.match(nativeObs.notes.join(' '), /password field/);
  native.driver.dispose();

  delete process.env.BRC_GUI_ENABLED;
  setBackend(null);
});

test('expectedWindowId is verified through probe() without a pre-action screenshot', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const probes = [];
  const { backend, calls } = fakeBackend({
    backend: {
      async probe() {
        probes.push(1);
        return { isPassword: false, windowId: 'win-7', frameId: 'f_' + 'c'.repeat(16), screenHash: 'c'.repeat(64), windowTitle: 'Notepad', capturedAt: Date.now() };
      },
    },
  });
  setBackend(backend);
  resetRunner();

  const match = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedWindowId: 'win-7', observe: false });
  assert.ok(!match.isError, JSON.stringify(match.content));
  assert.equal(calls.observe.length, 0, 'probe replaces the pre-action screenshot');
  assert.equal(probes.length, 1);
  assert.equal(calls.execute.length, 1);

  const mismatch = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedWindowId: 'win-other' });
  assert.equal(mismatch.isError, true);
  assert.equal(mismatch.structuredContent.error.code, 'GUI_STALE_STATE');
  assert.equal(mismatch.structuredContent.current.windowId, 'win-7');
  assert.equal(calls.execute.length, 1, 'nothing was executed on a window mismatch');

  const unknownWindow = fakeBackend({
    backend: { async probe() { return { isPassword: false, capturedAt: Date.now() }; } },
  });
  setBackend(unknownWindow.backend);
  resetRunner();
  const unverifiable = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], expectedWindowId: 'win-7' });
  assert.equal(unverifiable.structuredContent.error.code, 'GUI_STALE_STATE');
  assert.equal(unverifiable.structuredContent.current.windowId, null);
  delete process.env.BRC_GUI_ENABLED;
  setBackend(null);
});

test('factory resolves windows-native only when the helper is available and forces fallbacks cleanly', async () => {
  const withHelper = { BRC_GUI_HELPER_PATH: fixture };
  assert.equal(helperAvailable(withHelper), true);
  assert.equal(resolveGuiBackend({ platform: 'win32', env: withHelper, providers: new Map() }).id, 'computer-use-mcp');
  // Default global registry has windows-native registered.
  assert.equal(resolveGuiBackend({ platform: 'win32', env: withHelper }).id, 'windows-native');
  assert.equal(resolveGuiBackend({ platform: 'linux', env: withHelper }).id, 'computer-use-mcp');
  const noHelper = resolveGuiBackend({ platform: 'win32', env: {} });
  assert.equal(noHelper.id, 'computer-use-mcp');
  assert.equal(resolveGuiBackend({ platform: 'win32', env: { ...withHelper, BRC_GUI_BACKEND: 'computer-use-mcp' } }).id, 'computer-use-mcp');
  assert.equal(resolveGuiBackend({ platform: 'win32', env: { BRC_GUI_BACKEND: 'windows-native' } }).id, 'windows-native');
});

test('oversized helper frames are shrunk to the frame budget and _meta.guiTiming is reported', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { driver } = makeDriver('big-frame');
  const obs = await driver.observe({ mode: 'image' });
  assert.equal(obs.image.mimeType, 'image/jpeg');
  assert.ok(obs.image.encodedBytes <= 256 * 1024, `encoded ${obs.image.encodedBytes} bytes`);
  assert.match(obs.notes.join(' '), /frame budget/i);
  assert.ok(obs.image.width <= 900 && obs.image.height <= 700, 'frame is never enlarged');

  setBackend(driver);
  resetRunner();
  const started = Date.now();
  const out = await callTool('gui_observe', { mode: 'image', includeImage: false });
  assert.ok(!out.isError, JSON.stringify(out.content));
  assert.equal(typeof out._meta.guiTiming.observeMs, 'number');
  assert.ok(out._meta.guiTiming.observeMs >= 0);
  assert.ok(Date.now() - started < 5000);

  const act = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], observe: false });
  assert.ok(!act.isError, JSON.stringify(act.content));
  assert.equal(typeof act._meta.guiTiming.executeMs, 'number');

  driver.dispose();
  delete process.env.BRC_GUI_ENABLED;
  setBackend(null);
});
