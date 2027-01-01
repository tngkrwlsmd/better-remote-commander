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
const { setGuiPlanner } = await import('../dist/runtime/gui-planner.js');
const { AgentError } = await import('../dist/runtime/errors.js');

const driversToDispose = [];
const tempFiles = [home];

after(async () => {
  for (const driver of driversToDispose) { try { driver.dispose(); } catch { /* ignore */ } }
  setGuiPlanner(null);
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

test('visible AI cursor + control bar are ON by default (showCursor:false or BRC_GUI_SHOW_CURSOR=0 opts out) and interrupt arm/status/disarm reach the helper', async () => {
  // Default: execute asks the helper for the persistent AI cursor + control bar + glide.
  const byDefault = makeDriver('normal');
  await byDefault.driver.execute([{ type: 'move', x: 5, y: 6 }]);
  const defaultAction = readLog(byDefault.logPath).find((req) => req.cmd === 'action');
  assert.equal(defaultAction.showCursor, true);
  assert.equal('glideMs' in defaultAction, false);

  // Explicit benchmark opt-out (showCursor:false → zero overlay/glide overhead).
  const off = makeDriver('normal', { options: { showCursor: false } });
  await off.driver.execute([{ type: 'move', x: 5, y: 6 }]);
  const offAction = readLog(off.logPath).find((req) => req.cmd === 'action');
  assert.equal(offAction.showCursor, false);

  // Custom glide duration is forwarded together with showCursor.
  const on = makeDriver('normal', { options: { showCursor: true, glideMs: 120 } });
  await on.driver.execute([{ type: 'click', x: 10, y: 20 }]);
  const onAction = readLog(on.logPath).find((req) => req.cmd === 'action');
  assert.equal(onAction.showCursor, true);
  assert.equal(onAction.glideMs, 120);

  // Env opt-out disables the overlay; env glide duration still applies.
  const envLog = tempLog('log-showcursor-env.jsonl');
  const envDriver = new WindowsNativeDriver({
    platform: 'win32',
    env: { ...process.env, FAKE_GUI_HELPER_LOG: envLog, BRC_GUI_SHOW_CURSOR: '0', BRC_GUI_CURSOR_GLIDE_MS: '90' },
    helperPath: fixture,
  });
  driversToDispose.push(envDriver);
  await envDriver.execute([{ type: 'click', x: 1, y: 2 }]);
  const envAction = readLog(envLog).find((req) => req.cmd === 'action');
  assert.equal(envAction.showCursor, false);
  assert.equal(envAction.glideMs, 90);

  const armed = await on.driver.armInterrupt();
  assert.deepEqual(armed, { armed: true, available: true });
  const status = await on.driver.interruptStatus();
  assert.equal(status.armed, true);
  assert.equal(status.available, true);
  assert.equal(status.paused, false);
  assert.equal(status.triggered, false);
  assert.equal(typeof status.resumeSeq, 'number');
  assert.deepEqual(status.overlay, { cursorVisible: true, controlBarVisible: true, barState: 'active', excludeFromCapture: true });
  await on.driver.disarmInterrupt();
  const commands = readLog(on.logPath).map((req) => req.cmd);
  assert.ok(commands.includes('interrupt_arm'));
  assert.ok(commands.includes('interrupt_status'));
  assert.ok(commands.includes('interrupt_disarm'));
  on.driver.dispose();
  off.driver.dispose();
  byDefault.driver.dispose();
  envDriver.dispose();
});

test('floating bar pause ([일시정지] → 일시정지됨) and [중단] user_button surface through the driver', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  // Paused: interruptStatus reports paused + resumeSeq + the paused bar (cursor hidden), and an
  // action answers GUI_PAUSED without being replayed.
  const paused = makeDriver('paused');
  const pausedStatus = await paused.driver.interruptStatus();
  assert.equal(pausedStatus.paused, true);
  assert.equal(pausedStatus.triggered, false);
  assert.equal(pausedStatus.resumeSeq, 0);
  assert.deepEqual(pausedStatus.overlay, { cursorVisible: false, controlBarVisible: true, barState: 'paused', excludeFromCapture: true });
  await assert.rejects(
    () => paused.driver.execute([{ type: 'click', x: 5, y: 5 }]),
    (error) => error.code === 'GUI_PAUSED' && /paused/.test(error.message),
  );
  const pausedLog = readLog(paused.logPath);
  assert.equal(pausedLog.filter((req) => req.cmd === 'action').length, 1, 'the paused action was not retried');
  assert.ok(pausedLog.some((req) => req.cmd === 'release_all'), 'held inputs were released on pause');
  setBackend(paused.driver);
  resetRunner();
  const act = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }], observe: false });
  assert.equal(act.isError, true);
  assert.equal(act.structuredContent.error.code, 'GUI_PAUSED');
  assert.equal(act.structuredContent.status, 'paused');
  assert.equal(act.structuredContent.paused, true);
  paused.driver.dispose();

  // Hard stop ([중단] button): reason user_button, GUI_USER_INTERRUPTED, cursor and bar hidden.
  const stopped = makeDriver('user_button');
  const stopStatus = await stopped.driver.interruptStatus();
  assert.equal(stopStatus.triggered, true);
  assert.equal(stopStatus.reason, 'user_button');
  assert.deepEqual(stopStatus.overlay, { cursorVisible: false, controlBarVisible: false, barState: 'hidden', excludeFromCapture: false });
  await assert.rejects(
    () => stopped.driver.execute([{ type: 'click', x: 5, y: 5 }]),
    (error) => error.code === 'GUI_USER_INTERRUPTED' && /user_button/.test(error.message),
  );
  stopped.driver.dispose();
  setBackend(null);
  delete process.env.BRC_GUI_ENABLED;
});

test('GUI_USER_INTERRUPTED stops the batch without retry, releases inputs and surfaces in gui_act and gui_run', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  // Driver level: the helper reports the local user interrupt -> one action request, one clean release.
  const { driver, logPath } = makeDriver('interrupt');
  await assert.rejects(
    () => driver.execute([{ type: 'click', x: 1, y: 2 }, { type: 'click', x: 3, y: 4 }]),
    (error) => error.code === 'GUI_USER_INTERRUPTED' && /interrupted/.test(error.message),
  );
  let log = readLog(logPath);
  assert.equal(log.filter((req) => req.cmd === 'action').length, 1, 'the interrupted batch was never replayed');
  assert.equal(log.filter((req) => req.cmd === 'release_all').length, 1, 'held inputs were released');

  // gui_act: the runner releases inputs and the tool reports GUI_USER_INTERRUPTED cleanly.
  setBackend(driver);
  resetRunner();
  const act = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 10 }, { type: 'click', x: 11, y: 11 }], observe: false });
  assert.equal(act.isError, true);
  assert.equal(act.structuredContent.error.code, 'GUI_USER_INTERRUPTED');
  assert.equal(act.structuredContent.status, 'interrupted');
  assert.equal(act.structuredContent.interrupted, true);
  log = readLog(logPath);
  assert.equal(log.filter((req) => req.cmd === 'action').length, 2, 'only the first action of the batch was attempted');
  assert.ok(log.filter((req) => req.cmd === 'release_all').length >= 2, 'held inputs were released on the interrupt');
  driver.dispose();

  // gui_run: guard armed for the whole run, stopped on the first interrupted action, disarmed after.
  process.env.BRC_GUI_RUN = '1';
  const calls = { execute: 0, release: 0, armed: 0, disarmed: 0 };
  const backend = {
    id: 'fake-interrupt',
    async capabilities() {
      return { driver: 'fake-interrupt', platform: 'win32', status: 'ready', display: true, tree: true, image: true, input: true, permissions: 'granted' };
    },
    async observe() {
      return {
        frameId: 'f_' + 'c'.repeat(16), screenHash: 'c'.repeat(64), mode: 'image', requestedMode: 'hybrid',
        driver: 'fake-interrupt', platform: 'win32', windowId: 'win-7', screen: { width: 1000, height: 800 }, capturedAt: Date.now(),
      };
    },
    async execute() {
      calls.execute++;
      throw new AgentError('GUI_USER_INTERRUPTED', 'The local user interrupted GUI control (mouse_move); held inputs were released.');
    },
    async releaseAllInputs() { calls.release++; },
    async armInterrupt() { calls.armed++; },
    async disarmInterrupt() { calls.disarmed++; },
  };
  setBackend(backend);
  resetRunner();
  setGuiPlanner({ name: 'scripted', plan: async () => ({ actions: ['C 10 20', 'C 30 40'] }) });
  const run = await callTool('gui_run', { goal: 'click the buttons', maxSteps: 3, timeoutMs: 5000 });
  assert.equal(run.isError, true);
  assert.equal(run.structuredContent.error.code, 'GUI_USER_INTERRUPTED');
  assert.equal(run.structuredContent.status, 'interrupted');
  assert.equal(run.structuredContent.interrupted, true);
  assert.equal(run.structuredContent.escalationCode, 'GUI_USER_INTERRUPTED');
  assert.equal(run.structuredContent.history.at(-1).error, 'GUI_USER_INTERRUPTED');
  assert.equal(calls.execute, 1, 'the run stopped on the first interrupted action without retrying');
  assert.ok(calls.release >= 1, 'held inputs were released');
  assert.equal(calls.armed, 1, 'the interrupt guard was armed for the whole run');
  assert.equal(calls.disarmed, 1, 'the interrupt guard was disarmed after the run');

  setGuiPlanner(null);
  delete process.env.BRC_GUI_RUN;
  delete process.env.BRC_GUI_ENABLED;
  setBackend(null);
});

// ---------------------------------------------------------------------------
// P0-2: persistent control-session lease (overlay/guard stays armed across calls)
// ---------------------------------------------------------------------------
test('P0-2 session lease keeps the overlay armed across gui_act and gui_observe and ends on disarm / keepArmed:false', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { resetGuiSessionState } = await import('../dist/tools/gui-tools.js');
  resetGuiSessionState();
  const { driver, logPath } = makeDriver('normal');
  try {
    setBackend(driver);
    resetRunner();
    const first = await callTool('gui_act', { actions: [{ type: 'click', x: 10, y: 20 }], observe: true });
    assert.ok(!first.isError, JSON.stringify(first.content).slice(0, 400));
    assert.equal(first.structuredContent.overlay.armed, true);
    assert.equal(first.structuredContent.overlay.visible, true);
    assert.equal(first.structuredContent.overlay.barState, 'active');

    const obs = await callTool('gui_observe', { mode: 'image', includeImage: false });
    assert.ok(!obs.isError);
    assert.equal(obs.structuredContent.overlay.armed, true, 'gui_observe keeps the session armed');
    assert.equal(obs.structuredContent.overlay.visible, true);

    const second = await callTool('gui_act', { actions: [{ type: 'click', x: 11, y: 21 }], observe: false });
    assert.ok(!second.isError);
    assert.equal(second.structuredContent.overlay.armed, true);
    assert.equal(second.structuredContent.overlay.visible, true);

    let log = readLog(logPath);
    assert.ok(log.some((r) => r.cmd === 'interrupt_arm' && r.leaseMs > 0), 'session arm carries the lease duration');
    assert.ok(log.filter((r) => r.cmd === 'action').every((r) => r.keepArmed === true), 'gui_act batches keep the session armed');
    assert.equal(log.filter((r) => r.cmd === 'interrupt_disarm').length, 0, 'the guard stays armed between calls');

    const disarmed = await callTool('gui_act', { actions: [{ type: 'disarm' }], observe: false });
    assert.ok(!disarmed.isError, JSON.stringify(disarmed.content).slice(0, 400));
    assert.equal(disarmed.structuredContent.overlay.armed, false);
    assert.equal(disarmed.structuredContent.overlay.visible, false);
    log = readLog(logPath);
    assert.ok(log.some((r) => r.cmd === 'interrupt_disarm'), 'disarm action unarms the helper');

    const oneShot = await callTool('gui_act', { actions: [{ type: 'click', x: 12, y: 22 }], observe: true, keepArmed: false });
    assert.ok(!oneShot.isError);
    assert.equal(oneShot.structuredContent.overlay.armed, false, 'keepArmed:false ends the session');
    assert.equal(oneShot.structuredContent.overlay.visible, false);
    log = readLog(logPath);
    assert.equal(log.filter((r) => r.cmd === 'action').at(-1).keepArmed, false);
  } finally {
    resetGuiSessionState();
    driver.dispose();
    setBackend(null);
    resetRunner();
    delete process.env.BRC_GUI_ENABLED;
  }
});

test('P0-2 session lease expires after the idle timeout and hides the overlay (refreshed by gui_observe)', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  process.env.BRC_GUI_SESSION_LEASE_MS = '150';
  const { resetGuiSessionState } = await import('../dist/tools/gui-tools.js');
  resetGuiSessionState();
  const { driver, logPath } = makeDriver('normal');
  try {
    setBackend(driver);
    resetRunner();
    const first = await callTool('gui_act', { actions: [{ type: 'click', x: 5, y: 6 }], observe: false });
    assert.equal(first.structuredContent.overlay.armed, true);
    // A gui_observe inside the lease refreshes it, so it is still armed right after.
    await new Promise((r) => setTimeout(r, 70));
    const mid = await callTool('gui_observe', { mode: 'image', includeImage: false });
    assert.equal(mid.structuredContent.overlay.armed, true);
    await new Promise((r) => setTimeout(r, 90));
    const still = await callTool('gui_observe', { mode: 'image', includeImage: false });
    assert.equal(still.structuredContent.overlay.armed, true, 'gui_observe refreshed the idle lease');
    // Now let the idle lease expire with no further calls.
    await new Promise((r) => setTimeout(r, 320));
    const afterIdle = await callTool('gui_observe', { mode: 'image', includeImage: false });
    assert.equal(afterIdle.structuredContent.overlay.armed, false);
    assert.equal(afterIdle.structuredContent.overlay.visible, false);
    assert.ok(readLog(logPath).some((r) => r.cmd === 'interrupt_disarm'), 'idle expiry disarms the helper');
  } finally {
    resetGuiSessionState();
    driver.dispose();
    setBackend(null);
    resetRunner();
    delete process.env.BRC_GUI_SESSION_LEASE_MS;
    delete process.env.BRC_GUI_ENABLED;
  }
});

// ---------------------------------------------------------------------------
// P0-3: safe multi-app window/control primitives (hotkey blocks stay intact)
// ---------------------------------------------------------------------------
test('P0-3 gui_act list_windows / focus_window / close_window primitives and uiaControls bounds', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { resetGuiSessionState } = await import('../dist/tools/gui-tools.js');
  resetGuiSessionState();
  const { driver } = makeDriver('normal');
  try {
    setBackend(driver);
    resetRunner();
    const listed = await callTool('gui_act', { actions: [{ type: 'list_windows' }], observe: false });
    assert.ok(!listed.isError, JSON.stringify(listed.content).slice(0, 400));
    const out = listed.structuredContent.executed[0];
    assert.equal(out.ok, true);
    assert.equal(out.result.count, 3);
    assert.equal(out.result.foregroundWindowId, '123456');
    const notepad = out.result.windows.find((w) => w.windowId === '123456');
    assert.equal(notepad.title, 'Notepad');
    assert.equal(notepad.isForeground, true);
    assert.deepEqual(notepad.rect, { x: 0, y: 0, width: 800, height: 600 });
    const edge = out.result.windows.find((w) => w.windowId === '222001');
    assert.equal(edge.title, 'Edge');
    assert.equal(edge.isForeground, false);

    const focused = await callTool('gui_act', { actions: [{ type: 'focus_window', windowId: '222001' }], observe: false });
    assert.ok(!focused.isError, JSON.stringify(focused.content).slice(0, 400));
    assert.equal(focused.structuredContent.executed[0].ok, true);
    assert.equal(focused.structuredContent.executed[0].result.focused, true);
    assert.equal(focused.structuredContent.executed[0].result.foregroundWindowId, '222001');

    const listed2 = await callTool('gui_act', { actions: [{ type: 'list_windows' }], observe: false });
    assert.equal(listed2.structuredContent.executed[0].result.foregroundWindowId, '222001');
    assert.equal(listed2.structuredContent.executed[0].result.windows[0].windowId, '222001');
    assert.equal(listed2.structuredContent.executed[0].result.windows[0].isForeground, true);

    const missingFocus = await callTool('gui_act', { actions: [{ type: 'focus_window', windowId: '999999' }], observe: false });
    assert.equal(missingFocus.isError, true);
    assert.equal(missingFocus.structuredContent.executed[0].ok, false);
    assert.match(missingFocus.structuredContent.executed[0].error, /GUI_WINDOW_FOCUS_FAILED/);

    const closed = await callTool('gui_act', { actions: [{ type: 'close_window', windowId: '333002' }], observe: false });
    assert.ok(!closed.isError);
    assert.equal(closed.structuredContent.executed[0].ok, true);
    assert.equal(closed.structuredContent.executed[0].result.posted, true);
    const listed3 = await callTool('gui_act', { actions: [{ type: 'list_windows' }], observe: false });
    assert.equal(listed3.structuredContent.executed[0].result.count, 2);
    assert.ok(!listed3.structuredContent.executed[0].result.windows.some((w) => w.windowId === '333002'));

    const missingClose = await callTool('gui_act', { actions: [{ type: 'close_window', windowId: '333002' }], observe: false });
    assert.equal(missingClose.isError, true);
    assert.match(missingClose.structuredContent.executed[0].error, /GUI_WINDOW_CLOSE_FAILED/);

    // Observation summary carries compact bounds for every control (targetable without a screenshot).
    const obs = await callTool('gui_observe', { mode: 'image', includeImage: false });
    const controls = obs.structuredContent.observation.uiaControls.controls;
    assert.ok(controls.length > 0);
    for (const control of controls) assert.deepEqual(Object.keys(control.bounds).sort(), ['height', 'width', 'x', 'y']);
  } finally {
    resetGuiSessionState();
    driver.dispose();
    setBackend(null);
    resetRunner();
    delete process.env.BRC_GUI_ENABLED;
  }
});

test('P0-3 gui_act click_control resolves the UIA control exactly and clicks its center, with sensitive + hotkey guards intact', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { resetGuiSessionState } = await import('../dist/tools/gui-tools.js');
  resetGuiSessionState();
  const { driver, logPath } = makeDriver('normal');
  try {
    setBackend(driver);
    resetRunner();
    const beforeObs = await callTool('gui_observe', { mode: 'image', includeImage: false });
    assert.equal(beforeObs.structuredContent.observation.windowId, '123456');
    const clicked = await callTool('gui_act', { actions: [{ type: 'click_control', name: 'Save' }], observe: false });
    assert.ok(!clicked.isError, JSON.stringify(clicked.content).slice(0, 400));
    const outcome = clicked.structuredContent.executed[0];
    assert.equal(outcome.ok, true);
    assert.equal(outcome.result.name, 'Save');
    assert.equal(outcome.result.centerX, 140);
    assert.equal(outcome.result.centerY, 215);
    const log = readLog(logPath);
    const findReq = log.find((r) => r.cmd === 'uia_find');
    assert.equal(findReq.name, 'Save');
    assert.equal(findReq.windowId, '123456');
    const clickReq = log.filter((r) => r.cmd === 'action').at(-1);
    assert.deepEqual(clickReq.actions, [{ type: 'click', x: 140, y: 215, button: 'left' }]);

    // No matching control -> GUI_UIA_NOT_FOUND without clicking.
    const notFoundLog = tempLog('log-notfound.jsonl');
    const notFound = new WindowsNativeDriver({
      platform: 'win32',
      env: { ...process.env, FAKE_GUI_HELPER_LOG: notFoundLog, FAKE_GUI_HELPER_UIA_MODE: 'notfound' },
      helperPath: fixture,
    });
    driversToDispose.push(notFound);
    setBackend(notFound);
    resetRunner();
    resetGuiSessionState();
    const missing = await callTool('gui_act', { actions: [{ type: 'click_control', name: 'NoSuchControl' }], observe: false });
    assert.equal(missing.isError, true);
    assert.equal(missing.structuredContent.executed[0].ok, false);
    assert.match(missing.structuredContent.executed[0].error, /GUI_UIA_NOT_FOUND/);
    assert.equal(readLog(notFoundLog).filter((r) => r.cmd === 'action').length, 0, 'no click is sent when nothing matched');
    notFound.dispose();

    // Password-flagged control stays blocked unless allowSensitive.
    const pwLog = tempLog('log-pw.jsonl');
    const pw = new WindowsNativeDriver({
      platform: 'win32',
      env: { ...process.env, FAKE_GUI_HELPER_LOG: pwLog, FAKE_GUI_HELPER_UIA_MODE: 'password' },
      helperPath: fixture,
    });
    driversToDispose.push(pw);
    setBackend(pw);
    resetRunner();
    resetGuiSessionState();
    const blockedPw = await callTool('gui_act', { actions: [{ type: 'click_control', name: 'secret123' }], observe: false });
    assert.equal(blockedPw.isError, true);
    assert.equal(blockedPw.structuredContent.executed[0].ok, false);
    assert.match(blockedPw.structuredContent.executed[0].error, /GUI_CONFIRMATION_REQUIRED/);
    pw.dispose();

    // Destructive control label is rejected before any UIA search/click.
    const before = readLog(logPath).length;
    const destructive = await callTool('gui_act', { actions: [{ type: 'click_control', name: '삭제' }], observe: false });
    assert.equal(destructive.isError, true);
    assert.equal(destructive.structuredContent.error.code, 'GUI_CONFIRMATION_REQUIRED');
    assert.ok(destructive.structuredContent.reasons.includes('gui_destructive_label'));
    assert.equal(readLog(logPath).length, before, 'nothing reached the helper');

    // Existing sensitive hotkey blocks stay in force (allowSensitive=false).
    for (const [keys, reason] of [['meta+e', 'gui_system_window_shortcut'], ['alt+tab', 'gui_system_window_shortcut'], ['alt+f4', 'gui_close_window_shortcut']]) {
      const blockedKey = await callTool('gui_act', { actions: [{ type: 'key', keys }], observe: false });
      assert.equal(blockedKey.isError, true, `${keys} must stay blocked`);
      assert.equal(blockedKey.structuredContent.error.code, 'GUI_CONFIRMATION_REQUIRED');
      assert.ok(blockedKey.structuredContent.reasons.includes(reason), JSON.stringify(blockedKey.structuredContent));
    }
    assert.equal(readLog(logPath).filter((r) => r.cmd === 'action').length, 1, 'blocked hotkeys never reached the helper');
  } finally {
    resetGuiSessionState();
    setBackend(null);
    resetRunner();
    delete process.env.BRC_GUI_ENABLED;
    driver.dispose();
  }
});
