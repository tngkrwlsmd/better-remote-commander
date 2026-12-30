// Phase 2 GUI runner: frame hash/diff, tree deltas, repeat guardrail, cancellation cleanup,
// bounds, ROI and opt-in diff delivery, plus gui_observe/gui_act handler integration.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const home = mkdtempSync(path.join(os.tmpdir(), 'brc-gui-runner-'));
process.env.BRC_HOME = home;
for (const key of ['BRC_GUI_ENABLED', 'BRC_GUI_RUN', 'BRC_GUI_ALLOW_SENSITIVE', 'BRC_GUI_ALLOW_DIFF']) delete process.env[key];

const sharp = (await import('sharp')).default;
sharp.concurrency(1);
const { withCallContext } = await import('../dist/context.js');
const { GuiRunner, diffTree, resetGuiRunner } = await import('../dist/runtime/gui-runner.js');
const { parseGuiActions } = await import('../dist/runtime/gui-action-parser.js');
const { setGuiBackend } = await import('../dist/runtime/gui-drivers/index.js');
const { callTool } = await import('../dist/dispatcher.js');
const { finalizeGuiResult, publicObservation } = await import('../dist/tools/gui-tools.js');
const { configManager } = await import('../dist/core/config-manager.js');

after(async () => {
  setGuiBackend(null);
  resetGuiRunner();
  await configManager.close().catch(() => {});
  rmSync(home, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 });
});

async function solidPng(width, height, r = 0, g = 0, b = 0) {
  return sharp({ create: { width, height, channels: 3, background: { r, g, b } } }).png().toBuffer();
}

async function blackWithWhiteSquare(width, height, sx, sy, sw, sh) {
  const raw = Buffer.alloc(width * height * 3, 0);
  for (let y = sy; y < sy + sh; y++) for (let x = sx; x < sx + sw; x++) {
    const i = (y * width + x) * 3;
    raw[i] = 255; raw[i + 1] = 255; raw[i + 2] = 255;
  }
  return sharp(raw, { raw: { width, height, channels: 3 } }).png().toBuffer();
}

function makeBackend(spec = {}) {
  const calls = { observe: [], execute: [], release: 0 };
  let obsCount = 0;
  const backend = {
    id: 'fake',
    async capabilities() {
      return { driver: 'fake', platform: 'linux', status: 'ready', display: true, tree: spec.trees !== undefined, image: true, input: true, permissions: 'granted' };
    },
    async observe(req = {}) {
      calls.observe.push(req);
      const idx = obsCount++;
      const image = spec.images ? spec.images[Math.min(idx, spec.images.length - 1)] : undefined;
      const tree = spec.trees ? spec.trees[Math.min(idx, spec.trees.length - 1)] : undefined;
      const hashSource = image ? image.buffer : Buffer.from(JSON.stringify(tree ?? { n: idx }));
      const screenHash = createHash('sha256').update(hashSource).digest('hex');
      const obs = {
        frameId: 'f_' + screenHash.slice(0, 16), screenHash,
        mode: spec.trees !== undefined && req.mode === 'tree' ? 'tree' : 'image',
        requestedMode: req.mode ?? 'hybrid', driver: 'fake', platform: 'linux',
        screen: spec.screen ?? { width: 100, height: 100 }, capturedAt: Date.now(),
        ...(spec.windowId ? { windowId: spec.windowId } : {}),
      };
      if (tree) obs.tree = tree;
      if (image && req.includeImage !== false) {
        obs.image = { data: image.buffer.toString('base64'), mimeType: image.mimeType ?? 'image/png', width: image.width, height: image.height, encodedBytes: image.buffer.length };
        obs.imageMeta = { width: image.width, height: image.height, encodedBytes: image.buffer.length, mimeType: image.mimeType ?? 'image/png', delivery: 'full' };
      }
      return obs;
    },
    async execute(actions) {
      calls.execute.push(...actions);
      return actions.map((action, i) => {
        const fail = spec.failOn ? spec.failOn(action) : false;
        return { index: i, action, ok: !fail, ms: 1, ...(fail ? { error: 'fixture failure' } : {}) };
      });
    },
    async releaseAllInputs() { calls.release++; },
  };
  return { backend, calls };
}

const A = { buffer: await solidPng(64, 32, 10, 20, 30), mimeType: 'image/png', width: 64, height: 32 };
const B = { buffer: await solidPng(64, 32, 200, 20, 30), mimeType: 'image/png', width: 64, height: 32 };

test('frame hash diffing via sinceFrameId and the recent frame cache', async () => {
  const { backend } = makeBackend({ images: [A, A, B], screen: { width: 64, height: 32 } });
  const runner = new GuiRunner(backend);
  const first = await runner.observe({ includeImage: true });
  assert.equal(first.changed, undefined);
  assert.deepEqual(first.screen, { width: 64, height: 32 });
  assert.equal(runner.currentFrameId, first.frameId);

  const same = await runner.observe({ includeImage: true, sinceFrameId: first.frameId });
  assert.equal(same.changed, false);
  assert.equal(same.sinceFrameId, first.frameId);
  assert.equal(same.diff.baseFrameId, first.frameId);
  assert.equal(same.diff.changed, false);

  const changed = await runner.observe({ includeImage: true, sinceFrameId: first.frameId });
  assert.equal(changed.changed, true);
  assert.equal(changed.diff.changed, true);
  assert.notEqual(changed.screenHash, first.screenHash);

  const unknown = await runner.observe({ includeImage: true, sinceFrameId: 'f_unknown_frame' });
  assert.equal(unknown.changed, undefined);
  assert.match(unknown.notes.join(' '), /not in the recent frame cache/);
});

test('UI-tree mode reports added, removed and changed element deltas', async () => {
  const windowNode = (children) => ({ id: 'w1', role: 'window', name: 'App', x: 0, y: 0, width: 100, height: 100, children });
  const treeA = [windowNode([
    { id: 'btn', role: 'button', name: 'OK', x: 10, y: 10, width: 20, height: 10 },
    { id: 'txt', role: 'text', name: 'old', x: 10, y: 30, width: 20, height: 10 },
  ])];
  const treeB = [windowNode([
    { id: 'btn', role: 'button', name: 'Cancel', x: 10, y: 10, width: 20, height: 10 },
    { id: 'chk', role: 'checkbox', name: 'Remember', x: 10, y: 50, width: 20, height: 10 },
  ])];
  const { backend } = makeBackend({ trees: [treeA, treeB] });
  const runner = new GuiRunner(backend);
  const first = await runner.observe({ mode: 'tree', includeImage: false });
  assert.equal(first.mode, 'tree');
  const second = await runner.observe({ mode: 'tree', includeImage: false, sinceFrameId: first.frameId });
  assert.equal(second.changed, true);
  assert.deepEqual(second.diff.treeDelta.changed.map((node) => node.name), ['Cancel']);
  assert.deepEqual(second.diff.treeDelta.added.map((node) => node.name), ['Remember']);
  assert.deepEqual(second.diff.treeDelta.removed.map((node) => node.name), ['old']);

  const direct = diffTree(treeA, treeA);
  assert.deepEqual(direct, { added: [], removed: [], changed: [] });
});

test('repeat-loop guardrail escalates when (screenHash, action) repeats beyond the limit', async () => {
  const { backend, calls } = makeBackend({ images: [A], screen: { width: 64, height: 32 } });
  const runner = new GuiRunner(backend, { repeatLimit: 3 });
  await runner.observe({ includeImage: false });
  const action = parseGuiActions('C 5 5')[0];
  for (let i = 0; i < 3; i++) {
    const report = await runner.execute([action]);
    assert.equal(report.escalation, undefined, `attempt ${i + 1}`);
    assert.equal(report.outcomes[0].ok, true);
  }
  assert.equal(calls.execute.length, 3);
  const blocked = await runner.execute([action]);
  assert.ok(blocked.escalation);
  assert.equal(blocked.escalation.code, 'GUI_REPEAT_LOOP');
  assert.equal(blocked.escalation.repeatCount, 4);
  assert.equal(blocked.outcomes.length, 0, 'the escalating attempt was not executed');
  assert.equal(calls.execute.length, 3);
  assert.equal(calls.release, 1);

  // A different action on the same screen is allowed and resets the counter.
  const other = await runner.execute([parseGuiActions('C 6 6')[0]]);
  assert.equal(other.escalation, undefined);
  assert.equal(calls.execute.length, 4);

  // A different screen resets the repeat key as well (repeatLimit 1: one execution, the second attempt escalates).
  const changedBackend = makeBackend({ images: [A, B], screen: { width: 64, height: 32 } });
  const runner2 = new GuiRunner(changedBackend.backend, { repeatLimit: 1 });
  await runner2.observe({ includeImage: false });
  const once = await runner2.execute([action]);
  assert.equal(once.escalation, undefined);
  const twice = await runner2.execute([action]);
  assert.equal(twice.escalation.code, 'GUI_REPEAT_LOOP');
  assert.equal(twice.escalation.repeatCount, 2);
  await runner2.observe({ includeImage: false }); // new screen hash
  const afterScreenChange = await runner2.execute([action]);
  assert.equal(afterScreenChange.escalation, undefined);
});

test('batch execution stops on the first failed action unless stopOnError is false', async () => {
  const { backend, calls } = makeBackend({ failOn: (action) => action.type === 'type' && action.text === 'bad' });
  const runner = new GuiRunner(backend);
  const actions = parseGuiActions(['C 1 2', 'T bad', 'C 3 4']);
  const stopped = await runner.execute(actions);
  assert.equal(stopped.stoppedEarly, true);
  assert.deepEqual(stopped.outcomes.map((item) => item.ok), [true, false]);
  assert.equal(calls.execute.length, 2);

  const continued = await runner.execute(actions, { stopOnError: false });
  assert.equal(continued.stoppedEarly, false);
  assert.deepEqual(continued.outcomes.map((item) => item.ok), [true, false, true]);
  assert.equal(calls.execute.length, 5);
});

test('coordinates outside the observed screen are rejected before input is sent', async () => {
  const { backend, calls } = makeBackend({ images: [A], screen: { width: 64, height: 32 } });
  const runner = new GuiRunner(backend);
  await runner.observe({ includeImage: false });
  const report = await runner.execute(parseGuiActions(['C 100 10', 'C 10 10']));
  assert.equal(report.outcomes.length, 1);
  assert.equal(report.outcomes[0].ok, false);
  assert.match(report.outcomes[0].error, /GUI_OUT_OF_BOUNDS/);
  assert.equal(report.stoppedEarly, true);
  assert.equal(calls.execute.length, 0);

  const drag = await runner.execute([{ type: 'drag', fromX: 1, fromY: 1, toX: 2, toY: 99 }]);
  assert.equal(drag.outcomes[0].ok, false);
  assert.match(drag.outcomes[0].error, /GUI_OUT_OF_BOUNDS/);
});

test('cancellation releases inputs before propagating from execute and wait', async () => {
  const { backend, calls } = makeBackend();
  const runner = new GuiRunner(backend);
  const aborted = AbortSignal.abort(new DOMException('Cancelled by the relay.', 'AbortError'));
  await assert.rejects(
    () => withCallContext({ id: 'c1', client: null, remote: true, signal: aborted }, () => runner.execute(parseGuiActions('C 1 1'))),
    (error) => error.name === 'AbortError',
  );
  assert.equal(calls.release, 1);
  assert.equal(calls.execute.length, 0);

  const controller = new AbortController();
  setTimeout(() => controller.abort(new DOMException('Cancelled by the relay.', 'AbortError')), 30);
  const started = Date.now();
  await assert.rejects(
    () => withCallContext({ id: 'c2', client: null, remote: true, signal: controller.signal }, () => runner.execute([{ type: 'wait', ms: 2000 }])),
    (error) => error.name === 'AbortError',
  );
  assert.ok(Date.now() - started < 800, 'wait was interrupted promptly');
  assert.equal(calls.release, 2);
});

test('emergency stop releases inputs and aborts further actions', async () => {
  const { backend, calls } = makeBackend();
  const runner = new GuiRunner(backend);
  await runner.emergencyStop('owner pressed stop');
  assert.equal(calls.release, 1);
  await assert.rejects(() => runner.execute(parseGuiActions('C 1 1')), (error) => error.code === 'GUI_EMERGENCY_STOP');
  runner.clearEmergencyStop();
  const report = await runner.execute(parseGuiActions('C 1 1'));
  assert.equal(report.outcomes[0].ok, true);
});

test('ROI delivery returns a cropped image and rejects regions outside the screen', async () => {
  const { backend } = makeBackend({ images: [A], screen: { width: 64, height: 32 } });
  const runner = new GuiRunner(backend);
  const observation = await runner.observe({ includeImage: true, imageDelivery: 'roi', roi: { x: 8, y: 4, width: 16, height: 8 } });
  assert.equal(observation.imageMeta.delivery, 'roi');
  assert.deepEqual(observation.imageMeta.region, { x: 8, y: 4, width: 16, height: 8 });
  assert.equal(observation.image.width, 16);
  assert.equal(observation.image.height, 8);
  const meta = await sharp(Buffer.from(observation.image.data, 'base64')).metadata();
  assert.equal(meta.width, 16);
  assert.equal(meta.height, 8);
  await assert.rejects(
    () => runner.observe({ includeImage: true, imageDelivery: 'roi', roi: { x: 60, y: 0, width: 16, height: 8 } }),
    (error) => error.code === 'GUI_OUT_OF_BOUNDS',
  );
});

test('opt-in diff delivery returns the full base frame plus dirty rects', async () => {
  const base = { buffer: await blackWithWhiteSquare(128, 128, 0, 0, 0, 0), mimeType: 'image/png', width: 128, height: 128 };
  const next = { buffer: await blackWithWhiteSquare(128, 128, 40, 50, 12, 12), mimeType: 'image/png', width: 128, height: 128 };
  const { backend } = makeBackend({ images: [base, next, next], screen: { width: 128, height: 128 } });
  const runner = new GuiRunner(backend);
  const first = await runner.observe({ includeImage: true });
  const diff = await runner.observe({ includeImage: true, sinceFrameId: first.frameId, imageDelivery: 'diff' });
  assert.equal(diff.changed, true);
  assert.equal(diff.diff.baseFrameId, first.frameId);
  assert.equal(diff.diff.changedPixels, 144);
  assert.ok(diff.diff.dirtyRects.length >= 1);
  const covers = diff.diff.dirtyRects.some((r) => r.x <= 46 && 46 < r.x + r.width && r.y <= 56 && 56 < r.y + r.height);
  assert.ok(covers, JSON.stringify(diff.diff.dirtyRects));
  assert.equal(diff.image.data, base.buffer.toString('base64'), 'image is the full base frame');
  assert.equal(diff.imageMeta.delivery, 'diff');
  assert.match(diff.notes.join(' '), /base frame/);

  const unchangedBackend = makeBackend({ images: [base, base], screen: { width: 128, height: 128 } });
  const runnerUnchanged = new GuiRunner(unchangedBackend.backend);
  const baseObs = await runnerUnchanged.observe({ includeImage: true });
  const noDiff = await runnerUnchanged.observe({ includeImage: true, sinceFrameId: baseObs.frameId, imageDelivery: 'diff' });
  assert.equal(noDiff.changed, false);
  assert.deepEqual(noDiff.diff.dirtyRects, []);
  assert.equal(noDiff.diff.changedPixels, 0);

  const orphanBackend = makeBackend({ images: [base], screen: { width: 128, height: 128 } });
  const orphanRunner = new GuiRunner(orphanBackend.backend);
  const orphan = await orphanRunner.observe({ includeImage: true, sinceFrameId: 'f_missing', imageDelivery: 'diff' });
  assert.equal(orphan.diff.note, 'diff_base_unavailable');
  assert.equal(orphan.image.width, 128, 'falls back to the full current frame');
});

test('gui_act and gui_observe handlers use the parser, runner, ROI and opt-in diff', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls } = makeBackend({ images: [A, A, B], screen: { width: 64, height: 32 } });
  setGuiBackend(backend);

  const act = await callTool('gui_act', { actions: ['C 10 20', 'T "hi"', 'K enter', 'W 5'] });
  assert.ok(!act.isError, JSON.stringify(act.content));
  assert.equal(act.structuredContent.executedCount, 4);
  assert.deepEqual(calls.execute, [
    { type: 'click', x: 10, y: 20, button: 'left' },
    { type: 'type', text: 'hi' },
    { type: 'key', keys: 'enter' },
  ]);
  assert.deepEqual(act.structuredContent.executed.map((item) => item.ok), [true, true, true, true]);

  const invalid = await callTool('gui_act', { actions: ['C nope'] });
  assert.equal(invalid.isError, true);
  assert.equal(invalid.structuredContent.error.code, 'INVALID_GUI_ACTION');

  // ROI through the handler.
  resetGuiRunner();
  setGuiBackend(backend);
  const roi = await callTool('gui_observe', { region: { x: 0, y: 0, width: 16, height: 8 } });
  assert.ok(!roi.isError, JSON.stringify(roi.content));
  assert.equal(roi.structuredContent.observation.imageMeta.delivery, 'roi');
  assert.equal(roi.structuredContent.image.width, 16);
  const badRoi = await callTool('gui_observe', { region: { x: 0, y: 0, width: 200, height: 8 } });
  assert.equal(badRoi.isError, true);
  assert.equal(badRoi.structuredContent.error.code, 'GUI_OUT_OF_BOUNDS');

  // Diff is opt-in on the agent.
  const denied = await callTool('gui_observe', { diff: true, sinceFrameId: 'f_anything' });
  assert.equal(denied.isError, true);
  assert.equal(denied.structuredContent.error.code, 'GUI_DIFF_NOT_ENABLED');
  process.env.BRC_GUI_ALLOW_DIFF = '1';
  const noBase = await callTool('gui_observe', { diff: true });
  assert.equal(noBase.structuredContent.error.code, 'INVALID_ARGUMENT');
  const baseObs = await callTool('gui_observe', {});
  const baseFrameId = baseObs.structuredContent.observation.frameId;
  const diff = await callTool('gui_observe', { diff: true, sinceFrameId: baseFrameId });
  assert.ok(!diff.isError, JSON.stringify(diff.content));
  assert.equal(diff.structuredContent.observation.imageMeta.delivery, 'diff');
  assert.equal(diff.structuredContent.observation.diff.baseFrameId, baseFrameId);
  delete process.env.BRC_GUI_ALLOW_DIFF;

  // Repeat loop through the handler: 3 executions, the 4th is escalated.
  const loopBackend = makeBackend({ images: [A], screen: { width: 64, height: 32 } });
  setGuiBackend(loopBackend.backend);
  await callTool('gui_observe', { includeImage: false });
  for (let i = 0; i < 3; i++) {
    const ok = await callTool('gui_act', { actions: ['C 5 5'] });
    assert.ok(!ok.isError, `call ${i + 1}: ${JSON.stringify(ok.content)}`);
  }
  const escalated = await callTool('gui_act', { actions: ['C 5 5'] });
  assert.equal(escalated.isError, true);
  assert.equal(escalated.structuredContent.error.code, 'GUI_REPEAT_LOOP');
  assert.equal(escalated.structuredContent.escalation.code, 'GUI_REPEAT_LOOP');
  assert.equal(loopBackend.calls.execute.length, 3);
  delete process.env.BRC_GUI_ENABLED;
});


test('frame cache and stored images stay bounded', async () => {
  const { backend } = makeBackend();
  const runner = new GuiRunner(backend);
  for (let i = 0; i < 30; i++) await runner.observe({ includeImage: false });
  assert.equal(runner.cachedFrameCount, 16);
  assert.equal(runner.cachedImageCount, 0);

  const frames = [];
  for (let i = 0; i < 6; i++) frames.push({ buffer: await solidPng(64, 32, i * 20, 0, 0), mimeType: 'image/png', width: 64, height: 32 });
  const withImages = makeBackend({ images: frames, screen: { width: 64, height: 32 } });
  const runner2 = new GuiRunner(withImages.backend);
  for (let i = 0; i < 6; i++) await runner2.observe({ includeImage: true });
  assert.equal(runner2.cachedFrameCount, 6);
  assert.equal(runner2.cachedImageCount, 4, 'only the most recent frames keep their image');
});

test('an absolute deadline interrupts waiting actions with GUI_TIMEOUT and releases inputs', async () => {
  const { backend, calls } = makeBackend();
  const runner = new GuiRunner(backend, { deadline: Date.now() + 30 });
  await runner.observe({ includeImage: false });
  const started = Date.now();
  await assert.rejects(() => runner.execute([{ type: 'wait', ms: 2000 }]), (error) => error.code === 'GUI_TIMEOUT');
  assert.ok(Date.now() - started < 600);
  assert.equal(calls.release, 1);
  assert.equal(calls.execute.length, 0);
});

test('UI trees are bounded and long strings truncated before entering responses', async () => {
  const children = Array.from({ length: 300 }, (_, i) => ({ id: 'n' + i, role: 'button', name: 'x'.repeat(300), value: 'v'.repeat(200) }));
  const { backend } = makeBackend({ trees: [[{ id: 'root', role: 'window', name: 'App', children }]] });
  const runner = new GuiRunner(backend);
  const observation = await runner.observe({ mode: 'tree', includeImage: false, maxElements: 100 });
  const count = (nodes) => nodes.reduce((n, node) => n + 1 + count(node.children ?? []), 0);
  assert.equal(count(observation.tree), 100);
  assert.equal(observation.treeTruncated, true);
  const first = observation.tree[0].children[0];
  assert.ok(first.name.length <= 121, `name length ${first.name.length}`);
  assert.ok(first.value.length <= 81, `value length ${first.value.length}`);
  assert.equal(first.id.length <= 80, true);
});

test('typed text is redacted from echoed gui_act outcomes', async () => {
  process.env.BRC_GUI_ENABLED = '1';
  const { backend, calls } = makeBackend();
  setGuiBackend(backend);
  const out = await callTool('gui_act', { actions: [{ type: 'type', text: 'hello-world' }], observe: false });
  assert.ok(!out.isError, JSON.stringify(out.content));
  assert.equal(calls.execute[0].text, 'hello-world', 'the driver still receives the real text');
  assert.equal(out.structuredContent.executed[0].action.text, '<11 chars redacted>');
  assert.equal(JSON.stringify(out).includes('hello-world'), false);
  delete process.env.BRC_GUI_ENABLED;
});

test('final result builder keeps the serialized frame under the 512 KiB budget', () => {
  const limit = 512 * 1024;
  const image = { data: 'A'.repeat(340 * 1024), mimeType: 'image/png', width: 1000, height: 1000, encodedBytes: 255 * 1024 };
  const tree = Array.from({ length: 500 }, (_, i) => ({ id: 'node-' + 'i'.repeat(70) + i, role: 'button', name: 'x'.repeat(120) + i, value: 'v'.repeat(80) }));
  const observation = {
    frameId: 'f', screenHash: 'h', mode: 'tree', requestedMode: 'tree', driver: 'fake', platform: 'linux', capturedAt: 0,
    tree, imageMeta: { width: 1000, height: 1000, encodedBytes: 255 * 1024, mimeType: 'image/png', delivery: 'full' },
  };
  const imageNotice = { included: true, mimeType: 'image/png', width: 1000, height: 1000, encodedBytes: 255 * 1024 };
  const fitted = finalizeGuiResult({ status: 'ok', observation: publicObservation(observation), image: imageNotice }, image);
  assert.ok(Buffer.byteLength(JSON.stringify(fitted), 'utf8') <= limit);
  assert.equal(fitted.structuredContent.image.included, false);
  assert.equal(fitted.structuredContent.image.omitted, 'frame_budget');
  assert.equal(fitted.structuredContent.observation.imageMeta.omitted, 'frame_budget');
  assert.equal(fitted.content.some((block) => block.type === 'image'), false);

  const huge = finalizeGuiResult({ status: 'ok', junk: 'z'.repeat(600 * 1024) }, undefined);
  assert.ok(Buffer.byteLength(JSON.stringify(huge), 'utf8') <= limit);
  assert.equal(huge.structuredContent.omitted, 'frame_budget');
  assert.equal(huge.structuredContent.error.code, 'RESULT_TOO_LARGE');
});
