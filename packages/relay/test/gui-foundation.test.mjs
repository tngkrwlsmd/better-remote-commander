import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assess, POLICY_VERSION } from '../dist/mcp/operation-risk.js';
import { checkGuiInvocation } from '../dist/mcp/gui-access.js';
import { guiRunCallTimeoutMs } from '../dist/mcp/invoke.js';
import { readOnlyToolAllowed, readOnlyToolListed } from '../dist/mcp/server.js';

test('GUI observation risk levels: observe L1, act L2, sensitive act L4', () => {
  assert.equal(assess('gui_observe', { mode: 'hybrid' }).level, 1);
  assert.ok(assess('gui_observe', {}).reasons.includes('gui_observe'));
  assert.equal(assess('gui_act', { actions: [{ type: 'click', x: 10, y: 20 }] }).level, 2);
  assert.equal(assess('gui_act', { actions: ['C 10 20', 'T "hello"', 'K enter'] }).level, 2);
  assert.equal(assess('gui_act', { actions: [{ type: 'type', text: 'hello world' }] }).level, 2);
});

test('sensitive GUI actions are classified at L4 without exposing input text', () => {
  const cases = [
    [{ actions: [{ type: 'key', keys: 'alt+f4' }] }, 'gui_close_window_shortcut'],
    [{ actions: [{ type: 'key', keys: 'ctrl+alt+delete' }] }, 'gui_secure_attention_shortcut'],
    [{ actions: [{ type: 'key', keys: 'ctrl+shift+esc' }] }, 'gui_task_manager_shortcut'],
    [{ actions: [{ type: 'key', keys: 'alt+tab' }] }, 'gui_system_window_shortcut'],
    [{ actions: ['K alt+f4'] }, 'gui_close_window_shortcut'],
    [{ actions: [{ type: 'key', keys: 'delete' }] }, 'gui_delete_key'],
    [{ actions: [{ type: 'type', text: 'password: PRIVATE_FIXTURE_SECRET' }] }, 'gui_secret_input'],
    [{ actions: [{ type: 'type', text: '관리자 비밀번호를 입력하세요' }] }, 'gui_secret_input'],
    [{ actions: [{ type: 'type', text: 'rm -rf /tmp/PRIVATE_FIXTURE_DIR' }] }, 'gui_delete_command'],
    [{ actions: [{ type: 'type', text: 'FORMat C:' }] }, 'gui_disk_command'],
    [{ actions: [{ type: 'click', x: 1, y: 1, sensitive: true }] }, 'gui_flagged_sensitive'],
    [{ actions: [{ type: 'key', keys: 'Shift+Ctrl+Del' }] }, 'gui_delete_key'],
    [{ actions: [{ type: 'key', keys: 'Control_L+Alt_L+Delete' }] }, 'gui_secure_attention_shortcut'],
    [{ actions: [{ type: 'key', keys: 'Alt_L+F4' }] }, 'gui_close_window_shortcut'],
    [{ actions: [{ type: 'key', keys: 'Meta_L+L' }] }, 'gui_system_window_shortcut'],
    [{ actions: [{ type: 'key', keys: 'ctrl + alt + delete' }] }, 'gui_secure_attention_shortcut'],
  ];
  for (const [args, reason] of cases) {
    const finding = assess('gui_act', args);
    assert.equal(finding.level, 4, JSON.stringify(args));
    assert.ok(finding.reasons.includes(reason), `${reason} in ${finding.reasons.join(',')}`);
    assert.equal(JSON.stringify(finding).includes('PRIVATE_FIXTURE'), false);
  }
  assert.ok(POLICY_VERSION >= 3);
});

test('autonomous gui_run is L3+ and demands explicit maxSteps/timeoutMs limits', () => {
  const valid = { goal: 'open settings', maxSteps: 10, timeoutMs: 30_000 };
  assert.equal(assess('gui_run', valid).level, 3);
  assert.ok(assess('gui_run', valid).reasons.includes('gui_autonomous_loop'));
  const missing = assess('gui_run', { goal: 'open settings' });
  assert.equal(missing.level, 4);
  assert.ok(missing.reasons.includes('gui_limits_missing'));
  assert.ok(assess('gui_run', { goal: 'x', maxSteps: 0, timeoutMs: 30_000 }).reasons.includes('gui_limits_missing'));
  assert.ok(assess('gui_run', { goal: 'x', maxSteps: 10, timeoutMs: 999_999 }).reasons.includes('gui_limits_missing'));
  const long = assess('gui_run', { goal: 'x', maxSteps: 30, timeoutMs: 150_000 });
  assert.equal(long.level, 4);
  assert.ok(long.reasons.includes('gui_long_run'));
  const sensitive = assess('gui_run', { goal: 'enter the admin password', maxSteps: 5, timeoutMs: 10_000 });
  assert.equal(sensitive.level, 4);
  assert.ok(sensitive.reasons.includes('gui_sensitive_action'));
  assert.ok(sensitive.reasons.includes('gui_secret_input'));
});

test('relay GUI access check: read scope observes only, full scope needs run limits', () => {
  assert.deepEqual(checkGuiInvocation('gui_observe', 'read', {}), { ok: true });
  assert.equal(checkGuiInvocation('gui_act', 'read', { actions: [] }).code, 'READ_ONLY_CONNECTION');
  assert.equal(checkGuiInvocation('gui_run', 'read', { goal: 'x', maxSteps: 1, timeoutMs: 1000 }).code, 'READ_ONLY_CONNECTION');
  assert.deepEqual(checkGuiInvocation('gui_act', 'full', { actions: [] }), { ok: true });
  assert.deepEqual(checkGuiInvocation('gui_run', 'full', { goal: 'x', maxSteps: 5, timeoutMs: 10_000 }), { ok: true });
  assert.equal(checkGuiInvocation('gui_run', 'full', { goal: 'x' }).code, 'GUI_LIMIT_REQUIRED');
  assert.deepEqual(checkGuiInvocation('read_files', 'read', {}), { ok: true });

  assert.equal(readOnlyToolListed('gui_observe'), true);
  assert.equal(readOnlyToolAllowed('gui_observe', {}), true);
  assert.equal(readOnlyToolListed('gui_act'), false);
  assert.equal(readOnlyToolListed('gui_run'), false);
  assert.equal(readOnlyToolAllowed('gui_act', {}), false);
  assert.equal(readOnlyToolAllowed('gui_run', { goal: 'x', maxSteps: 1, timeoutMs: 1000 }), false);
});

test('gui_run relay call timeout follows its own timeoutMs beyond the 120s default', () => {
  assert.equal(guiRunCallTimeoutMs({ timeoutMs: 30_000 }), 45_000);
  assert.equal(guiRunCallTimeoutMs({ timeoutMs: 180_000 }), 195_000);
  assert.equal(guiRunCallTimeoutMs({ timeoutMs: 300_000 }), 310_000);
  assert.equal(guiRunCallTimeoutMs({ timeoutMs: 0 }), undefined);
  assert.equal(guiRunCallTimeoutMs({ timeoutMs: 300_001 }), undefined);
  assert.equal(guiRunCallTimeoutMs({ timeoutMs: 1500.5 }), undefined);
  assert.equal(guiRunCallTimeoutMs({}), undefined);
});
