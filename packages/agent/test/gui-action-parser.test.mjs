import assert from 'node:assert/strict';
import { test } from 'node:test';

const { parseGuiActions, parseGuiActionLine, GuiActionParseError } = await import('../dist/runtime/gui-action-parser.js');

test('compact syntax parses every supported action', () => {
  assert.deepEqual(parseGuiActionLine('C 120 240'), { type: 'click', x: 120, y: 240, button: 'left' });
  assert.deepEqual(parseGuiActionLine('C 10 20 right'), { type: 'click', x: 10, y: 20, button: 'right' });
  assert.deepEqual(parseGuiActionLine('RC 3 4'), { type: 'click', x: 3, y: 4, button: 'right' });
  assert.deepEqual(parseGuiActionLine('MC 5 6'), { type: 'click', x: 5, y: 6, button: 'middle' });
  assert.deepEqual(parseGuiActionLine('DC 7 8'), { type: 'double_click', x: 7, y: 8 });
  assert.deepEqual(parseGuiActionLine('M 9 10'), { type: 'move', x: 9, y: 10 });
  assert.deepEqual(parseGuiActionLine('D 1 2 30 40'), { type: 'drag', fromX: 1, fromY: 2, toX: 30, toY: 40 });
  assert.deepEqual(parseGuiActionLine('S 300'), { type: 'scroll', direction: 'down', amount: 300 });
  assert.deepEqual(parseGuiActionLine('S -120'), { type: 'scroll', direction: 'up', amount: 120 });
  assert.deepEqual(parseGuiActionLine('S down'), { type: 'scroll', direction: 'down', amount: 300 });
  assert.deepEqual(parseGuiActionLine('S left 250'), { type: 'scroll', direction: 'left', amount: 250 });
  assert.deepEqual(parseGuiActionLine('SX 80'), { type: 'scroll', direction: 'right', amount: 80 });
  assert.deepEqual(parseGuiActionLine('SX -80'), { type: 'scroll', direction: 'left', amount: 80 });
  assert.deepEqual(parseGuiActionLine('K ctrl+c'), { type: 'key', keys: 'ctrl+c' });
  assert.deepEqual(parseGuiActionLine('W 500'), { type: 'wait', ms: 500 });
  assert.deepEqual(parseGuiActionLine('T hello world'), { type: 'type', text: 'hello world' });
});

test('quoted text keeps escapes, separators and comments inside quotes', () => {
  assert.deepEqual(parseGuiActionLine('T "hello \\"world\\"\\nline2"'), { type: 'type', text: 'hello "world"\nline2' });
  assert.deepEqual(parseGuiActionLine("T 'a; b # not a comment'"), { type: 'type', text: 'a; b # not a comment' });
  assert.deepEqual(parseGuiActionLine('T "C:\\\\temp\\\\new"'), { type: 'type', text: 'C:\\temp\\new' });
  const actions = parseGuiActions('C 1 2; T "a;b"; K enter\n# comment line\nW 5');
  assert.deepEqual(actions, [
    { type: 'click', x: 1, y: 2, button: 'left' },
    { type: 'type', text: 'a;b' },
    { type: 'key', keys: 'enter' },
    { type: 'wait', ms: 5 },
  ]);
  assert.deepEqual(parseGuiActions('# x\nC 2 3'), [{ type: 'click', x: 2, y: 3, button: 'left' }]);
  assert.throws(() => parseGuiActions('\n  \n# only comments\n'), (error) => error.code === 'INVALID_GUI_ACTION');
});

test('structured objects and compact strings mix in one batch with defaults normalised', () => {
  const actions = parseGuiActions([
    { type: 'scroll', direction: 'up' },
    'C 4 5',
    'S 60',
    { type: 'click', x: 1, y: 1, button: 'right' },
  ]);
  assert.deepEqual(actions, [
    { type: 'scroll', direction: 'up', amount: 300 },
    { type: 'click', x: 4, y: 5, button: 'left' },
    { type: 'scroll', direction: 'down', amount: 60 },
    { type: 'click', x: 1, y: 1, button: 'right' },
  ]);
});

test('invalid compact syntax fails closed with INVALID_GUI_ACTION and an action index', () => {
  const bad = [
    'X 1 2', 'C 1', 'C -1 2', 'C 1 2 double', 'D 1 2 3', 'S 0', 'S sideways', 'S 10 20 30',
    'T "unterminated', 'T "x" trailing', 'T', 'K', 'K ctrl c', 'W -5', 'W 1 2', 'C 1 2 3 4', '123 456',
  ];
  for (const line of bad) {
    assert.throws(() => parseGuiActionLine(line), (error) => {
      assert.equal(error.code, 'INVALID_GUI_ACTION', line);
      assert.equal(error.name, 'GuiActionParseError', line);
      return true;
    }, line);
  }
  assert.throws(() => parseGuiActions(['C 1 2', 'C nope 4']), (error) => {
    assert.equal(error.code, 'INVALID_GUI_ACTION');
    assert.equal(error.actionIndex, 1);
    assert.match(error.message, /^Action 2:/);
    return true;
  });
  assert.throws(() => parseGuiActions([]), (error) => error.code === 'INVALID_GUI_ACTION' && /No GUI actions/.test(error.message));
  assert.throws(() => parseGuiActions('C 1 2; T "' + 'a'.repeat(10_500) + '"'), (error) => error.code === 'INVALID_GUI_ACTION');
  assert.ok(new GuiActionParseError('boom') instanceof Error);
});

test('compact expansion is capped after parsing, not only per input item', () => {
  assert.equal(parseGuiActions('C 1 2; '.repeat(50)).length, 50);
  assert.throws(() => parseGuiActions('C 1 2; '.repeat(51)), (error) => error.code === 'INVALID_GUI_ACTION' && /exceeds the maximum of 50/.test(error.message));
  assert.equal(parseGuiActions('C 1 2; '.repeat(60), { maxActions: 100 }).length, 60);
  assert.throws(() => parseGuiActions(['C 1 2; C 1 2', 'C 1 2'], { maxActions: 2 }), (error) => error.code === 'INVALID_GUI_ACTION');
});
