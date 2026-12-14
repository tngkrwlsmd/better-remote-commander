import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

test('isolated temporary root is removed on success and failure', () => {
  const outer = mkdtempSync(join(tmpdir(), 'brc-clean-check-'));
  try {
    const wrapper = fileURLToPath(new URL('./test-clean.mjs', import.meta.url));
    for (const code of [0, 7]) {
      const result = spawnSync(process.execPath, [wrapper, '-e',
        'require("fs").writeFileSync(require("path").join(require("os").tmpdir(),"fixture"),"x"); process.exit(' + code + ')'],
        { env: { ...process.env, TMPDIR: outer, TEMP: outer, TMP: outer }, encoding: 'utf8' });
      assert.equal(result.status, code, result.stderr);
      assert.deepEqual(readdirSync(outer), []);
    }
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});
