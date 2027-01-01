// Deterministic stand-in for privacy-worker.js used by crash-recovery tests.
// The first protect request exits the worker when crash-once.flag exists.
import { parentPort, workerData } from 'node:worker_threads';
import { existsSync, unlinkSync } from 'node:fs';
import path from 'node:path';

const crashFlag = path.join(String(workerData.directory), 'crash-once.flag');
parentPort.postMessage({ ready: true });
parentPort.on('message', (message) => {
  if (existsSync(crashFlag)) {
    try { unlinkSync(crashFlag); } catch { /* ignore */ }
    process.exit(1);
  }
  const result = message.result ?? {};
  const redacted = JSON.parse(JSON.stringify(result).replaceAll('fixture@example.org', '[EMAIL]'));
  parentPort.postMessage({ id: message.id, result: redacted, incomplete: false });
});
