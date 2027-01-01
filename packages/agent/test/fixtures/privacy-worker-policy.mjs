// Deterministic stand-in for privacy-worker.js used by gui-privacy.test.mjs.
// Runs the real privacy-policy module over a tiny fake PII model that misreads "일치"/"나누기"
// as [PERSON] (like the bundled Newmean model) so the Korean button-label fix and redaction
// passthrough are exercised without downloading the 20 MB ONNX model.
import { parentPort } from 'node:worker_threads';
import { createRedactionPolicy } from '../../dist/transport/privacy-policy.js';

const fakeModel = async (text) => text
  .replaceAll('김민지', '[PERSON]')
  .replaceAll('fixture@example.org', '[EMAIL]')
  .replaceAll('010-1234-5678', '[PHONE]')
  .replaceAll('일치', '[PERSON]')
  .replaceAll('나누기', '[PERSON]');

const policy = createRedactionPolicy(fakeModel);
parentPort.postMessage({ ready: true });
let chain = Promise.resolve();
parentPort.on('message', (m) => {
  if (m.kind === 'analyze') {
    chain = chain.then(async () => {
      try {
        const text = typeof m.text === 'string' ? m.text : '';
        const controlType = typeof m.controlType === 'string' ? m.controlType : '';
        const masked = await policy.maskControlLabelCached(text, controlType);
        parentPort.postMessage({ kind: 'analyze', id: m.id, masked, changed: masked !== text });
      } catch {
        parentPort.postMessage({ kind: 'analyze', id: m.id, error: true });
      }
    });
    return;
  }
  chain = chain.then(async () => {
    try { parentPort.postMessage({ id: m.id, ...(await policy.protect(m.result ?? {}, m.gui)) }); }
    catch { parentPort.postMessage({ id: m.id, error: true }); }
  });
});
