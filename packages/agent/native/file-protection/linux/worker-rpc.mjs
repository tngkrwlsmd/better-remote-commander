// The guest uses the actual packaged worker entry point, not a fixture-only dispatcher.
await import('/brc/packages/agent/dist/native-protection-worker.js');
