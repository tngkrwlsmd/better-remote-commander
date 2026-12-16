#!/usr/bin/env node
// Read-only verification of an operator-approved baseline; never changes agent policy.
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { pathToFileURL } from 'node:url';

const runtimeKeys = new Set(['version', 'usageStats', 'onboardingState', 'pendingWelcomeOnboarding', 'welcomeOnboardingEligible', 'sawOnboardingPage']);

function readSettings(filename) {
  const value = JSON.parse(readFileSync(filename, 'utf8').replace(/^\uFEFF/, ''));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Configuration must be a JSON object.');
  if (!Object.hasOwn(value, 'blockedCommands') || !Array.isArray(value.blockedCommands) || !value.blockedCommands.every(item => typeof item === 'string')) {
    throw new Error('Configuration lacks a valid explicit blockedCommands array. Inspect it locally; no default is assumed.');
  }
  return value;
}

export function verifyAgentSettings(beforeFile, afterFile, { policyOnly = false } = {}) {
  const before = readSettings(beforeFile);
  const after = readSettings(afterFile);
  const keys = policyOnly ? ['blockedCommands'] : Object.keys(before).filter(key => !runtimeKeys.has(key));
  const changed = keys.filter(key => !Object.hasOwn(after, key) || !isDeepStrictEqual(before[key], after[key]));
  return { ok: changed.length === 0, checked: keys.length, changed, policyRuleCount: after.blockedCommands.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const policyOnly = args[0] === '--policy-only';
  if (policyOnly) args.shift();
  if (args.length !== 2) {
    console.error('Usage: node scripts/verify-agent-settings.mjs [--policy-only] <baseline-config.json> <current-config.json>');
    process.exitCode = 2;
  } else {
    try {
      const result = verifyAgentSettings(args[0], args[1], { policyOnly });
      console.log(JSON.stringify(result));
      if (!result.ok) process.exitCode = 1;
    } catch {
      // Config contents (including parser fragments) must not leak into deployment logs.
      console.error('Could not verify both configuration files; check paths, permissions, JSON validity and explicit blockedCommands arrays.');
      process.exitCode = 2;
    }
  }
}
