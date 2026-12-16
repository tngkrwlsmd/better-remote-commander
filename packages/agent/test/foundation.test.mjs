import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {withFileLocks,atomicWrite,sha256} from '../dist/runtime/file-safety.js';
import {failure} from '../dist/runtime/errors.js';
import {ActivityLog} from '../dist/runtime/activity.js';

test('nested withFileLocks on the same file does not deadlock',async()=>{
  const d=await fs.mkdtemp(path.join(os.tmpdir(),'brc-fs-'));const f=path.join(d,'a.txt');await fs.writeFile(f,'x');
  const r=await Promise.race([withFileLocks([f],()=>withFileLocks([f],async()=>'ok')),new Promise(r=>setTimeout(()=>r('deadlock'),2000))]);
  assert.equal(r,'ok');
});
test('concurrent locks serialize',async()=>{
  const d=await fs.mkdtemp(path.join(os.tmpdir(),'brc-fs-'));const f=path.join(d,'a.txt');await fs.writeFile(f,'');
  const order=[];
  await Promise.all([1,2].map(n=>withFileLocks([f],async()=>{order.push('s'+n);await new Promise(r=>setTimeout(r,30));order.push('e'+n);})));
  assert.ok(order[0][0]==='s'&&order[1]==='e'+order[0][1]&&order[2][0]==='s'&&order[3]==='e'+order[2][1],'no interleaving: '+order);
});
test('atomicWrite enforces expected hash',async()=>{
  const d=await fs.mkdtemp(path.join(os.tmpdir(),'brc-fs-'));const f=path.join(d,'a.txt');await fs.writeFile(f,'one');
  await atomicWrite(f,'two',sha256('one'));assert.equal(await fs.readFile(f,'utf8'),'two');
  await assert.rejects(()=>atomicWrite(f,'three',sha256('one')),/changed/);
  assert.equal(await fs.readFile(f,'utf8'),'two');
});
test('failure() returns structured isError result',()=>{
  const r=failure(new Error('boom'),'c1');
  assert.equal(r.isError,true);assert.equal(r.structuredContent.error.code,'TOOL_FAILED');
});
test('activity log is bounded, redacts secrets and keeps no file',async()=>{
  const d=await fs.mkdtemp(path.join(os.tmpdir(),'brc-act-'));
  const a=new ActivityLog(d,true);
  for(let i=0;i<1100;i++)a.log('info','token=abc brc_dev_SECRET '+i);
  assert.equal(a.recent().length,1000);
  assert.ok(!JSON.stringify(a.recent()).includes('SECRET'));
  assert.deepEqual(await fs.readdir(d),[]);
});

// Upgrades and legacy onboarding migrations must preserve explicit local settings.
const {execFileSync} = await import('node:child_process');
const {verifyAgentSettings} = await import('../../../scripts/verify-agent-settings.mjs');
const configModule = new URL('../dist/core/config-manager.js', import.meta.url).href;

test('agent restart and legacy migration preserve explicitly configured settings', async () => {
  for (const blockedCommands of [[], ['brc-test-custom-policy']]) {
    const home = await fs.mkdtemp(path.join(os.tmpdir(), 'brc-config-preserve-'));
    try {
      const file = path.join(home, 'config.json');
      const baseline = path.join(home, 'baseline.json');
      const original = {blockedCommands, allowedDirectories:[home], defaultShell:process.platform === 'win32' ? 'powershell.exe' : '/bin/sh', telemetryEnabled:false, fileReadLineLimit:789, fileWriteLineLimit:37, customSetting:{enabled:true}};
      await fs.writeFile(file, JSON.stringify(original));
      await fs.writeFile(baseline, JSON.stringify(original));
      const code = `const {configManager} = await import(${JSON.stringify(configModule)}); await configManager.init(); await configManager.updateValue('usageStats', () => ({calls:1})); await configManager.close();`;
      for (let restart = 0; restart < 2; restart++) {
        execFileSync(process.execPath, ['--input-type=module','-e',code], {env:{...process.env,BRC_HOME:home},timeout:10000,stdio:'pipe'});
        const config = JSON.parse(await fs.readFile(file,'utf8'));
        assert.deepEqual(config.blockedCommands, blockedCommands);
        assert.equal(config.welcomeOnboardingEligible,false);
        assert.equal(verifyAgentSettings(baseline,file).ok,true);
      }
    } finally { await fs.rm(home,{recursive:true,force:true,maxRetries:5,retryDelay:100}); }
  }
});

test('settings verification detects drift without changing or printing settings', async () => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'brc-config-check-'));
  try {
    const before = path.join(home,'before.json');
    const after = path.join(home,'after.json');
    await fs.writeFile(before,JSON.stringify({blockedCommands:['brc-test-rule'],allowedDirectories:['a'],custom:'secret-fixture',usageStats:{calls:1}}));
    await fs.writeFile(after,JSON.stringify({blockedCommands:['brc-test-rule'],allowedDirectories:['b'],custom:'changed-fixture',usageStats:{calls:2}}));
    assert.deepEqual(verifyAgentSettings(before,after).changed,['allowedDirectories','custom']);
    assert.equal(verifyAgentSettings(before,after,{policyOnly:true}).ok,true);
    await fs.writeFile(after,JSON.stringify({blockedCommands:[],allowedDirectories:['a'],custom:'secret-fixture'}));
    assert.deepEqual(verifyAgentSettings(before,after,{policyOnly:true}).changed,['blockedCommands']);
    await fs.writeFile(after,JSON.stringify({allowedDirectories:['a']}));
    assert.throws(() => verifyAgentSettings(before,after),/explicit blockedCommands/);
  } finally { await fs.rm(home,{recursive:true,force:true,maxRetries:5,retryDelay:100}); }
});
