import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {windowsIntegrity,linuxCapabilities,detectLocalPrivilege} from '../dist/runtime/local-privilege.js';

test('Windows privilege detection uses locale-independent integrity SIDs',()=>{
  assert.equal(windowsIntegrity('"Mandatory Label","S-1-16-8192"'),'standard');
  assert.equal(windowsIntegrity('"High","S-1-16-12288"'),'elevated');
  assert.equal(windowsIntegrity('"System","S-1-16-16384"'),'elevated');
  assert.equal(windowsIntegrity('missing SID'),'unknown');
  assert.equal(windowsIntegrity('S-1-16-8192 S-1-16-12288'),'unknown');
});
test('Linux privilege detection refuses active and permitted capabilities and missing evidence',()=>{
  const status='CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n';
  assert.equal(linuxCapabilities(status),'standard');
  assert.equal(linuxCapabilities(status.replace('CapPrm:\t0000000000000000','CapPrm:\t0000000000000001')),'elevated');
  assert.equal(linuxCapabilities('CapEff:\t0000000000000000'),'unknown');
});
test('protected startup under elevated or unknown privilege fails before connection',()=>{
  const privilege=detectLocalPrivilege();
  assert.ok(['standard','elevated','unknown'].includes(privilege));
  if(privilege==='standard')return;
  const cli=fileURLToPath(new URL('../dist/cli.js',import.meta.url));
  const r=spawnSync(process.execPath,[cli,'--privacy-lock','--privacy-model','off','--non-interactive'],{encoding:'utf8',timeout:20000});
  assert.equal(r.status,2,JSON.stringify(r));
  assert.match(r.stderr,/Protected mode requires a non-elevated local account/);
  assert.doesNotMatch(r.stdout,/Connecting|pairing/i);
});
