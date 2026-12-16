import { writeFile, access, copyFile, mkdir, chmod, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { preparePortableLinks } from './portable-agent-links.mjs';
import { trimServerAgent } from './trim-agent-server.mjs';

const root=resolve('.agent-package');
const revision=process.env.GITHUB_SHA;
if(!/^[a-f0-9]{40}$/.test(revision??''))throw Error('GITHUB_SHA must be the verified full source revision');
if(process.versions.node.split('.')[0]!=='24')throw Error('Package with the supported Node.js 24 runtime');
await access(join(root,'dist','cli.js'));
await preparePortableLinks(root, resolve('packages/agent'));
const windows=process.platform==='win32';
if(windows)await copyFile(resolve('scripts/restore-windows-agent-links.mjs'), join(root,'restore-windows-agent-links.mjs'));
const runtime=join(root,'runtime');
await mkdir(runtime,{mode:0o755});
const binary=join(runtime,windows?'node.exe':'node');
await copyFile(process.execPath,binary);
if(!windows)await chmod(binary,0o755);
// Official setup-node archives contain their license beside node.exe or above bin/node.
// The explicit path is for an equivalent distribution with a different layout.
const licensePaths=process.env.BRC_NODE_LICENSE?[process.env.BRC_NODE_LICENSE]:
  [join(dirname(process.execPath),'LICENSE'),join(dirname(dirname(process.execPath)),'LICENSE')];
let license;
for(const file of licensePaths){
  try{
    const info=await stat(file);
    if(!info.isFile()||info.size>2*1024*1024)continue;
    const bytes=await readFile(file);
    if(bytes.toString('utf8').includes('Node.js')){license=bytes;break;}
  }catch{}
}
if(!license)throw Error('Node.js distribution license not found');
const profile=process.env.BRC_AGENT_PROFILE||'full';
if(!['full','linux-server-cpu'].includes(profile))throw Error('Unknown agent package profile');
if(profile==='linux-server-cpu'){
  if(!process.env.BRC_AGENT_MODEL_HOME)throw Error('Verified offline privacy model assets are required');
  console.log(JSON.stringify(await trimServerAgent(root)));
  const tested=spawnSync(binary,['--max-old-space-size=192',resolve('scripts/verify-server-agent.mjs'),root,
    resolve(process.env.BRC_AGENT_MODEL_HOME)],{encoding:'utf8',timeout:150000,stdio:'inherit'});
  if(tested.status!==0)throw Error('Server CPU profile validation failed');
}
await writeFile(join(runtime,'LICENSE'),license,{flag:'wx',mode:0o644});
const launch=windows
  ? '@echo off\r\n"%~dp0runtime\\node.exe" "%~dp0restore-windows-agent-links.mjs" --if-needed\r\nif errorlevel 1 exit /b 1\r\n"%~dp0runtime\\node.exe" "%~dp0dist\\cli.js" %*\r\nexit /b %errorlevel%\r\n'
  : '#!/bin/sh\nexec "$(dirname "$0")/runtime/node" "$(dirname "$0")/dist/cli.js" "$@"\n';
const review=windows
  ? '@echo off\r\n"%~dp0runtime\\node.exe" "%~dp0restore-windows-agent-links.mjs" --if-needed\r\nif errorlevel 1 exit /b 1\r\n"%~dp0runtime\\node.exe" "%~dp0dist\\cli.js" --review-model\r\npause\r\n'
  : '#!/bin/sh\nexec "$(dirname "$0")/runtime/node" "$(dirname "$0")/dist/cli.js" --review-model\n';
await writeFile(join(root,windows?'brc-agent.cmd':'brc-agent'),launch,{mode:0o755,flag:'wx'});
await writeFile(join(root,windows?'review-model.cmd':'review-model'),review,{mode:0o755,flag:'wx'});
await writeFile(join(root,'REVISION'),revision+'\n',{flag:'wx'});
const info=JSON.parse(await readFile(join(root,'package.json'),'utf8'));
await writeFile(join(root,'brc-package.json'),JSON.stringify({
  schema:1,revision,version:info.version,platform:process.platform,arch:process.arch,node:process.version,
  ...(profile==='full'?{}:{profile})
},null,2)+'\n',{flag:'wx'});
// Verify the copied runtime and the packaged entry point, not the developer's PATH.
const check=spawnSync(binary,[join(root,'dist','cli.js'),'--version'],{encoding:'utf8',timeout:20000});
if(check.status!==0||!check.stdout.startsWith('brc-agent ')||/connecting|pairing/i.test(check.stdout+check.stderr))
  throw Error('Portable agent version smoke test failed');
console.log('Portable agent verified: '+check.stdout.trim());
