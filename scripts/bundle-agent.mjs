import { writeFile, access, copyFile, mkdir, chmod, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { preparePortableLinks } from './portable-agent-links.mjs';

const root=resolve('.agent-package');
const revision=process.env.GITHUB_SHA;
if(!/^[a-f0-9]{40}$/.test(revision??''))throw Error('GITHUB_SHA must be the verified full source revision');
if(process.versions.node.split('.')[0]!=='24')throw Error('Package with the supported Node.js 24 runtime');
await access(join(root,'dist','cli.js'));
await preparePortableLinks(root, resolve('packages/agent'));
// Windows 앱 및 기능(제어판)의 제거 항목이 실제 아이콘을 표시하도록 포터블 루트에 복사한다.
await copyFile(resolve('packages/agent/assets/brc-agent.ico'), join(root,'brc-agent.ico'));
await access(join(root,'brc-agent.ico'));
// Windows 시스템 트레이(앱 정보·재시작·업데이트·종료)를 포터블 루트에서 실행한다.
await copyFile(resolve('packages/agent/assets/brc-tray.ps1'), join(root,'brc-tray.ps1'));
await access(join(root,'brc-tray.ps1'));
const windows=process.platform==='win32';
if(windows){
  await copyFile(resolve('scripts/restore-windows-agent-links.mjs'), join(root,'restore-windows-agent-links.mjs'));
  // install.ps1이 표준 권한 Windows에서 tar.exe 대신 사용하는 Node 추출기(ESM으로 실행되도록 .mjs로 복사).
  await copyFile(resolve('packages/agent/dist/tar-extract.js'), join(root,'tar-extract.mjs'));
  await access(join(root,'tar-extract.mjs'));
}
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
await writeFile(join(runtime,'LICENSE'),license,{flag:'wx',mode:0o644});
const launch=windows
  ? '@echo off\r\n"%~dp0runtime\\node.exe" "%~dp0restore-windows-agent-links.mjs" --if-needed\r\nif errorlevel 1 exit /b 1\r\n"%~dp0runtime\\node.exe" "%~dp0dist\\cli.js" %*\r\nexit /b %errorlevel%\r\n'
  : '#!/bin/sh\nexec "$(dirname "$0")/runtime/node" "$(dirname "$0")/dist/cli.js" "$@"\n';
await writeFile(join(root,windows?'brc-agent.cmd':'brc-agent'),launch,{mode:0o755,flag:'wx'});
// Friendly one-step launchers for general users: install, update, uninstall.
// Windows runs from %TEMP% so the install folder is not locked as the current directory
// while an update swaps it; errors pause instead of closing the window silently.
for (const name of ['install','update','uninstall']) {
  if (windows) {
    // update runs a temporary copy of the bundled runtime so no file in the install folder
    // is held open while the new version swaps the folder.
    const runner = name === 'update'
      ? [
          'set "BRC_RUNNER=%TEMP%\\brc-update-runner-%RANDOM%%RANDOM%.exe"',
          'copy /y "%BRC_DIR%runtime\\node.exe" "%BRC_RUNNER%" >nul 2>&1',
          'if errorlevel 1 (set "BRC_RUNNER=%BRC_DIR%runtime\\node.exe") else (set "BRC_TMP_RUNNER=1")',
        ]
      : ['set "BRC_RUNNER=%BRC_DIR%runtime\\node.exe"'];
    const cleanup = name === 'update' ? ['if defined BRC_TMP_RUNNER if exist "%BRC_RUNNER%" del /f /q "%BRC_RUNNER%" >nul 2>&1'] : [];
    const body = [
      '@echo off',
      'chcp 65001 >nul',
      'set "BRC_DIR=%~dp0"',
      ...runner,
      'pushd "%TEMP%" >nul 2>&1',
      '"%BRC_RUNNER%" "%BRC_DIR%restore-windows-agent-links.mjs" --if-needed',
      'if errorlevel 1 goto :fail',
      `"%BRC_RUNNER%" "%BRC_DIR%dist\\cli.js" --${name} %*`,
      'set "BRC_CODE=%errorlevel%"',
      'popd >nul 2>&1',
      ...cleanup,
      'if not "%BRC_CODE%"=="0" goto :fail',
      'exit /b 0',
      ':fail',
      'popd >nul 2>&1',
      ...cleanup,
      'echo.',
      'echo 문제가 생겼습니다. 위 안내를 확인한 뒤 다시 실행하세요.',
      'pause',
      'exit /b 1',
      '',
    ].join('\r\n');
    await writeFile(join(root,`${name}.cmd`),body,{mode:0o755,flag:'wx'});
    await access(join(root,`${name}.cmd`));
  } else {
    const body = `#!/bin/sh\nDIR="$(cd "$(dirname "$0")" && pwd)"\nexec "$DIR/runtime/node" "$DIR/dist/cli.js" --${name} "$@"\n`;
    await writeFile(join(root,`${name}.sh`),body,{mode:0o755,flag:'wx'});
    await chmod(join(root,`${name}.sh`),0o755);
    await access(join(root,`${name}.sh`));
  }
}
await writeFile(join(root,'REVISION'),revision+'\n',{flag:'wx'});
// Native Windows GUI helper (Rust, static CRT): verify it is bundled and runnable, then record its sha256.
// Linux/macOS builds have no Windows helper; the agent keeps the computer-use-mcp compatibility fallback there.
let guiHelper;
if(windows){
  const helperFile='dist/native/win32-x64/brc-gui-helper.exe';
  const helper=join(root,helperFile);
  await access(helper);
  const helperCheck=spawnSync(helper,['--version'],{encoding:'utf8',timeout:15000});
  if(helperCheck.status!==0||!helperCheck.stdout.startsWith('brc-gui-helper '))
    throw Error('GUI helper version smoke test failed: '+(helperCheck.error?.message??helperCheck.stderr??''));
  const helperBytes=await readFile(helper);
  guiHelper={file:helperFile,version:helperCheck.stdout.trim(),sha256:createHash('sha256').update(helperBytes).digest('hex')};
}
const info=JSON.parse(await readFile(join(root,'package.json'),'utf8'));
await writeFile(join(root,'brc-package.json'),JSON.stringify({
  schema:1,revision,version:info.version,platform:process.platform,arch:process.arch,node:process.version,
  ...(guiHelper?{guiHelper}:{})
},null,2)+'\n',{flag:'wx'});
// Verify the copied runtime and the packaged entry point, not the developer's PATH.
const check=spawnSync(binary,[join(root,'dist','cli.js'),'--version'],{encoding:'utf8',timeout:20000});
if(check.status!==0||!check.stdout.startsWith('brc-agent ')||/connecting|pairing/i.test(check.stdout+check.stderr))
  throw Error('Portable agent version smoke test failed');
console.log('Portable agent verified: '+check.stdout.trim());
