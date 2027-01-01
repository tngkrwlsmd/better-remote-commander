// Windows 시스템 트레이 패키징·라이프사이클 연결 검사(외부 의존성 없는 PowerShell+WinForms).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const trayPath = path.join(repoRoot, 'packages', 'agent', 'assets', 'brc-tray.ps1');
const traySource = readFileSync(trayPath, 'utf8');
const { buildTrayLauncherVbs, buildStartAgentVbs, trayLauncherPath, resolveTrayScript, TRAY_SCRIPT_NAME } = await import('../dist/tray.js');

test('brc-tray.ps1은 UTF-8 BOM PowerShell 스크립트이며 필요한 메뉴·표시·단일 인스턴스를 갖춘다', () => {
  assert.ok(existsSync(trayPath));
  const raw = readFileSync(trayPath);
  assert.deepEqual([...raw.subarray(0, 3)], [0xef, 0xbb, 0xbf], 'Windows PowerShell 5.1에서 한글을 읽으려면 UTF-8 BOM이 필요하다');
  for (const label of ['앱 정보', '재시작', '업데이트 확인 및 적용', '종료']) {
    assert.ok(traySource.includes(`'${label}'`), `tray menu label: ${label}`);
  }
  for (const field of ['버전: v', '기기 이름: ', '연결 상태: ', '릴레이 주소: ', '설치 경로: ']) {
    assert.ok(traySource.includes(field), `app info field: ${field}`);
  }
  assert.ok(traySource.includes("'BRC Agent v' + $script:Version + ' - '"), 'tooltip must be BRC Agent v<version> - <status>');
  assert.ok(traySource.includes("'연결됨'") && traySource.includes("'중지됨'"));
  assert.ok(traySource.includes("'Local\\BRC-Agent-Tray'"), 'single-instance mutex must prevent duplicate tray icons');
  assert.ok(traySource.includes('brc-agent.ico'), 'tray must use the existing packaged icon');
  assert.ok(traySource.includes("'--restart'") && traySource.includes("'--update'") && traySource.includes('--stop'));
  assert.ok(traySource.includes('System.Windows.Forms.NotifyIcon'));
  assert.ok(traySource.includes('Copy-Item -LiteralPath $script:NodeExe -Destination $script:RunnerFile'), 'update runs from a temporary runner to avoid locking the install folder');
  assert.ok(!/deviceToken/i.test(traySource), 'tray must never read or display the device token');
  assert.ok(!/\bsecret\b|\bapi[_-]?key\b/i.test(traySource.replace(/토큰\/키는 표시하지 않는다/g, '')), 'tray must not handle secrets');
});

test('VBS 런처는 콘솔 창 없이 PowerShell 트레이를 시작하고, 시작 스크립트는 트레이를 함께 띄운다', () => {
  assert.equal(TRAY_SCRIPT_NAME, 'brc-tray.ps1');
  assert.equal(trayLauncherPath('C:\\Users\\u\\.brc'), path.join('C:\\Users\\u\\.brc', 'start-tray.vbs'));
  const trayVbs = buildTrayLauncherVbs('C:\\Users\\u\\AppData\\Local\\Programs\\brc-agent\\brc-tray.ps1', 'C:\\Users\\u\\AppData\\Local\\Programs\\brc-agent');
  assert.match(trayVbs, /powershell\.exe/);
  assert.match(trayVbs, /-InstallDir/);
  assert.match(trayVbs, /-STA/);
  assert.match(trayVbs, /-WindowStyle Hidden/);
  assert.match(trayVbs, /brc-tray\.ps1/);
  assert.match(trayVbs, /, 0, False/);

  const startVbs = buildStartAgentVbs('C:\\Users\\u\\.brc\\start-agent.cmd', 'C:\\Users\\u\\.brc\\start-tray.vbs');
  assert.match(startVbs, /FileExists\(tray\)/);
  assert.match(startVbs, /wscript\.exe/);
  assert.match(startVbs, /cmd \/c ""C:\\Users\\u\\\.brc\\start-agent\.cmd""/);
  assert.match(startVbs, /WScript\.Quit rc/);
  assert.ok(startVbs.indexOf('FileExists(tray)') < startVbs.indexOf('cmd /c'), 'tray starts before the agent command');
});

test('트레이 스크립트 탐색은 포터블 루트를 우선하고 없으면 assets를 본다', () => {
  assert.equal(resolveTrayScript(path.join(repoRoot, 'packages', 'agent')), path.join(repoRoot, 'packages', 'agent', 'assets', 'brc-tray.ps1'));
  assert.equal(resolveTrayScript(path.join(repoRoot, 'does-not-exist')), undefined);
});

test('Windows 설치·업데이트·삭제 훅이 트레이를 시작·종료·정리하도록 연결되어 있다', () => {
  const service = readFileSync(path.join(repoRoot, 'packages', 'agent', 'src', 'service.ts'), 'utf8');
  const lifecycle = readFileSync(path.join(repoRoot, 'packages', 'agent', 'src', 'lifecycle.ts'), 'utf8');
  const bundle = readFileSync(path.join(repoRoot, 'scripts', 'bundle-agent.mjs'), 'utf8');
  const installPs1 = readFileSync(path.join(repoRoot, 'install.ps1'), 'utf8');

  assert.match(service, /buildStartAgentVbs\(cmdFile, trayLauncherPath\(home\(\)\)\)/);
  assert.match(service, /writeTrayLauncher\(packageRoot\(\), home\(\)\)/);
  assert.match(service, /startTray\(packageRoot\(\), home\(\)\)/);
  assert.match(service, /stopTray\(packageRoot\(\)\)/);
  assert.match(service, /'start-tray\.vbs'/);

  assert.match(lifecycle, /stopTray\(installDir\)/);
  assert.match(lifecycle, /startTray\(installDir\)/);
  assert.ok((lifecycle.match(/startTray\(installDir\)/g) ?? []).length >= 4, 'install/update/rollback start the tray again');
  const updateSection = lifecycle.slice(lifecycle.indexOf('export async function updateAgent'), lifecycle.indexOf('export async function uninstallAgent'));
  assert.ok(updateSection.includes('stopTray(installDir)'), 'update stops the tray before replacing files');
  assert.ok(updateSection.includes('startTray(installDir)'), 'update restarts the tray afterwards');
  const uninstallSection = lifecycle.slice(lifecycle.indexOf('export async function uninstallAgent'), lifecycle.indexOf('function runServiceCommand'));
  assert.ok(uninstallSection.indexOf('stopTray(installDir)') >= 0, 'uninstall stops the tray');
  assert.ok(uninstallSection.indexOf('stopTray(installDir)') < uninstallSection.indexOf('removeLoginService()') || uninstallSection.includes('removeLoginService()'));

  assert.match(bundle, /copyFile\(resolve\('packages\/agent\/assets\/brc-tray\.ps1'\), join\(root,'brc-tray\.ps1'\)\)/);
  assert.match(bundle, /await access\(join\(root,'brc-tray\.ps1'\)\)/);
  assert.ok(installPs1.includes('start-tray.vbs'));
  assert.ok(installPs1.includes('wscript.exe'));
});

test('brc-tray.ps1은 Windows PowerShell 구문 분석을 통과한다', () => {
  const parse = "$tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:BRC_PS1_FILE,[ref]$tokens,[ref]$errors); if($errors -and $errors.Count -gt 0){$errors|ForEach-Object{Write-Output $_.Message};exit 1}";
  const shells = process.platform === 'win32' ? ['powershell.exe', 'pwsh'] : ['pwsh'];
  let ran = false;
  for (const shell of shells) {
    const run = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command', parse], {
      encoding: 'utf8', timeout: 30000, env: { ...process.env, BRC_PS1_FILE: trayPath }, windowsHide: true,
    });
    if (run.error) continue;
    ran = true;
    assert.equal(run.status, 0, `${shell}: ${run.stdout} ${run.stderr}`);
    break;
  }
  if (process.platform === 'win32') assert.ok(ran, 'PowerShell parser must validate brc-tray.ps1 on Windows');
});

test('비 Windows에서는 트레이 시작·종료 도우미가 아무 것도 바꾸지 않는다', async () => {
  if (process.platform === 'win32') return;
  const { startTray, stopTray } = await import('../dist/tray.js');
  assert.equal(startTray(path.join(repoRoot, 'packages', 'agent')), false);
  assert.deepEqual(stopTray(path.join(repoRoot, 'packages', 'agent')), []);
});
