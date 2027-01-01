/**
 * Windows 시스템 트레이(brc-tray.ps1) 실행·종료 도우미.
 * 트레이 스크립트와 아이콘은 포터블 패키지 루트에 포함되며, 콘솔 창 없이
 * wscript(start-tray.vbs)로 숨겨 실행한다. 다른 운영체제에서는 아무 일도 하지 않는다.
 */
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { homeDir } from './transport/pairing.js';

export const TRAY_SCRIPT_NAME = 'brc-tray.ps1';
export const TRAY_LAUNCHER_NAME = 'start-tray.vbs';

/** 설치 폴더에서 트레이 스크립트를 찾는다(포터블 루트 우선, 개발 원본은 assets/). */
export function resolveTrayScript(installDir: string): string | undefined {
  const root = path.resolve(installDir).replace(/[\\/]+$/, '');
  for (const candidate of [path.join(root, TRAY_SCRIPT_NAME), path.join(root, 'assets', TRAY_SCRIPT_NAME)]) {
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

export function trayLauncherPath(home: string): string {
  return path.join(home, TRAY_LAUNCHER_NAME);
}

/** 콘솔 창 없이 PowerShell 트레이를 실행하는 VBS 런처. */
export function buildTrayLauncherVbs(trayScriptPath: string, installDir?: string): string {
  const escaped = trayScriptPath.replace(/"/g, '""');
  const lines = [
    'Set sh = CreateObject("WScript.Shell")',
    'q = Chr(34)',
    'ps = sh.ExpandEnvironmentStrings("%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")',
    `tray = "${escaped}"`,
  ];
  if (installDir) {
    const escapedDir = installDir.replace(/"/g, '""');
    lines.push(`installDir = "${escapedDir}"`);
    lines.push('sh.Run q & ps & q & " -NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File " & q & tray & q & " -InstallDir " & q & installDir & q, 0, False');
  } else {
    lines.push('sh.Run q & ps & q & " -NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File " & q & tray & q, 0, False');
  }
  lines.push('');
  return lines.join('\r\n');
}

/** 로그인 시 에이전트와 함께 트레이도 시작하도록 시작 스크립트를 만든다. */
export function buildStartAgentVbs(cmdFile: string, trayLauncher: string): string {
  const cmd = cmdFile.replace(/"/g, '""');
  const launcher = trayLauncher.replace(/"/g, '""');
  return [
    'Set sh = CreateObject("WScript.Shell")',
    'q = Chr(34)',
    `tray = "${launcher}"`,
    'If CreateObject("Scripting.FileSystemObject").FileExists(tray) Then sh.Run q & "wscript.exe" & q & " " & q & tray & q, 0, False',
    `rc = sh.Run("cmd /c ""${cmd}""", 0, True)`,
    'WScript.Quit rc',
    '',
  ].join('\r\n');
}

/** 트레이 런처(start-tray.vbs)를 ~/.brc에 쓴다. 트레이 스크립트가 없으면 false. */
export function writeTrayLauncher(installDir: string, home: string): boolean {
  const script = resolveTrayScript(installDir);
  if (!script) return false;
  mkdirSync(home, { recursive: true });
  writeFileSync(trayLauncherPath(home), buildTrayLauncherVbs(script, path.resolve(installDir)), 'utf8');
  return true;
}

/** Windows에서 트레이를 숨겨 실행한다. 단일 인스턴스 뮤텍스가 중복 아이콘을 막는다. */
export function startTray(installDir: string, home: string = homeDir()): boolean {
  if (process.platform !== 'win32') return false;
  if (!writeTrayLauncher(installDir, home)) return false;
  try {
    const child = spawn('wscript.exe', [trayLauncherPath(home)], { detached: true, stdio: 'ignore', windowsHide: true });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

/** 실행 중인 BRC 트레이 PowerShell 프로세스만 종료한다(다른 PowerShell은 건드리지 않는다). */
export function stopTray(installDir?: string): number[] {
  if (process.platform !== 'win32') return [];
  if (installDir && !resolveTrayScript(installDir)) return [];
  const dir = installDir ? path.resolve(installDir).replace(/[\\/]+$/, '') : '';
  const script = [
    '$dir = $env:BRC_TRAY_DIR',
    '$stopped = @()',
    'Get-CimInstance Win32_Process -Filter "Name = \'powershell.exe\' OR Name = \'pwsh.exe\'" -ErrorAction SilentlyContinue | ForEach-Object {',
    '  $c = $_.CommandLine',
    '  if (-not $c) { return }',
    '  $lc = $c.ToLowerInvariant()',
    '  if (-not $lc.Contains(\'brc-tray.ps1\')) { return }',
    '  if ($dir -and -not $lc.Contains($dir.ToLowerInvariant())) { return }',
    '  try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop; $stopped += $_.ProcessId } catch {}',
    '}',
    'if ($stopped.Count -gt 0) { Start-Sleep -Milliseconds 200 }',
    '($stopped -join \',\')',
  ].join('\n');
  try {
    const output = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], {
      env: { ...process.env, BRC_TRAY_DIR: dir }, encoding: 'utf8', timeout: 30000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return output ? output.split(',').map((value) => Number(value)).filter((value) => Number.isInteger(value) && value > 0) : [];
  } catch {
    return [];
  }
}
