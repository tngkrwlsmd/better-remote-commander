/**
 * Register the agent to start at login, per platform, without admin rights:
 *   Windows: Task Scheduler (ONLOGON, hidden window via wscript launcher)
 *   Linux:   systemd --user unit (+ loginctl enable-linger hint)
 *   macOS:   launchd LaunchAgent plist
 * The service runs `node <this cli.js>` with saved credentials, so pair first (run once interactively).
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync, unlinkSync, existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { isTermuxRuntime } from './runtime/platform-capabilities.js';
import { buildStartAgentVbs, startTray, stopTray, trayLauncherPath, writeTrayLauncher } from './tray.js';

const NAME = 'brc-agent';
const cliPath = () => fileURLToPath(new URL('./cli.js', import.meta.url));
const packageRoot = () => path.resolve(path.dirname(cliPath()), '..');
const home = () => process.env.BRC_HOME ?? path.join(os.homedir(), '.brc');
const systemdUnitPath = () => path.join(os.homedir(), '.config', 'systemd', 'user', `${NAME}.service`);
const launchAgentPath = () => path.join(os.homedir(), 'Library', 'LaunchAgents', `dev.brc.${NAME}.plist`);
/** Android/Termux has no systemd/launchd/Task Scheduler; do not write desktop service files there. */
function refuseOnTermux(): void {
  if (isTermuxRuntime())
    throw new Error('Service registration is not supported on Android/Termux. Run the agent in a Termux session (consider termux-wake-lock, or Termux:Boot to start it at boot).');
}
const run = (cmd: string, args: string[]) => execFileSync(cmd, args, { stdio: 'pipe' }).toString();
const windowsTaskRegistered = (): boolean => {
  try { run('schtasks', ['/Query', '/TN', NAME]); return true; } catch { return false; }
};

export interface ServiceStatus {
  registered: boolean;
  kind: 'win-task' | 'systemd' | 'launchd' | 'none';
  /** Short Korean label for status output. */
  description: string;
}

/** Whether login-time autostart is currently registered. Read-only: never starts or changes anything. */
export function serviceStatus(): ServiceStatus {
  if (isTermuxRuntime()) return { registered: false, kind: 'none', description: '지원하지 않음 (Android/Termux)' };
  if (process.platform === 'win32') {
    const on = windowsTaskRegistered();
    return { registered: on, kind: 'win-task', description: on ? 'Windows 작업 스케줄러' : '등록 안 됨' };
  }
  if (process.platform === 'linux') {
    const on = existsSync(systemdUnitPath());
    return { registered: on, kind: 'systemd', description: on ? 'systemd 사용자 서비스' : '등록 안 됨' };
  }
  if (process.platform === 'darwin') {
    const on = existsSync(launchAgentPath());
    return { registered: on, kind: 'launchd', description: on ? 'macOS launchd' : '등록 안 됨' };
  }
  return { registered: false, kind: 'none', description: '지원하지 않는 운영체제' };
}

/** keepLog: opt-in (--service-log). By default service output is discarded, matching the live-only diagnostics policy. */
export function installService(extraArgs: string[], keepLog = false): string {
  refuseOnTermux();
  mkdirSync(home(), { recursive: true });
  const node = process.execPath;
  const args = [cliPath(), '--no-browser', '--non-interactive', ...extraArgs];
  const logFile = path.join(home(), 'agent.log');

  if (process.platform === 'win32') {
    // .cmd holds the real command line (no nested quoting issues); wscript runs it with a hidden window.
    const cmdFile = path.join(home(), 'start-agent.cmd');
    const vbs = path.join(home(), 'start-agent.vbs');
    writeFileSync(cmdFile, `@echo off\r\ncd /d "${home()}"\r\n"${node}" ${args.map((a) => `"${a}"`).join(' ')} ${keepLog ? `>> "${logFile}" 2>&1` : '>nul 2>&1'}\r\nexit /b %errorlevel%\r\n`);
    // Propagate the child exit code so Task Scheduler can apply its restart-on-failure policy.
    // The agent launcher also starts the tray (hidden, single-instance) on logon and restarts.
    writeTrayLauncher(packageRoot(), home());
    writeFileSync(vbs, buildStartAgentVbs(cmdFile, trayLauncherPath(home())));
    run('schtasks', ['/Create', '/F', '/TN', NAME, '/SC', 'ONLOGON', '/RL', 'LIMITED', '/TR', `wscript.exe "${vbs}"`]);
    const settings = "$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; Set-ScheduledTask -TaskName 'brc-agent' -Settings $s | Out-Null";
    run('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', settings]);
    run('schtasks', ['/Run', '/TN', NAME]);
    startTray(packageRoot(), home());
    return `로그인 시 자동 시작(Windows 작업 스케줄러 "${NAME}")을 등록했습니다. ${keepLog ? `로그 파일: ${logFile}` : '진단 로그는 저장하지 않습니다(--service-log로 agent.log 보관).'}`;
  }
  if (process.platform === 'linux') {
    const dir = path.join(os.homedir(), '.config', 'systemd', 'user');
    mkdirSync(dir, { recursive: true });
    const unit = systemdUnitPath();
    writeFileSync(unit, `[Unit]\nDescription=Better Remote Commander (BRC) device agent\nAfter=network-online.target\n\n[Service]\nExecStart=${node} ${args.join(' ')}\n${keepLog ? '' : 'StandardOutput=null\nStandardError=null\n'}Restart=always\nRestartSec=5\nEnvironment=BRC_HOME=${home()}\n\n[Install]\nWantedBy=default.target\n`);
    try {
      run('systemctl', ['--user', 'daemon-reload']);
      run('systemctl', ['--user', 'enable', '--now', `${NAME}.service`]);
    } catch (error) {
      // 등록이 끝나지 않았으면 파일을 남기지 않는다(상태 확인이 잘못 "등록됨"으로 보이지 않게).
      try { unlinkSync(unit); } catch { /* ignore */ }
      throw error;
    }
    return `로그인 시 자동 시작(systemd 사용자 서비스 ${NAME}.service)을 등록했습니다.\n로그아웃 상태에서도 계속 실행하려면: sudo loginctl enable-linger ${os.userInfo().username}\n${keepLog ? `로그: journalctl --user -u ${NAME} -f` : '진단 로그는 저장하지 않습니다(--service-log로 journalctl 로그 보관).'}`;
  }
  if (process.platform === 'darwin') {
    const dir = path.join(os.homedir(), 'Library', 'LaunchAgents');
    mkdirSync(dir, { recursive: true });
    const plist = launchAgentPath();
    const xmlArgs = [node, ...args].map((a) => `    <string>${a}</string>`).join('\n');
    writeFileSync(plist, `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n  <key>Label</key><string>dev.brc.${NAME}</string>\n  <key>ProgramArguments</key><array>\n${xmlArgs}\n  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n  <key>StandardOutPath</key><string>${keepLog ? logFile : '/dev/null'}</string>\n  <key>StandardErrorPath</key><string>${keepLog ? logFile : '/dev/null'}</string>\n  <key>EnvironmentVariables</key><dict><key>BRC_HOME</key><string>${home()}</string></dict>\n</dict></plist>\n`);
    try { run('launchctl', ['unload', plist]); } catch { /* not loaded */ }
    try {
      run('launchctl', ['load', '-w', plist]);
    } catch (error) {
      try { unlinkSync(plist); } catch { /* ignore */ }
      throw error;
    }
    return `로그인 시 자동 시작(LaunchAgent ${plist})을 등록했습니다. ${keepLog ? `로그 파일: ${logFile}` : '진단 로그는 저장하지 않습니다(--service-log로 로그 보관).'}`;
  }
  throw new Error(`unsupported platform ${process.platform}`);
}

export function uninstallService(): string {
  refuseOnTermux();
  if (process.platform === 'win32') {
    stopTray(packageRoot());
    const had = windowsTaskRegistered();
    try { run('schtasks', ['/End', '/TN', NAME]); } catch { /* not running */ }
    if (had) { try { run('schtasks', ['/Delete', '/F', '/TN', NAME]); } catch { /* ignore */ } }
    for (const f of ['start-agent.vbs', 'start-agent.cmd', 'start-tray.vbs']) { const p = path.join(home(), f); if (existsSync(p)) unlinkSync(p); }
    return had ? '로그인 시 자동 시작(Windows 작업 스케줄러)을 제거했습니다.' : '등록된 로그인 시 자동 시작이 없습니다.';
  }
  if (process.platform === 'linux') {
    const unit = systemdUnitPath();
    const had = existsSync(unit);
    try { run('systemctl', ['--user', 'disable', '--now', `${NAME}.service`]); } catch { /* not enabled or no user systemd */ }
    if (had) { try { unlinkSync(unit); } catch { /* ignore */ } }
    try { run('systemctl', ['--user', 'daemon-reload']); } catch { /* no user systemd */ }
    return had ? `로그인 시 자동 시작(systemd 사용자 서비스 ${NAME}.service)을 제거했습니다.` : '등록된 로그인 시 자동 시작이 없습니다.';
  }
  if (process.platform === 'darwin') {
    const plist = launchAgentPath();
    const had = existsSync(plist);
    try { run('launchctl', ['unload', plist]); } catch { /* not loaded */ }
    if (had) { try { unlinkSync(plist); } catch { /* ignore */ } }
    return had ? '로그인 시 자동 시작(LaunchAgent)을 제거했습니다.' : '등록된 로그인 시 자동 시작이 없습니다.';
  }
  throw new Error(`unsupported platform ${process.platform}`);
}

export interface StopAgentOptions {
  /** Installation directory of the agent to stop. */
  installDir?: string;
  /** PID that must never be stopped (the caller running update/uninstall). */
  excludePid?: number;
}

/**
 * Stop only this BRC agent's own running processes (never other Node.js programs).
 * A process is treated as a BRC agent when its command line contains `brc-agent`
 * or the resolved installation directory. Windows uses PowerShell Win32_Process by PID;
 * Linux reads /proc; macOS reads `ps`.
 */
export function stopAgentProcess(options: StopAgentOptions = {}): number[] {
  const exclude = options.excludePid ?? process.pid;
  const installDir = options.installDir ? path.resolve(options.installDir).replace(/[\\/]+$/, '') : undefined;
  const dirLower = installDir?.toLowerCase();
  const isAgentCommand = (command: string): boolean => {
    if (!command) return false;
    const lower = command.toLowerCase();
    if (lower.includes('brc-agent')) return true;
    if (dirLower && lower.includes(dirLower)) return true;
    return false;
  };

  if (process.platform === 'win32') {
    try { run('schtasks', ['/End', '/TN', NAME]); } catch { /* task may not exist */ }
    const script = [
      '$me = [int]$env:BRC_STOP_EXCLUDE_PID',
      '$dir = $env:BRC_STOP_INSTALL_DIR',
      '$stopped = @()',
      'Get-CimInstance Win32_Process -Filter "Name = \'node.exe\'" | ForEach-Object {',
      '  $c = $_.CommandLine',
      '  if (-not $c) { return }',
      '  if ($_.ProcessId -eq $me) { return }',
      '  $lc = $c.ToLowerInvariant()',
      '  $hit = $lc.Contains(\'brc-agent\')',
      '  if (-not $hit -and $dir) { $hit = $lc.Contains($dir.ToLowerInvariant()) }',
      '  if ($hit) { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop; $stopped += $_.ProcessId } catch {} }',
      '}',
      '($stopped -join \',\')',
    ].join('\n');
    try {
      const output = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], {
        env: { ...process.env, BRC_STOP_EXCLUDE_PID: String(exclude), BRC_STOP_INSTALL_DIR: installDir ?? '' },
        encoding: 'utf8', timeout: 30000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
      const pids = output ? output.split(',').map((s) => Number(s)).filter((n) => Number.isInteger(n) && n > 0) : [];
      // Stop-Process는 종료가 끝나기 전에 반환할 수 있다. 폴더 교체 전에 종료를 잠시 기다린다.
      waitForProcessExit(pids, 5000);
      return pids;
    } catch {
      return [];
    }
  }

  if (process.platform === 'linux') {
    try { run('systemctl', ['--user', 'stop', `${NAME}.service`]); } catch { /* not running under systemd */ }
    let entries: string[] = [];
    try { entries = readdirSync('/proc'); } catch { return []; }
    const targets: number[] = [];
    for (const entry of entries) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = Number(entry);
      if (pid === exclude || pid <= 1) continue;
      try {
        const raw = readFileSync(`/proc/${pid}/cmdline`, 'utf8');
        if (!raw) continue;
        const command = raw.split('\0').filter(Boolean).join(' ');
        const comm = readFileSync(`/proc/${pid}/comm`, 'utf8').trim().toLowerCase();
        const nodeLike = comm.startsWith('node') || /(?:^|[\\/])node(?:\s|$)/.test(command);
        if (nodeLike && isAgentCommand(command)) targets.push(pid);
      } catch { /* process exited or permission denied */ }
    }
    return signalAndWait(targets);
  }

  if (process.platform === 'darwin') {
    try { run('launchctl', ['stop', `dev.brc.${NAME}`]); } catch { /* not loaded */ }
    try {
      const output = execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8', timeout: 15000 });
      const targets: number[] = [];
      for (const line of output.split('\n')) {
        const m = /^\s*(\d+)\s+(.*)$/.exec(line);
        if (!m) continue;
        const pid = Number(m[1]);
        if (pid === exclude || pid <= 1) continue;
        const command = m[2];
        if (/(?:^|[\\/])node(?:\s|$)/.test(command) && isAgentCommand(command)) targets.push(pid);
      }
      return signalAndWait(targets);
    } catch {
      return [];
    }
  }
  return [];
}

export type RestartMode = 'win-task' | 'systemd' | 'launchd' | 'process';
export interface ServiceCommand {
  command: string;
  args: string[];
  /** Best-effort stop step: failure is ignored. */
  optional?: boolean;
}
export interface RestartPlan {
  mode: RestartMode;
  stop: ServiceCommand[];
  start: ServiceCommand[];
  /** Fallback launch without a service manager. */
  spawn?: ServiceCommand;
  verifyTimeoutMs: number;
}
export interface RestartPlanContext {
  cliPath: string;
  nodePath: string;
  installDir: string;
  uid?: number;
}

/** Pure command builders for --restart (Windows Task Scheduler, systemd, launchd, or detached process). */
export function buildRestartPlan(platform: NodeJS.Platform, mode: RestartMode, context: RestartPlanContext): RestartPlan {
  const spawnCommand: ServiceCommand = { command: context.nodePath, args: [context.cliPath, '--no-browser', '--non-interactive'] };
  if (platform === 'win32' && mode === 'win-task') {
    return {
      mode,
      stop: [{ command: 'schtasks', args: ['/End', '/TN', NAME], optional: true }],
      start: [{ command: 'schtasks', args: ['/Run', '/TN', NAME] }],
      verifyTimeoutMs: 10000,
    };
  }
  if (platform === 'linux' && mode === 'systemd') {
    return {
      mode,
      stop: [{ command: 'systemctl', args: ['--user', 'stop', `${NAME}.service`], optional: true }],
      start: [{ command: 'systemctl', args: ['--user', 'restart', `${NAME}.service`] }],
      verifyTimeoutMs: 10000,
    };
  }
  if (platform === 'darwin' && mode === 'launchd') {
    const uid = context.uid ?? (typeof process.getuid === 'function' ? process.getuid() : 501);
    return {
      mode,
      stop: [],
      start: [{ command: 'launchctl', args: ['kickstart', '-k', `gui/${uid}/dev.brc.${NAME}`] }],
      verifyTimeoutMs: 10000,
    };
  }
  return { mode: 'process', stop: [], start: [], spawn: spawnCommand, verifyTimeoutMs: 8000 };
}

/** Read-only: return PIDs of this BRC agent's Node.js processes (never unrelated Node processes). */
export function runningAgentPids(options: StopAgentOptions = {}): number[] {
  const exclude = options.excludePid ?? process.pid;
  const installDir = options.installDir ? path.resolve(options.installDir).replace(/[\\/]+$/, '') : undefined;
  const dirLower = installDir?.toLowerCase();
  const matches = (command: string): boolean => {
    if (!command) return false;
    const lower = command.toLowerCase();
    if (lower.includes('brc-agent')) return true;
    if (dirLower && lower.includes(dirLower)) return true;
    return false;
  };
  if (process.platform === 'win32') {
    const script = [
      '$me = [int]$env:BRC_STOP_EXCLUDE_PID',
      '$dir = $env:BRC_STOP_INSTALL_DIR',
      '$pids = @()',
      'Get-CimInstance Win32_Process -Filter "Name = \'node.exe\'" | ForEach-Object {',
      '  $c = $_.CommandLine',
      '  if (-not $c) { return }',
      '  if ($_.ProcessId -eq $me) { return }',
      '  $lc = $c.ToLowerInvariant()',
      '  $hit = $lc.Contains(\'brc-agent\')',
      '  if (-not $hit -and $dir) { $hit = $lc.Contains($dir.ToLowerInvariant()) }',
      '  if ($hit) { $pids += $_.ProcessId }',
      '}',
      '($pids -join \',\')',
    ].join('\n');
    try {
      const output = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], {
        env: { ...process.env, BRC_STOP_EXCLUDE_PID: String(exclude), BRC_STOP_INSTALL_DIR: installDir ?? '' },
        encoding: 'utf8', timeout: 30000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
      return output ? output.split(',').map((value) => Number(value)).filter((value) => Number.isInteger(value) && value > 0) : [];
    } catch {
      return [];
    }
  }
  if (process.platform === 'linux') {
    const pids: number[] = [];
    let entries: string[] = [];
    try { entries = readdirSync('/proc'); } catch { return []; }
    for (const entry of entries) {
      if (!/^\d+$/.test(entry)) continue;
      const pid = Number(entry);
      if (pid === exclude || pid <= 1) continue;
      try {
        const raw = readFileSync(`/proc/${pid}/cmdline`, 'utf8');
        if (!raw) continue;
        const command = raw.split('\0').filter(Boolean).join(' ');
        const comm = readFileSync(`/proc/${pid}/comm`, 'utf8').trim().toLowerCase();
        const nodeLike = comm.startsWith('node') || /(?:^|[\\/])node(?:\s|$)/.test(command);
        if (nodeLike && matches(command)) pids.push(pid);
      } catch { /* process exited or permission denied */ }
    }
    return pids;
  }
  if (process.platform === 'darwin') {
    try {
      const output = execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8', timeout: 15000 });
      const pids: number[] = [];
      for (const line of output.split('\n')) {
        const m = /^\s*(\d+)\s+(.*)$/.exec(line);
        if (!m) continue;
        const pid = Number(m[1]);
        if (pid === exclude || pid <= 1) continue;
        if (/(?:^|[\\/])node(?:\s|$)/.test(m[2]) && matches(m[2])) pids.push(pid);
      }
      return pids;
    } catch {
      return [];
    }
  }
  return [];
}

function waitForProcessExit(pids: number[], timeoutMs: number): void {
  if (pids.length === 0) return;
  const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
  const sleep = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && pids.some(alive)) Atomics.wait(sleep, 0, 0, 50);
}

function signalAndWait(pids: number[]): number[] {
  const stopped: number[] = [];
  for (const pid of pids) {
    if (pid <= 1 || pid === process.pid) continue;
    try { process.kill(pid, 'SIGTERM'); stopped.push(pid); } catch { /* already exited */ }
  }
  if (!stopped.length) return stopped;
  const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
  const sleep = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline && stopped.some(alive)) Atomics.wait(sleep, 0, 0, 50);
  for (const pid of stopped) {
    if (!alive(pid)) continue;
    try { process.kill(pid, 'SIGKILL'); } catch { /* ignore */ }
  }
  return stopped;
}
