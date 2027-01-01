/**
 * BRC 에이전트 라이프사이클(설치·상태 확인·업데이트·삭제) 공통 모듈.
 * 일반 사용자가 Node.js나 여러 CLI 옵션을 몰라도 표준 설치 경로에 설치하고
 * 연결·자동 시작을 한 흐름에서 마치며, 업데이트 실패 시 기존 설치본을 되돌린다.
 */
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, readdir, readlink, realpath, rename, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hasPendingRemoval, homeDir, loadCredentials, pairDevice, type DeviceCredentials, type PairOptions } from './transport/pairing.js';
import { isUnencryptedRemoteRelay, normalizeRelayUrl } from './transport/relay-url.js';
import { synchronizeSavedRemoval } from './transport/unregister.js';
import { buildRestartPlan, runningAgentPids, serviceStatus, stopAgentProcess, uninstallService as removeLoginService, type RestartMode } from './service.js';
import { extractTarGzPortable } from './tar-extract.js';
import { startTray, stopTray } from './tray.js';
import { createTerminalPrompts } from './terminal-setup.js';
import { setTimeout as sleep } from 'node:timers/promises';

const DEFAULT_UPDATE_REPO = 'tngkrwlsmd/better-remote-commander';
const WINDOWS_DISPLAY_NAME = 'Better Remote Commander 에이전트';
const WINDOWS_UNINSTALL_KEY = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\brc-agent';

export interface LifecycleIO {
  ask(prompt: string): Promise<string | null>;
  write(line: string): void;
}
export type LifecycleLog = (line: string) => void;

export interface PackageInfo {
  version: string;
  revision?: string;
  platform?: string;
  arch?: string;
  node?: string;
}

export interface InstallAgentOptions {
  /** 설치할 포터블 .tar.gz 경로. 없으면 현재 패키지(또는 sourceDir)를 설치한다. */
  archive?: string;
  sourceDir?: string;
  installDir?: string;
  relay?: string;
  name?: string;
  noBrowser?: boolean;
  nonInteractive?: boolean;
  yes?: boolean;
  /** 기본값 true: 로그인 시 자동 시작 등록. */
  service?: boolean;
  io?: LifecycleIO;
  log?: LifecycleLog;
  pair?: (options: PairOptions) => Promise<DeviceCredentials>;
}

export interface InstallResult {
  installDir: string;
  version: string;
  serviceRegistered: boolean;
  lines: string[];
}

export interface UpdateAgentOptions {
  fromArchive?: string;
  sha256?: string;
  installDir?: string;
  repo?: string;
  log?: LifecycleLog;
}

export interface UpdateResult {
  installDir: string;
  changed: boolean;
  fromVersion: string;
  toVersion: string;
  serviceRestarted: boolean;
  lines: string[];
}

export interface UninstallAgentOptions {
  installDir?: string;
  purge?: boolean;
  yes?: boolean;
  force?: boolean;
  io?: LifecycleIO;
  log?: LifecycleLog;
}

export interface UninstallResult {
  installDir: string;
  purged: boolean;
  lines: string[];
}

export interface RestartAgentOptions {
  installDir?: string;
  log?: LifecycleLog;
}

export interface RestartResult {
  installDir: string;
  restarted: boolean;
  lines: string[];
}

export interface StopAgentOptions {
  installDir?: string;
  log?: LifecycleLog;
}

export interface StopAgentResult {
  installDir: string;
  stopped: number[];
  lines: string[];
}

/** 표준 설치 경로. 관리자 권한이 필요 없는 사용자 폴더를 사용한다. */
export function defaultInstallDir(): string {
  if (process.env.BRC_INSTALL_DIR) return path.resolve(process.env.BRC_INSTALL_DIR);
  if (process.platform === 'win32') {
    const base = process.env.LOCALAPPDATA ?? path.join(os.homedir(), 'AppData', 'Local');
    return path.join(base, 'Programs', 'brc-agent');
  }
  return path.join(os.homedir(), '.local', 'share', 'brc-agent');
}

/** 현재 실행 중인 패키지의 루트(dist/..). 포터블 패키지에서는 runtime/·brc-package.json이 있다. */
export function currentPackageRoot(): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
}

const runtimeBinary = (root: string): string => path.join(root, 'runtime', process.platform === 'win32' ? 'node.exe' : 'node');

function insideDir(root: string, candidate: string): boolean {
  const rel = path.relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function stripWindowsDevicePath(value: string): string {
  if (/^\\\\\?\\UNC\\/i.test(value)) return `\\\\${value.slice(8)}`;
  return value.replace(/^(?:\\\\\?\\|\\\?\?\\)/, '');
}

/** 실패 진단용 짧은 출력. 토큰처럼 긴 값과 제어문자는 지우고 길이를 제한한다. */
function diagnosticDetail(result: { error?: Error; stdout?: string | null; stderr?: string | null }): string {
  const raw = result.error ? result.error.message : `${result.stderr ?? ''}\n${result.stdout ?? ''}`;
  return raw
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .replace(/(?:brc_(?:at|rt|ak)_|Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '[redacted]')
    .replace(/\b[A-Za-z0-9_-]{40,}\b/g, '[redacted]')
    .trim()
    .slice(0, 200);
}

function runningInside(dir: string): boolean {
  const norm = (value: string): string => {
    const resolved = path.resolve(value);
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  const prefix = norm(dir).replace(/[\\/]+$/, '') + path.sep;
  return [process.execPath, fileURLToPath(import.meta.url)].some((candidate) => norm(candidate).startsWith(prefix));
}

/** 자동 시작 등록 실패 원인을 일반 사용자가 이해할 수 있는 짧은 한국어로 바꾼다. */
function serviceFailureReason(output: string): string {
  if (/systemctl|systemd/i.test(output)) return '이 환경에서는 systemd 사용자 서비스를 사용할 수 없습니다.';
  if (/schtasks|Task Scheduler/i.test(output)) return 'Windows 작업 스케줄러 등록에 실패했습니다.';
  if (/launchctl|LaunchAgent/i.test(output)) return 'macOS launchd 등록에 실패했습니다.';
  return '이 환경에서는 로그인 시 자동 시작을 지원하지 않을 수 있습니다.';
}

function isSamePath(a: string, b: string): boolean {
  const left = path.resolve(a).replace(/[\\/]+$/, '');
  const right = path.resolve(b).replace(/[\\/]+$/, '');
  return process.platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

async function readPackageInfo(root: string): Promise<PackageInfo> {
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(path.join(root, 'brc-package.json'), 'utf8'));
  } catch {
    throw new Error('BRC 에이전트 포터블 패키지가 아닙니다. GitHub Releases 또는 Actions에서 받은 brc-agent 압축파일을 사용하세요.');
  }
  const info = raw as Record<string, unknown> | null;
  if (!info || typeof info !== 'object' || info.schema !== 1 || typeof info.version !== 'string' || !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(info.version))
    throw new Error('에이전트 패키지 정보(brc-package.json)가 올바르지 않습니다.');
  if (typeof info.platform === 'string' && info.platform !== process.platform)
    throw new Error(`이 압축파일은 ${info.platform}용입니다. 현재 컴퓨터(${process.platform})에서는 실행할 수 없습니다.`);
  if (typeof info.arch === 'string' && info.arch !== process.arch)
    throw new Error(`이 압축파일은 ${info.arch}용입니다. 현재 컴퓨터(${process.arch})에서는 실행할 수 없습니다.`);
  return {
    version: info.version,
    revision: typeof info.revision === 'string' ? info.revision : undefined,
    platform: typeof info.platform === 'string' ? info.platform : undefined,
    arch: typeof info.arch === 'string' ? info.arch : undefined,
    node: typeof info.node === 'string' ? info.node : undefined,
  };
}

/** 패키지를 번들 런타임으로 실행해 --version 결과를 확인한다. */
function runPackageVersion(root: string): string {
  const runtime = runtimeBinary(root);
  const cli = path.join(root, 'dist', 'cli.js');
  const result = spawnSync(runtime, [cli, '--version'], { encoding: 'utf8', timeout: 20000, windowsHide: true });
  const text = `${result.stdout ?? ''}${result.stderr ?? ''}`.trim();
  if (result.error || result.status !== 0) {
    const detail = diagnosticDetail(result);
    throw new Error('패키지 실행 파일을 확인하지 못했습니다. 압축파일이 손상되었거나 이 컴퓨터에서 실행할 수 없습니다.' + (detail ? ` (${detail})` : ''));
  }
  if (/connecting|pairing/i.test(text)) throw new Error('패키지 확인 중 예기치 않은 동작이 감지되었습니다.');
  const matched = /^brc-agent (\S+)/.exec(text);
  if (!matched) throw new Error('패키지에서 버전 정보를 확인하지 못했습니다.');
  return matched[1];
}

async function validatePackageRoot(root: string): Promise<PackageInfo> {
  const info = await readPackageInfo(root);
  const required = ['dist/cli.js', process.platform === 'win32' ? 'runtime/node.exe' : 'runtime/node', process.platform === 'win32' ? 'brc-agent.cmd' : 'brc-agent'];
  for (const rel of required) {
    if (!existsSync(path.join(root, ...rel.split('/')))) throw new Error(`패키지에 필요한 파일이 없습니다: ${rel}`);
  }
  const reported = runPackageVersion(root);
  if (reported !== info.version) throw new Error(`패키지 버전이 일치하지 않습니다(정보 ${info.version}, 실행 파일 ${reported}).`);
  return info;
}

async function extractTarGz(archive: string, destination: string): Promise<void> {
  if (process.platform === 'win32') {
    // 표준 Windows 권한(개발자 모드 아님)에서는 tar.exe가 디렉터리 심볼릭 링크를 만들지 못한다.
    // Node 추출기가 디렉터리 링크를 정션으로 복원하고 경로 이탈을 검사한다.
    await extractTarGzPortable(archive, destination);
    return;
  }
  try {
    execFileSync('tar', ['-xzf', archive, '-C', destination], { stdio: ['ignore', 'pipe', 'pipe'], timeout: 180000, windowsHide: true });
  } catch {
    throw new Error('압축파일을 풀지 못했습니다. 파일이 손상되었거나 올바른 BRC 에이전트 압축파일(.tar.gz)이 아닙니다.');
  }
}

async function verifyNoExternalLinks(root: string): Promise<void> {
  const base = path.resolve(root);
  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const current = path.join(dir, entry.name);
      const info = await lstat(current);
      if (info.isSymbolicLink()) {
        const target = await readlink(current);
        if (path.isAbsolute(target) || !insideDir(base, path.resolve(dir, target)))
          throw new Error('압축파일에 설치 폴더 밖을 가리키는 링크가 있어 안전하게 설치할 수 없습니다.');
      } else if (info.isDirectory()) {
        await walk(current);
      }
    }
  }
  await walk(base);
}

function runWindowsLinkScript(root: string, runtime: string, args: string[], failureMessage: string): void {
  if (process.platform !== 'win32') return;
  const script = path.join(root, 'restore-windows-agent-links.mjs');
  if (!existsSync(script)) throw new Error('Windows 패키지에 링크 복구 스크립트(restore-windows-agent-links.mjs)가 없습니다.');
  const result = spawnSync(runtime, [script, ...args], { cwd: root, encoding: 'utf8', timeout: 120000, windowsHide: true });
  if (result.status !== 0) {
    const detail = diagnosticDetail(result);
    throw new Error(failureMessage + (detail ? ` (${detail})` : ''));
  }
}

async function restoreWindowsLinks(root: string): Promise<void> {
  runWindowsLinkScript(root, process.execPath, [], 'Windows 패키지의 파일 연결을 준비하지 못했습니다. 압축파일이 손상되었을 수 있습니다.');
}

/**
 * rename(staging, target) 뒤 스테이징 폴더를 가리키던 Windows 정션을
 * 설치 폴더 안의 같은 상대 경로로 다시 연결한다.
 */
async function retargetWindowsLinks(root: string, previousRoot: string): Promise<void> {
  runWindowsLinkScript(root, runtimeBinary(root), ['--from', previousRoot], 'Windows 패키지의 파일 연결을 새 설치 위치로 옮기지 못했습니다.');
}

interface PreparedPackage {
  root: string;
  info: PackageInfo;
  cleanup: () => Promise<void>;
}

async function prepareFromArchive(archivePath: string): Promise<PreparedPackage> {
  const resolved = path.resolve(archivePath);
  const info = await stat(resolved).catch(() => null);
  if (!info || !info.isFile()) throw new Error(`압축파일을 찾을 수 없습니다: ${resolved}`);
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'brc-agent-extract-'));
  const cleanup = async (): Promise<void> => {
    await rm(tempRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
  };
  try {
    await extractTarGz(resolved, tempRoot);
    let root = tempRoot;
    if (!existsSync(path.join(root, 'brc-package.json'))) {
      const entries = (await readdir(tempRoot, { withFileTypes: true })).filter((entry) => entry.name !== '__MACOSX' && entry.name !== '.DS_Store');
      if (entries.length === 1 && entries[0].isDirectory() && existsSync(path.join(tempRoot, entries[0].name, 'brc-package.json')))
        root = path.join(tempRoot, entries[0].name);
    }
    if (process.platform === 'win32') await restoreWindowsLinks(root);
    else await verifyNoExternalLinks(root);
    const pkgInfo = await validatePackageRoot(root);
    return { root, info: pkgInfo, cleanup };
  } catch (error) {
    await cleanup();
    throw error;
  }
}

/** 심볼릭 링크/Windows 정션을 보존하며 패키지 폴더를 복사한다. */
async function copyTree(sourceRoot: string, destinationRoot: string): Promise<void> {
  const windows = process.platform === 'win32';
  const srcRoot = windows ? stripWindowsDevicePath(await realpath(sourceRoot)) : await realpath(sourceRoot);
  const dstRoot = windows ? stripWindowsDevicePath(path.resolve(destinationRoot)) : path.resolve(destinationRoot);
  await mkdir(dstRoot, { recursive: true });
  async function walk(srcDir: string, dstDir: string): Promise<void> {
    for (const entry of await readdir(srcDir, { withFileTypes: true })) {
      const src = path.join(srcDir, entry.name);
      const dst = path.join(dstDir, entry.name);
      const info = await lstat(src);
      if (info.isSymbolicLink()) {
        const rawLink = await readlink(src);
        const link = windows ? stripWindowsDevicePath(rawLink) : rawLink;
        if (windows) {
          const resolved = path.resolve(srcDir, link);
          const rel = path.relative(srcRoot, resolved);
          if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error(`설치 폴더 밖을 가리키는 링크가 있어 복사할 수 없습니다: ${entry.name}`);
          const srcTarget = path.join(srcRoot, rel);
          let directoryLink = true;
          try { directoryLink = (await stat(srcTarget)).isDirectory(); } catch { directoryLink = true; }
          if (directoryLink) await symlink(path.join(dstRoot, rel), dst, 'junction');
          else await copyFile(srcTarget, dst);
        } else {
          if (path.isAbsolute(link)) throw new Error(`복사할 수 없는 절대 링크가 있습니다: ${entry.name}`);
          await symlink(link, dst);
        }
      } else if (info.isDirectory()) {
        await mkdir(dst, { recursive: true });
        await walk(src, dst);
      } else if (info.isFile()) {
        await copyFile(src, dst);
        try { await chmod(dst, info.mode & 0o777); } catch { /* Windows uses inherited ACLs */ }
      }
    }
  }
  await walk(srcRoot, dstRoot);
}

function runPowerShell(script: string, env: Record<string, string>): string {
  return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], {
    env: { ...process.env, ...env }, encoding: 'utf8', timeout: 30000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

/** Windows 앱 및 기능(제어판) 제거 항목과 사용자 PATH를 등록한다. 관리자 권한이 필요 없다. */
export function windowsIntegrationScript(): string {
  return [
    "$ErrorActionPreference = 'Stop'",
    '$dir = $env:BRC_INTEGRATION_DIR',
    `$key = '${WINDOWS_UNINSTALL_KEY}'`,
    'New-Item -Path $key -Force | Out-Null',
    'Set-ItemProperty -Path $key -Name DisplayName -Value $env:BRC_INTEGRATION_NAME',
    'Set-ItemProperty -Path $key -Name DisplayVersion -Value $env:BRC_INTEGRATION_VERSION',
    "Set-ItemProperty -Path $key -Name Publisher -Value 'Better Remote Commander'",
    'Set-ItemProperty -Path $key -Name InstallLocation -Value $dir',
    // 실제 아이콘(.ico)이 있으면 그것을 표시하고, 없는 이전 패키지에서만 실행 스크립트로 돌아간다.
    "$icon = Join-Path $dir 'brc-agent.ico'",
    "if (-not (Test-Path -LiteralPath $icon)) { $icon = Join-Path $dir 'brc-agent.cmd' }",
    'Set-ItemProperty -Path $key -Name DisplayIcon -Value $icon',
    '$q = [char]34',
    "Set-ItemProperty -Path $key -Name UninstallString -Value ($q + (Join-Path $dir 'uninstall.cmd') + $q)",
    "Set-ItemProperty -Path $key -Name QuietUninstallString -Value ($q + (Join-Path $dir 'runtime\\node.exe') + $q + ' ' + $q + (Join-Path $dir 'dist\\cli.js') + $q + ' --uninstall --yes')",
    'New-ItemProperty -Path $key -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null',
    'New-ItemProperty -Path $key -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null',
    // 제어판의 '크기' 열은 EstimatedSize(KB, DWORD)를 읽는다. 계산에 실패해도 등록은 계속한다.
    'try {',
    '  $measured = (Get-ChildItem -LiteralPath $dir -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum',
    '  $sizeKb = if ($measured) { [int][Math]::Ceiling([double]$measured / 1KB) } else { 0 }',
    '  if ($sizeKb -gt 0) { New-ItemProperty -Path $key -Name EstimatedSize -Value $sizeKb -PropertyType DWord -Force | Out-Null } else { Remove-ItemProperty -Path $key -Name EstimatedSize -ErrorAction SilentlyContinue }',
    '} catch { }',
    "$current = [Environment]::GetEnvironmentVariable('Path', 'User')",
    "$parts = @(); if ($current) { $parts = @($current.Split(';') | Where-Object { $_ -ne '' }) }",
    "$norm = $dir.TrimEnd('\\').ToLowerInvariant()",
    "$kept = @($parts | Where-Object { $_.TrimEnd('\\').ToLowerInvariant() -ne $norm })",
    "$next = (@($dir) + $kept) -join ';'",
    "[Environment]::SetEnvironmentVariable('Path', $next, 'User')",
  ].join('\n');
}

/** Windows 앱 및 기능(제어판) 제거 항목과 사용자 PATH를 등록한다. 관리자 권한이 필요 없다. */
function registerWindowsIntegration(installDir: string, version: string): boolean {
  if (process.platform !== 'win32') return false;
  const dir = path.resolve(installDir).replace(/[\\/]+$/, '');
  const script = windowsIntegrationScript();
  try {
    runPowerShell(script, { BRC_INTEGRATION_DIR: dir, BRC_INTEGRATION_VERSION: version, BRC_INTEGRATION_NAME: WINDOWS_DISPLAY_NAME });
    return true;
  } catch {
    return false;
  }
}

function removeWindowsIntegration(installDir: string): void {
  if (process.platform !== 'win32') return;
  const dir = path.resolve(installDir).replace(/[\\/]+$/, '');
  const script = [
    "$ErrorActionPreference = 'SilentlyContinue'",
    '$dir = $env:BRC_INTEGRATION_DIR',
    `Remove-Item -Path '${WINDOWS_UNINSTALL_KEY}' -Recurse -Force`,
    "$current = [Environment]::GetEnvironmentVariable('Path', 'User')",
    "if ($current) { $norm = $dir.TrimEnd('\\').ToLowerInvariant(); $kept = @($current.Split(';') | Where-Object { $_ -ne '' -and $_.TrimEnd('\\').ToLowerInvariant() -ne $norm }); [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User') }",
  ].join('\n');
  try { runPowerShell(script, { BRC_INTEGRATION_DIR: dir }); } catch { /* 최선 노력 */ }
}

/** Windows에서 현재 실행 중인 폴더 안의 파일은 종료 후에만 지울 수 있어 임시 스크립트로 지연 삭제한다. */
function scheduleWindowsDelayedDelete(targetDir: string): void {
  if (process.platform !== 'win32') return;
  try {
    const scriptDir = mkdtempSync(path.join(os.tmpdir(), 'brc-cleanup-'));
    const script = path.join(scriptDir, 'cleanup.cmd');
    writeFileSync(script, `@echo off\r\nping -n 3 127.0.0.1 >nul\r\nrmdir /s /q "${targetDir}" >nul 2>&1\r\nrmdir /s /q "%~dp0." >nul 2>&1\r\nexit /b 0\r\n`);
    const child = spawn('cmd.exe', ['/d', '/c', script], { detached: true, stdio: 'ignore', windowsHide: true });
    child.unref();
  } catch { /* ignore */ }
}

function runInstalledCommand(installDir: string, args: string[]): { code: number; output: string } {
  const runtime = runtimeBinary(installDir);
  const cli = path.join(installDir, 'dist', 'cli.js');
  const result = spawnSync(runtime, [cli, ...args], { encoding: 'utf8', timeout: 120000, windowsHide: true });
  return { code: result.status ?? 1, output: `${result.stdout ?? ''}${result.stderr ?? ''}`.trim() };
}

/** 설치 폴더의 번들 런타임으로 에이전트를 백그라운드 프로세스로 직접 시작한다. */
function spawnInstalledAgent(installDir: string): boolean {
  const runtime = runtimeBinary(installDir);
  const cli = path.join(installDir, 'dist', 'cli.js');
  if (!existsSync(runtime) || !existsSync(cli) || !loadCredentials()) return false;
  try {
    const child = spawn(runtime, [cli, '--no-browser', '--non-interactive'], { detached: true, stdio: 'ignore', windowsHide: true, cwd: installDir });
    child.unref();
    return Boolean(child.pid);
  } catch {
    return false;
  }
}

/** 등록된 로그인 서비스(작업 스케줄러·systemd·launchd)를 시작하고 실행을 확인한다. */
async function startRegisteredService(installDir: string): Promise<boolean> {
  const service = serviceStatus();
  if (!service.registered || service.kind === 'none') return false;
  const plan = buildRestartPlan(process.platform, service.kind, {
    cliPath: path.join(installDir, 'dist', 'cli.js'),
    nodePath: runtimeBinary(installDir),
    installDir,
    uid: typeof process.getuid === 'function' ? process.getuid() : undefined,
  });
  if (plan.spawn || plan.start.length === 0) return false;
  for (const command of plan.start) {
    try {
      execFileSync(command.command, command.args, { stdio: 'ignore', timeout: 60000, windowsHide: true });
    } catch {
      continue;
    }
    if (await waitForRunningAgent(installDir, process.pid, plan.verifyTimeoutMs)) return true;
  }
  return false;
}

/**
 * 설치된 에이전트가 실행 중인지 확인하고, 멈춰 있으면 등록된 서비스를 먼저 시작해 보고
 * 그래도 실행되지 않으면 설치 폴더의 런타임으로 직접 백그라운드 실행한다.
 * 자동 시작 등록이 실패하거나 설치 폴더 교체 중 에이전트를 멈춘 뒤에도 PC가 오프라인으로 남지 않게 한다.
 */
async function ensureInstalledAgentRunning(installDir: string): Promise<boolean> {
  if (!loadCredentials()) return false;
  if (runningAgentPids({ installDir, excludePid: process.pid }).length > 0) return true;
  if (await startRegisteredService(installDir)) return true;
  if (runningAgentPids({ installDir, excludePid: process.pid }).length > 0) return true;
  if (spawnInstalledAgent(installDir) && await waitForRunningAgent(installDir, process.pid, 8000)) return true;
  return false;
}

/**
 * 임시 폴더에서 검증한 패키지를 설치 폴더 옆 스테이징으로 복사한 뒤 원자적으로 교체한다.
 * 검증 실패 시 기존 설치본을 백업에서 되돌린다.
 */
/** Windows에서는 프로세스 종료 직후나 백신 검사 중 폴더 이름 바꾸기가 잠시 EPERM/EBUSY를 낼 수 있어 잠깐씩 다시 시도한다. */
async function renameWithRetry(from: string, to: string): Promise<void> {
  const attempts = process.platform === 'win32' ? 12 : 1;
  for (let attempt = 1; ; attempt += 1) {
    try {
      await rename(from, to);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (attempt >= attempts || !['EPERM', 'EBUSY', 'EACCES'].includes(code ?? '')) throw error;
      await sleep(250);
    }
  }
}

async function deployPreparedDirectory(preparedRoot: string, installDir: string, expectedVersion: string): Promise<{ backupPath: string | null; commit: () => Promise<void>; rollback: () => Promise<void> }> {
  const target = path.resolve(installDir).replace(/[\\/]+$/, '');
  const parent = path.dirname(target);
  await mkdir(parent, { recursive: true });
  const staging = path.join(parent, `.brc-agent.new-${randomUUID().slice(0, 8)}`);
  const backup = path.join(parent, '.brc-agent.backup');
  // Windows에서 설치 폴더 안의 실행 파일로 업데이트/삭제를 실행한 경우,
  // 폴더를 백업으로 옮긴 뒤에도 원래 경로 기준으로 실행 중임을 기억해야 한다.
  const startedInsideTarget = runningInside(target);
  try {
    await copyTree(preparedRoot, staging);
    const stagedVersion = runPackageVersion(staging);
    if (stagedVersion !== expectedVersion) throw new Error(`복사한 파일의 버전(${stagedVersion})이 패키지 버전(${expectedVersion})과 다릅니다.`);
  } catch (error) {
    await rm(staging, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    throw error;
  }
  let movedOld = false;
  let movedNew = false;
  // 새 설치는 target을 지우고, 이전 설치는 원래 경로(target) 기준의 정션을
  // 그대로 유지하므로 backup을 target으로 되돌리면 링크가 다시 유효해진다.
  const restorePrevious = async (): Promise<void> => {
    if (movedNew) {
      await rm(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
      movedNew = false;
    }
    if (movedOld && !existsSync(target)) {
      await renameWithRetry(backup, target).catch(() => {});
      movedOld = false;
    }
  };
  try {
    await rm(backup, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    if (existsSync(target)) { await renameWithRetry(target, backup); movedOld = true; }
    await renameWithRetry(staging, target);
    movedNew = true;
    await retargetWindowsLinks(target, staging);
  } catch (error) {
    if (!movedNew) await rm(staging, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    await restorePrevious();
    throw new Error(`설치 폴더를 교체하지 못했습니다. 실행 중인 에이전트를 종료한 뒤 다시 시도하세요. (${error instanceof Error ? error.message : String(error)})`);
  }
  const rollback = async (): Promise<void> => {
    await restorePrevious();
  };
  try {
    const installedVersion = runPackageVersion(target);
    if (installedVersion !== expectedVersion) throw new Error(`설치된 버전(${installedVersion})이 패키지 버전(${expectedVersion})과 다릅니다.`);
  } catch (error) {
    await rollback();
    throw new Error(`새 버전을 확인하지 못해 이전 버전으로 되돌렸습니다. (${error instanceof Error ? error.message : String(error)})`);
  }
  const commit = async (): Promise<void> => {
    if (!movedOld || !existsSync(backup)) return;
    if (process.platform === 'win32' && (startedInsideTarget || runningInside(backup))) scheduleWindowsDelayedDelete(backup);
    else await rm(backup, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
  };
  return { backupPath: movedOld ? backup : null, commit, rollback };
}

async function interactivePair(args: { io: LifecycleIO; relayUrl?: string; name?: string; noBrowser?: boolean; pair: (options: PairOptions) => Promise<DeviceCredentials> }): Promise<DeviceCredentials> {
  const { io } = args;
  let relayUrl: string | undefined;
  if (args.relayUrl) {
    relayUrl = normalizeRelayUrl(args.relayUrl, true);
  } else {
    for (;;) {
      const raw = await io.ask('BRC 릴레이 주소를 입력하세요 (예: https://brc.example.com, q = 취소): ');
      if (raw === null || /^(?:q|quit|exit)$/i.test(raw.trim())) throw new Error('설치를 취소했습니다.');
      try { relayUrl = normalizeRelayUrl(raw, true); }
      catch (error) { io.write(error instanceof Error ? error.message : '릴레이 주소가 올바르지 않습니다.'); continue; }
      if (isUnencryptedRemoteRelay(relayUrl)) {
        const answer = await io.ask('이 릴레이 주소는 암호화되지 않은 HTTP입니다. 계속할까요? [y/N]: ');
        if (answer === null) throw new Error('설치를 취소했습니다.');
        if (!/^(?:y|yes)$/i.test(answer.trim())) continue;
      }
      break;
    }
  }
  let name = args.name?.trim() || os.hostname();
  if (!args.name) {
    const answer = await io.ask(`기기 이름 [${name}]: `);
    if (answer === null) throw new Error('설치를 취소했습니다.');
    name = answer.trim() || name;
  }
  if (name.length > 80 || /[\x00-\x1f\x7f-\x9f]/.test(name)) throw new Error('기기 이름은 1~80자의 출력 가능한 문자로 입력하세요.');
  io.write('브라우저에서 기기 등록을 승인하세요. 승인 페이지가 자동으로 열립니다.');
  return args.pair({ relayUrl, name, openBrowser: !args.noBrowser, log: (message) => io.write(message) });
}

export async function installAgent(options: InstallAgentOptions = {}): Promise<InstallResult> {
  const log = options.log ?? (() => {});
  const io = options.io;
  const installDir = path.resolve(options.installDir ?? defaultInstallDir()).replace(/[\\/]+$/, '');
  const interactive = !options.nonInteractive && !!io;
  let prepared: PreparedPackage | undefined;
  try {
    if (options.archive) {
      log(`패키지 준비 중: ${path.basename(options.archive)}`);
      prepared = await prepareFromArchive(options.archive);
    } else {
      const sourceDir = path.resolve(options.sourceDir ?? currentPackageRoot());
      const info = await validatePackageRoot(sourceDir);
      prepared = { root: sourceDir, info, cleanup: async () => {} };
    }

    if (hasPendingRemoval()) {
      try { await synchronizeSavedRemoval(); }
      catch { throw new Error('이전 릴레이 등록 해제가 아직 끝나지 않았습니다. 인터넷에 연결한 뒤 다시 시도하세요.'); }
    }

    let credentials: DeviceCredentials | null = loadCredentials();
    let keptExisting = false;
    const pair = options.pair ?? pairDevice;
    if (interactive && io) {
      if (credentials) {
        if (options.yes) keptExisting = true;
        else {
          io.write(`이미 등록된 릴레이: ${credentials.relayUrl}`);
          io.write(`기기: ${credentials.name} (${credentials.deviceId})`);
          const answer = await io.ask('기존 연결을 그대로 사용할까요? [Y/n]: ');
          if (answer === null) throw new Error('설치를 취소했습니다.');
          if (/^(?:n|no)$/i.test(answer.trim())) credentials = null;
          else keptExisting = true;
        }
      }
      if (!keptExisting) {
        credentials = await interactivePair({ io, relayUrl: options.relay, name: options.name, noBrowser: options.noBrowser, pair });
      }
    } else if (options.relay) {
      const relayUrl = normalizeRelayUrl(options.relay, true);
      credentials = await pair({ relayUrl, name: options.name ?? os.hostname(), openBrowser: !options.noBrowser, log: (message) => log(message) });
    } else if (!credentials) {
      throw new Error('저장된 연결이 없습니다. 터미널에서 실행해 릴레이 주소를 입력하거나 --relay <주소>를 함께 지정하세요.');
    }

    const sourceIsInstallDir = isSamePath(prepared.root, installDir);
    const hadInstall = !sourceIsInstallDir && existsSync(path.join(installDir, 'brc-package.json'));
    let hadRunningAgent = false;
    let hadRegisteredService = false;
    if (!sourceIsInstallDir) {
      if (hadInstall) hadRunningAgent = runningAgentPids({ installDir, excludePid: process.pid }).length > 0;
      hadRegisteredService = serviceStatus().registered;
      if (hadInstall) stopAgentProcess({ installDir, excludePid: process.pid });
      stopTray(installDir);
    }
    const version = prepared.info.version;
    if (!sourceIsInstallDir) {
      try {
        const deploy = await deployPreparedDirectory(prepared.root, installDir, version);
        await deploy.commit();
      } catch (error) {
        if (hadInstall) {
          startTray(installDir);
          // 교체 실패로 되돌린 이전 버전이 오프라인으로 남지 않게 다시 실행한다.
          if (hadRunningAgent || hadRegisteredService) {
            const recovered = await ensureInstalledAgentRunning(installDir);
            if (!recovered) {
              const message = error instanceof Error ? error.message : String(error);
              throw new Error(`${message}\n  이전 버전의 에이전트를 다시 시작하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 실행하세요.`);
            }
          }
        }
        throw error;
      }
    }
    const pathAdded = process.platform === 'win32' ? registerWindowsIntegration(installDir, version) : false;

    let serviceRegistered = serviceStatus().registered;
    let serviceNote: string;
    const extraNotes: string[] = [];
    if (options.service === false) {
      serviceNote = '자동 시작: 건너뜀 (--no-service)';
      // 교체를 위해 멈춘 기존 에이전트가 있었다면 다시 실행한다.
      if (hadInstall && (hadRunningAgent || hadRegisteredService)) {
        const recovered = await ensureInstalledAgentRunning(installDir);
        if (!recovered) extraNotes.push('  실행 중이던 에이전트를 다시 시작하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 실행하세요.');
      }
    } else if (!credentials) {
      serviceNote = '자동 시작: 연결 정보가 없어 건너뜀';
    } else {
      const result = runInstalledCommand(installDir, ['--install-service']);
      if (result.code === 0) {
        serviceRegistered = true;
        // 등록 명령이 성공해도 실제 에이전트가 실행 중인지 확인하고, 아니면 직접 시작한다.
        const running = await ensureInstalledAgentRunning(installDir);
        serviceNote = running
          ? '자동 시작: 등록됨 (로그인할 때 자동으로 시작)'
          : '자동 시작: 등록했지만 에이전트가 실행 중인지 확인하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 실행하세요.';
        startTray(installDir);
      } else {
        serviceRegistered = serviceStatus().registered;
        const reason = serviceFailureReason(result.output);
        // 자동 시작 등록이 실패해도 에이전트는 지금 켜 둔다(등록은 다음에 다시 시도할 수 있다).
        const recovered = await ensureInstalledAgentRunning(installDir);
        if (recovered) {
          serviceNote = `자동 시작: 등록하지 못했습니다. ${reason} 에이전트는 지금 바로 실행 중이지만 로그인할 때 자동으로 시작되지는 않습니다.`;
          startTray(installDir);
        } else {
          serviceNote = `자동 시작: 등록하지 못했습니다. ${reason} 에이전트도 실행하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 다시 실행하세요.`;
        }
      }
    }

    const saved = loadCredentials() ?? credentials;
    const lines = [`BRC 에이전트 설치 완료 (v${version})`, `  설치 위치: ${installDir}`];
    if (saved) lines.push(`  릴레이: ${saved.relayUrl} · 기기 "${saved.name}" (${saved.deviceId})`);
    lines.push(`  ${serviceNote}`);
    lines.push(...extraNotes);
    if (process.platform === 'win32') {
      if (pathAdded) lines.push('  새 터미널을 열면 brc-agent 명령을 사용할 수 있습니다.');
      else lines.push(`  터미널에서 brc-agent를 쓰려면 PATH에 추가하세요: ${installDir}`);
      lines.push('  삭제는 Windows 설정 > 앱 > 설치된 앱의 "Better Remote Commander 에이전트"에서 할 수 있습니다.');
    } else {
      lines.push(`  터미널에서 brc-agent를 바로 쓰려면 PATH에 추가하세요: export PATH="${installDir}:$PATH"`);
    }
    return { installDir, version, serviceRegistered, lines };
  } finally {
    await prepared?.cleanup();
  }
}

async function sha256File(file: string): Promise<string> {
  const hash = createHash('sha256');
  await new Promise<void>((resolve, reject) => {
    const stream = createReadStream(file);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve());
  });
  return hash.digest('hex');
}

function parseChecksumText(text: string, assetName: string): string | undefined {
  for (const line of text.split(/\r?\n/)) {
    const matched = /^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$/.exec(line.trim());
    if (matched && path.basename(matched[2]) === assetName) return matched[1].toLowerCase();
  }
  return undefined;
}

/** 로컬 아카이브의 SHA-256을 확인한다. --sha256, <파일>.sha256, 같은 폴더의 SHA256SUMS.txt 순서로 확인하고, 없으면 건너뛴다. */
async function verifyLocalChecksum(archivePath: string, explicit?: string): Promise<void> {
  const resolved = path.resolve(archivePath);
  const info = await stat(resolved).catch(() => null);
  if (!info || !info.isFile()) throw new Error(`압축파일을 찾을 수 없습니다: ${resolved}`);
  const base = path.basename(resolved);
  let expected: string | undefined;
  let source = '';
  if (explicit) {
    if (!/^[0-9a-fA-F]{64}$/.test(explicit.trim())) throw new Error('--sha256 값은 64자리 16진수여야 합니다.');
    expected = explicit.trim().toLowerCase();
    source = '--sha256';
  }
  if (!expected) {
    const sidecar = `${resolved}.sha256`;
    if (existsSync(sidecar)) {
      const text = await readFile(sidecar, 'utf8');
      const parsed = parseChecksumText(text, base) ?? (/^[0-9a-fA-F]{64}\b/.exec(text.trim())?.[0]?.toLowerCase());
      if (!parsed) throw new Error('SHA-256 파일의 형식이 올바르지 않습니다.');
      expected = parsed;
      source = path.basename(sidecar);
    }
  }
  if (!expected) {
    const sumsFile = path.join(path.dirname(resolved), 'SHA256SUMS.txt');
    if (existsSync(sumsFile)) {
      const found = parseChecksumText(await readFile(sumsFile, 'utf8'), base);
      if (found) { expected = found; source = 'SHA256SUMS.txt'; }
    }
  }
  if (!expected) return;
  const actual = await sha256File(resolved);
  if (actual !== expected)
    throw new Error(`압축파일의 SHA-256이 일치하지 않습니다(${source}). 파일이 손상되었거나 다른 파일입니다. 기존 설치본은 변경하지 않았습니다.`);
}

async function downloadLatestRelease(repo: string, tempDir: string, log: LifecycleLog): Promise<{ archivePath: string; assetName: string }> {
  const osLabel = process.platform === 'win32' ? 'Windows' : process.platform === 'linux' ? 'Linux' : process.platform === 'darwin' ? 'macOS' : undefined;
  if (!osLabel) throw new Error(`이 운영체제(${process.platform})용 자동 업데이트는 지원하지 않습니다. --from-archive <경로>를 사용하세요.`);
  const archLabel = process.arch === 'x64' ? 'x64' : process.arch === 'arm64' ? 'arm64' : undefined;
  if (!archLabel) throw new Error(`이 프로세서(${process.arch})용 자동 업데이트는 지원하지 않습니다. --from-archive <경로>를 사용하세요.`);
  const assetName = `brc-agent-${osLabel}-${archLabel}.tar.gz`;
  const baseUrl = `https://github.com/${repo}/releases/latest/download`;
  const archivePath = path.join(tempDir, assetName);
  log(`최신 릴리스 내려받는 중: ${repo} (${assetName})`);
  let response: Response;
  try {
    response = await fetch(`${baseUrl}/${assetName}`, { redirect: 'follow', headers: { 'user-agent': 'brc-agent-updater' }, signal: AbortSignal.timeout(180000) });
  } catch {
    throw new Error('업데이트 서버에 연결하지 못했습니다. 인터넷 연결을 확인한 뒤 다시 시도하세요. 기존 설치본은 변경하지 않았습니다.');
  }
  if (response.status === 404)
    throw new Error('아직 공개 릴리스가 게시되지 않았습니다. GitHub Actions에서 받은 압축파일을 --from-archive <경로>로 지정해 업데이트하세요. 기존 설치본은 변경하지 않았습니다.');
  if (!response.ok) throw new Error(`업데이트 파일을 내려받지 못했습니다(HTTP ${response.status}). 기존 설치본은 변경하지 않았습니다.`);
  await writeFile(archivePath, Buffer.from(await response.arrayBuffer()));
  try {
    const sumsResponse = await fetch(`${baseUrl}/SHA256SUMS.txt`, { redirect: 'follow', headers: { 'user-agent': 'brc-agent-updater' }, signal: AbortSignal.timeout(30000) });
    if (sumsResponse.ok) {
      const expected = parseChecksumText(await sumsResponse.text(), assetName);
      if (expected) {
        const actual = await sha256File(archivePath);
        if (actual !== expected) throw new Error('내려받은 압축파일의 SHA-256이 일치하지 않습니다. 기존 설치본은 변경하지 않았습니다.');
      }
    }
  } catch (error) {
    if (error instanceof Error && error.message.includes('SHA-256')) throw error;
    /* SHA256SUMS.txt가 없으면 해시 검증만 건너뛴다. */
  }
  return { archivePath, assetName };
}

export async function updateAgent(options: UpdateAgentOptions = {}): Promise<UpdateResult> {
  const log = options.log ?? (() => {});
  const installDir = path.resolve(options.installDir ?? defaultInstallDir()).replace(/[\\/]+$/, '');
  let currentInfo: PackageInfo;
  try {
    currentInfo = await readPackageInfo(installDir);
  } catch {
    throw new Error(`BRC 에이전트가 설치되어 있지 않습니다(${installDir}). 먼저 설치하세요.`);
  }
  const fromVersion = currentInfo.version;
  let prepared: PreparedPackage | undefined;
  let downloadTemp: string | undefined;
  try {
    if (options.fromArchive) {
      await verifyLocalChecksum(options.fromArchive, options.sha256);
      prepared = await prepareFromArchive(options.fromArchive);
    } else {
      const repo = (options.repo ?? process.env.BRC_UPDATE_REPO ?? DEFAULT_UPDATE_REPO).replace(/^\/+|\/+$/g, '');
      downloadTemp = await mkdtemp(path.join(os.tmpdir(), 'brc-agent-update-'));
      const downloaded = await downloadLatestRelease(repo, downloadTemp, log);
      prepared = await prepareFromArchive(downloaded.archivePath);
      if (prepared.info.version === fromVersion) {
        return { installDir, changed: false, fromVersion, toVersion: fromVersion, serviceRestarted: false, lines: [`이미 최신 버전(v${fromVersion})입니다.`] };
      }
    }
    const toVersion = prepared.info.version;
    const serviceWasRegistered = serviceStatus().registered;
    const agentWasRunning = runningAgentPids({ installDir, excludePid: process.pid }).length > 0;
    stopAgentProcess({ installDir, excludePid: process.pid });
    stopTray(installDir);
    log(`v${fromVersion} → v${toVersion} 교체 중...`);
    let deploy: Awaited<ReturnType<typeof deployPreparedDirectory>>;
    try {
      deploy = await deployPreparedDirectory(prepared.root, installDir, toVersion);
    } catch (error) {
      startTray(installDir);
      // 교체 실패로 되돌린 이전 버전이 오프라인으로 남지 않게 다시 실행한다.
      if (agentWasRunning || serviceWasRegistered) {
        const recovered = await ensureInstalledAgentRunning(installDir);
        if (!recovered) {
          const message = error instanceof Error ? error.message : String(error);
          throw new Error(`${message}\n  이전 버전의 에이전트를 다시 시작하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 실행하세요.`);
        }
      }
      throw error;
    }
    let serviceNote: string;
    let serviceRestarted = false;
    let agentNote: string | undefined;
    try {
      if (process.platform === 'win32') registerWindowsIntegration(installDir, toVersion);
      if (serviceWasRegistered) {
        const result = runInstalledCommand(installDir, ['--install-service']);
        if (result.code === 0) {
          serviceRestarted = true;
          const running = await ensureInstalledAgentRunning(installDir);
          serviceNote = running
            ? '자동 시작: 다시 시작됨'
            : '자동 시작: 등록했지만 에이전트가 실행 중인지 확인하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 실행하세요.';
        } else {
          const reason = serviceFailureReason(result.output);
          // 서비스 재등록이 실패해도 에이전트를 직접 실행해 PC가 오프라인으로 남지 않게 한다.
          const recovered = await ensureInstalledAgentRunning(installDir);
          serviceNote = recovered
            ? `자동 시작: 다시 시작하지 못했습니다. ${reason} 에이전트는 지금 바로 실행 중이지만 다음 로그인 때 자동으로 시작되지 않을 수 있습니다.`
            : `자동 시작: 다시 시작하지 못했습니다. ${reason} 에이전트도 다시 시작하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 다시 실행하세요.`;
        }
      } else {
        serviceNote = '자동 시작: 등록되어 있지 않아 그대로 둠';
        if (agentWasRunning) {
          const recovered = await ensureInstalledAgentRunning(installDir);
          agentNote = recovered
            ? '  실행 중이던 에이전트를 다시 시작했습니다.'
            : '  실행 중이던 에이전트를 다시 시작하지 못했습니다. 설치 폴더의 update.cmd 또는 "brc-agent --restart"를 실행하세요.';
        }
      }
    } catch (error) {
      await deploy.rollback();
      startTray(installDir);
      if (agentWasRunning || serviceWasRegistered) await ensureInstalledAgentRunning(installDir);
      throw error;
    }
    await deploy.commit();
    startTray(installDir);
    const lines = [
      fromVersion === toVersion
        ? `BRC 에이전트 v${toVersion}을(를) 다시 설치했습니다.`
        : `BRC 에이전트를 v${fromVersion}에서 v${toVersion}(으)로 업데이트했습니다.`,
      `  설치 위치: ${installDir}`,
      `  ${serviceNote}`,
      ...(agentNote ? [agentNote] : []),
      `  연결 정보와 설정(${homeDir()})은 그대로 유지했습니다.`,
    ];
    return { installDir, changed: true, fromVersion, toVersion, serviceRestarted, lines };
  } finally {
    await prepared?.cleanup();
    if (downloadTemp) await rm(downloadTemp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
  }
}

export async function uninstallAgent(options: UninstallAgentOptions = {}): Promise<UninstallResult> {
  const installDir = path.resolve(options.installDir ?? defaultInstallDir()).replace(/[\\/]+$/, '');
  const io = options.io;
  const installed = existsSync(path.join(installDir, 'brc-package.json')) || existsSync(path.join(installDir, 'dist', 'cli.js'));
  const home = homeDir();
  const homeExists = existsSync(home);
  if (!installed && !homeExists) return { installDir, purged: false, lines: ['BRC 에이전트가 설치되어 있지 않습니다.'] };

  let purge = !!options.purge;
  const interactive = !!io && !options.yes;
  if (interactive && io) {
    const confirm = await io.ask('이 컴퓨터에서 BRC 에이전트를 삭제할까요? [y/N]: ');
    if (confirm === null || !/^(?:y|yes)$/i.test(confirm.trim())) throw new Error('삭제를 취소했습니다.');
    if (!purge) {
      const answer = await io.ask(`연결 정보와 설정(${home})도 함께 삭제할까요? [y/N]: `);
      if (answer === null) throw new Error('삭제를 취소했습니다.');
      if (/^(?:y|yes)$/i.test(answer.trim())) purge = true;
    }
  } else if (!options.yes) {
    throw new Error('삭제하려면 --yes를 함께 지정하세요. (설정까지 지우려면 --purge, 릴레이 해제가 안 될 때는 --force)');
  }

  const lines: string[] = [];
  if (installed && (loadCredentials() || hasPendingRemoval())) {
    try {
      const result = await synchronizeSavedRemoval(true);
      if (result === 'complete' || result === 'forced') lines.push('  릴레이 등록을 해제했습니다.');
      else lines.push('  해제할 릴레이 등록이 없습니다.');
    } catch {
      let proceed = !!options.force;
      if (!proceed && interactive && io) {
        const answer = await io.ask('릴레이 등록 해제에 실패했습니다(오프라인 또는 릴레이 응답 없음). 이 컴퓨터에서만 삭제할까요? [y/N]: ');
        if (answer === null) throw new Error('삭제를 취소했습니다.');
        proceed = /^(?:y|yes)$/i.test(answer.trim());
      }
      if (!proceed) throw new Error('릴레이 등록 해제에 실패했습니다. 인터넷 연결 후 다시 시도하거나, 오프라인 상태에서도 이 컴퓨터에서 삭제하려면 --force를 추가하세요.');
      lines.push('  릴레이 등록은 해제하지 못했습니다(오프라인). 나중에 릴레이 관리 화면에서 이 기기를 삭제하세요.');
    }
  }

  if (installed) {
    stopTray(installDir);
    const stopped = stopAgentProcess({ installDir, excludePid: process.pid });
    if (stopped.length) lines.push('  실행 중인 BRC 에이전트를 종료했습니다.');
    try {
      const serviceResult = removeLoginService();
      if (serviceResult.includes('제거했습니다')) lines.push(`  ${serviceResult}`);
    } catch (error) {
      lines.push(`  자동 시작 제거: ${error instanceof Error ? error.message : String(error)}`);
    }
    removeWindowsIntegration(installDir);
  }

  let purged = false;
  if (purge && existsSync(home)) {
    await rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    purged = true;
    lines.push(`  연결 정보와 설정(${home})을 삭제했습니다.`);
  }

  if (installed) {
    const backup = path.join(path.dirname(installDir), '.brc-agent.backup');
    if (existsSync(backup) && !runningInside(backup)) await rm(backup, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    if (process.platform === 'win32' && runningInside(installDir)) {
      scheduleWindowsDelayedDelete(installDir);
      lines.push('  설치 폴더는 진행 중인 작업이 끝나면 자동으로 삭제됩니다.');
    } else {
      await rm(installDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      lines.push(`  설치 폴더를 삭제했습니다: ${installDir}`);
    }
  }

  if (!purged && existsSync(home)) lines.push(`  연결 정보와 설정은 ${home}에 남아 있습니다. 함께 지우려면 --purge를 붙이세요.`);

  const header = installed ? 'BRC 에이전트를 삭제했습니다.' : purged ? 'BRC 에이전트 설정을 삭제했습니다.' : 'BRC 에이전트가 설치되어 있지 않습니다.';
  return { installDir, purged, lines: [header, ...lines] };
}

function runServiceCommand(command: { command: string; args: string[] }, optional: boolean): void {
  try {
    execFileSync(command.command, command.args, { stdio: 'ignore', timeout: 60000, windowsHide: true });
  } catch (error) {
    if (!optional) throw error;
  }
}

async function waitForRunningAgent(installDir: string, excludePid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (runningAgentPids({ installDir, excludePid }).length > 0) return true;
    await sleep(250);
  }
  return runningAgentPids({ installDir, excludePid }).length > 0;
}

/** 실행 중인 에이전트를 종료한다(자동 시작 설정과 연결 정보는 유지). */
export async function stopAgent(options: StopAgentOptions = {}): Promise<StopAgentResult> {
  const installDir = path.resolve(options.installDir ?? defaultInstallDir()).replace(/[\\/]+$/, '');
  const stopped = stopAgentProcess({ installDir, excludePid: process.pid });
  const lines = [stopped.length ? 'BRC 에이전트를 종료했습니다.' : '실행 중인 BRC 에이전트가 없습니다.'];
  return { installDir, stopped, lines };
}

/** 에이전트를 안전하게 중지한 뒤 서비스(작업 스케줄러·systemd·launchd) 또는 새 프로세스로 다시 시작하고 실행을 확인한다. */
export async function restartAgent(options: RestartAgentOptions = {}): Promise<RestartResult> {
  const log = options.log ?? (() => {});
  const installDir = path.resolve(options.installDir ?? defaultInstallDir()).replace(/[\\/]+$/, '');
  const cli = path.join(installDir, 'dist', 'cli.js');
  if (!existsSync(path.join(installDir, 'brc-package.json')) && !existsSync(cli))
    throw new Error(`BRC 에이전트가 설치되어 있지 않습니다(${installDir}). 먼저 설치하세요.`);
  if (!existsSync(cli)) throw new Error('BRC 에이전트 실행 파일을 찾지 못했습니다. 다시 설치하세요.');
  const service = serviceStatus();
  const mode: RestartMode = service.registered && service.kind !== 'none' ? service.kind : 'process';
  const plan = buildRestartPlan(process.platform, mode, {
    cliPath: cli, nodePath: runtimeBinary(installDir), installDir,
    uid: typeof process.getuid === 'function' ? process.getuid() : undefined,
  });
  if (plan.spawn && !loadCredentials()) throw new Error('저장된 연결 정보가 없습니다. 먼저 설치하거나 연결을 설정하세요.');
  log('BRC 에이전트를 다시 시작하는 중...');
  for (const command of plan.stop) runServiceCommand(command, command.optional === true);
  stopAgentProcess({ installDir, excludePid: process.pid });
  if (plan.spawn) {
    try {
      const child = spawn(plan.spawn.command, plan.spawn.args, { detached: true, stdio: 'ignore', windowsHide: true, cwd: installDir });
      child.unref();
      if (!child.pid) throw new Error('process did not start');
    } catch (error) {
      throw new Error(`BRC 에이전트를 시작하지 못했습니다. (${error instanceof Error ? error.message : String(error)})`);
    }
  } else {
    for (const command of plan.start) {
      try {
        execFileSync(command.command, command.args, { stdio: 'ignore', timeout: 60000, windowsHide: true });
      } catch (error) {
        throw new Error(`BRC 에이전트를 다시 시작하지 못했습니다. (${diagnosticDetail({ error: error instanceof Error ? error : new Error(String(error)) })})`);
      }
    }
  }
  if (!(await waitForRunningAgent(installDir, process.pid, plan.verifyTimeoutMs)))
    throw new Error('BRC 에이전트를 다시 시작했지만 실행 상태를 확인하지 못했습니다. 잠시 후 --status로 확인하세요.');
  return { installDir, restarted: true, lines: ['BRC 에이전트를 다시 시작했습니다.'] };
}

async function readRunningVersion(): Promise<string | undefined> {
  try {
    const pkg = JSON.parse(await readFile(path.join(currentPackageRoot(), 'package.json'), 'utf8')) as { version?: unknown };
    return typeof pkg.version === 'string' ? pkg.version : undefined;
  } catch {
    return undefined;
  }
}

/** 일반 사용자가 읽을 수 있는 간결한 한국어 상태 요약. 토큰 값은 절대 포함하지 않는다. */
export async function getAgentStatus(): Promise<string> {
  const installDir = defaultInstallDir();
  let installedVersion: string | undefined;
  try { installedVersion = (await readPackageInfo(installDir)).version; } catch { installedVersion = undefined; }
  const lines = ['BRC 에이전트 상태'];
  lines.push(`  설치: ${installedVersion ? `설치됨 · v${installedVersion}` : '설치되지 않음'}`);
  lines.push(`  설치 위치: ${installDir}`);
  const credentials = loadCredentials();
  if (credentials) {
    lines.push(`  릴레이: ${credentials.relayUrl}`);
    lines.push(`  기기: ${credentials.name} (${credentials.deviceId})`);
  } else if (hasPendingRemoval()) {
    lines.push('  릴레이: 등록 해제 처리 중 (에이전트를 실행하면 자동으로 마무리됩니다)');
  } else {
    lines.push('  릴레이: 등록 안 됨');
  }
  const service = serviceStatus();
  lines.push(`  자동 시작: ${service.registered ? `등록됨 (${service.description})` : '등록 안 됨'}`);
  lines.push(`  설정 폴더: ${homeDir()}`);
  const runningVersion = await readRunningVersion();
  if (runningVersion && installedVersion && runningVersion !== installedVersion)
    lines.push(`  참고: 지금 실행한 파일은 v${runningVersion}이며 설치된 버전(v${installedVersion})과 다릅니다.`);
  return lines.join('\n');
}

/** cli.ts에서 --install / --update / --uninstall / --status 명령을 처리한다. */
export async function runLifecycleCli(argv: string[]): Promise<number> {
  const hasFlag = (name: string): boolean => argv.includes(`--${name}`);
  const option = (name: string): string | undefined => {
    const index = argv.indexOf(`--${name}`);
    if (index < 0) {
      const prefix = `--${name}=`;
      const inline = argv.find((arg) => arg.startsWith(prefix));
      return inline ? inline.slice(prefix.length) : undefined;
    }
    const next = argv[index + 1];
    return next !== undefined && !next.startsWith('--') ? next : undefined;
  };
  const interactive = !hasFlag('non-interactive') && !!process.stdin.isTTY && !!process.stdout.isTTY;
  const prompts = interactive ? createTerminalPrompts(process.stdin, process.stdout) : undefined;
  const io: LifecycleIO | undefined = prompts
    ? { ask: (prompt) => prompts.ask(prompt), write: (line) => prompts.write(line) }
    : undefined;
  const trayResultFile = process.env.BRC_TRAY_RESULT_FILE;
  const writeTrayResult = (text: string): void => {
    if (!trayResultFile) return;
    try { writeFileSync(trayResultFile, `${text}\n`, 'utf8'); } catch { /* 트레이 결과 표시는 최선 노력 */ }
  };
  try {
    if (hasFlag('status')) {
      console.log(await getAgentStatus());
      return 0;
    }
    if (hasFlag('install')) {
      const result = await installAgent({
        archive: option('archive'),
        installDir: option('install-dir'),
        relay: option('relay'),
        name: option('name'),
        noBrowser: hasFlag('no-browser'),
        nonInteractive: !interactive,
        yes: hasFlag('yes'),
        service: !hasFlag('no-service'),
        io,
        log: (line) => console.log(line),
      });
      for (const line of result.lines) console.log(line);
      return 0;
    }
    if (hasFlag('restart')) {
      const result = await restartAgent({ installDir: option('install-dir'), log: (line) => console.log(line) });
      for (const line of result.lines) console.log(line);
      return 0;
    }
    if (hasFlag('stop')) {
      const result = await stopAgent({ installDir: option('install-dir'), log: (line) => console.log(line) });
      for (const line of result.lines) console.log(line);
      return 0;
    }
    if (hasFlag('update')) {
      const result = await updateAgent({
        fromArchive: option('from-archive'),
        sha256: option('sha256'),
        installDir: option('install-dir'),
        repo: option('repo'),
        log: (line) => console.log(line),
      });
      for (const line of result.lines) console.log(line);
      writeTrayResult(result.lines.join('\n'));
      return 0;
    }
    if (hasFlag('uninstall')) {
      const result = await uninstallAgent({
        installDir: option('install-dir'),
        purge: hasFlag('purge'),
        yes: hasFlag('yes'),
        force: hasFlag('force'),
        io,
        log: (line) => console.log(line),
      });
      for (const line of result.lines) console.log(line);
      return 0;
    }
    return 2;
  } catch (error) {
    const message = `오류: ${error instanceof Error ? error.message : String(error)}`;
    console.error(message);
    writeTrayResult(message);
    return 1;
  } finally {
    prompts?.close();
  }
}

