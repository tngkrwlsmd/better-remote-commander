// --restart 명령의 플랫폼별 명령 구성과 CLI 연결 검사. 실제 종료·시작은 lifecycle.test.mjs에서 확인한다.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const cli = path.join(repoRoot, 'packages', 'agent', 'dist', 'cli.js');
const { buildRestartPlan } = await import('../dist/service.js');

const context = {
  cliPath: '/opt/brc-agent/dist/cli.js',
  nodePath: '/opt/brc-agent/runtime/node',
  installDir: '/opt/brc-agent',
  uid: 501,
};

test('Windows 작업 스케줄러는 brc-agent 작업을 끝내고 다시 실행한다', () => {
  const plan = buildRestartPlan('win32', 'win-task', context);
  assert.equal(plan.mode, 'win-task');
  assert.equal(plan.spawn, undefined);
  assert.deepEqual(plan.stop[0], { command: 'schtasks', args: ['/End', '/TN', 'brc-agent'], optional: true });
  assert.deepEqual(plan.start[0], { command: 'schtasks', args: ['/Run', '/TN', 'brc-agent'] });
  assert.ok(!plan.stop[0].args.includes('/IM'));
});

test('Linux systemd 사용자 서비스는 중지한 뒤 재시작한다', () => {
  const plan = buildRestartPlan('linux', 'systemd', context);
  assert.equal(plan.mode, 'systemd');
  assert.deepEqual(plan.stop[0], { command: 'systemctl', args: ['--user', 'stop', 'brc-agent.service'], optional: true });
  assert.deepEqual(plan.start[0], { command: 'systemctl', args: ['--user', 'restart', 'brc-agent.service'] });
});

test('macOS launchd는 gui 세션의 LaunchAgent를 다시 시작한다', () => {
  const plan = buildRestartPlan('darwin', 'launchd', context);
  assert.equal(plan.mode, 'launchd');
  assert.equal(plan.spawn, undefined);
  assert.deepEqual(plan.start[0], { command: 'launchctl', args: ['kickstart', '-k', 'gui/501/dev.brc.brc-agent'] });
});

test('서비스가 없는 환경은 현재 런타임으로 새 에이전트 프로세스를 시작한다', () => {
  for (const platform of ['win32', 'linux', 'darwin']) {
    const plan = buildRestartPlan(platform, 'process', context);
    assert.equal(plan.mode, 'process');
    assert.equal(plan.stop.length, 0);
    assert.equal(plan.start.length, 0);
    assert.deepEqual(plan.spawn, {
      command: '/opt/brc-agent/runtime/node',
      args: ['/opt/brc-agent/dist/cli.js', '--no-browser', '--non-interactive'],
    });
    assert.ok(plan.verifyTimeoutMs > 0);
  }
});

test('CLI 도움말에 --restart·--stop이 있고, 설치가 없으면 --restart가 라이프사이클 경로로 안내한다', () => {
  const help = spawnSync(process.execPath, [cli, '--help'], { encoding: 'utf8', timeout: 20000, windowsHide: true });
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /--restart\s+에이전트를 안전하게 다시 시작/);
  assert.match(help.stdout, /--stop\s+에이전트 종료/);

  const scratch = mkdtempSync(path.join(tmpdir(), 'brc-restart-dispatch-'));
  try {
    const env = { ...process.env, BRC_HOME: path.join(scratch, 'home'), BRC_INSTALL_DIR: path.join(scratch, 'missing'), BRC_LOG_LEVEL: 'silent' };
    for (const key of ['BRC_RELAY', 'BRC_TOKEN', 'BRC_DEVICE_ID', 'BRC_NAME', 'BRC_TRAY_RESULT_FILE']) delete env[key];
    const run = spawnSync(process.execPath, [cli, '--restart'], { encoding: 'utf8', env, timeout: 30000, windowsHide: true });
    assert.equal(run.status, 1, run.stdout + run.stderr);
    assert.match(run.stderr, /BRC 에이전트가 설치되어 있지 않습니다/);
    assert.doesNotMatch(run.stdout + run.stderr, /connecting|pairing/i);
  } finally {
    rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('--update가 트레이 결과 파일 경로를 받으면 결과를 기록한다', () => {
  const scratch = mkdtempSync(path.join(tmpdir(), 'brc-restart-tray-result-'));
  try {
    const resultFile = path.join(scratch, 'result.txt');
    const env = {
      ...process.env, BRC_HOME: path.join(scratch, 'home'), BRC_INSTALL_DIR: path.join(scratch, 'missing'),
      BRC_LOG_LEVEL: 'silent', BRC_TRAY_RESULT_FILE: resultFile,
    };
    for (const key of ['BRC_RELAY', 'BRC_TOKEN', 'BRC_DEVICE_ID', 'BRC_NAME']) delete env[key];
    const run = spawnSync(process.execPath, [cli, '--update'], { encoding: 'utf8', env, timeout: 30000, windowsHide: true });
    assert.equal(run.status, 1, run.stdout + run.stderr);
    assert.match(readFileSync(resultFile, 'utf8'), /오류: BRC 에이전트가 설치되어 있지 않습니다/);
  } finally {
    rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
