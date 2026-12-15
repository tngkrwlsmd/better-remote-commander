#!/usr/bin/env node
/**
 * BRC agent CLI.
 *   brc-agent --relay https://rdp.example.com [--name "My PC"] [--no-browser] [--debug]
 *   brc-agent                          interactive: first run asks for the relay URL; a saved connection auto-connects after 4 s (Enter = now, M = settings)
 *   brc-agent --setup                  open the connection settings menu
 *   brc-agent --forget-relay | --logout   forget the saved relay URL and local pairing, then exit
 *   brc-agent --non-interactive        never prompt or wait (used by the background service)
 *   brc-agent --compact | --verbose    console style (default: compact on a terminal)
 *   brc-agent --relay <url> --token <t> --device-id <id>   (dev: skip pairing, pre-issued token)
 *   brc-agent --install-service | --uninstall-service       run as a background service (saved credentials)
 *   brc-agent --no-plugins             run without plugin set-up (no default plugin installs this run)
 *
 * Plugins (each prints a result and exits):
 *   brc-agent --list-plugins
 *   brc-agent --add-plugin <id>        re-add a default plugin (playwright, computer-use, ast-grep, rtk, serena, markitdown)
 *   brc-agent --add-plugin <id> --npm <pkg>@<ver> | --pypi <pkg>==<ver> | --command "<cmd> <args...>" | --url <https url>
 *                                      [--env KEY=VALUE ...] [--name "<display name>"]
 *   brc-agent --remove-plugin <id>
 *   brc-agent --enable-plugin <id> | --disable-plugin <id>
 *   brc-agent --update-plugins         latest versions for the default plugins, then reinstall them
 * Env: BRC_RELAY, BRC_NAME, BRC_TOKEN, BRC_DEVICE_ID, BRC_HOME, BRC_DEBUG, BRC_PLUGINS=none (same as --no-plugins)
 */
import os from 'node:os';
import { applyLegacyEnv, type PrivacyStatus } from 'brc-shared';
import { LocalPrivacyModel, MODEL_VERSION } from './runtime/privacy-model.js';
import { reviewModel, waitForModelReview } from './runtime/model-review.js';
import { loadModelChoice, saveModelChoice, type ModelChoice } from './runtime/privacy-preference.js';
import { homeDir } from './transport/pairing.js';
applyLegacyEnv();
import { WsClient } from './transport/ws-client.js';
import { PrivacyLock, loadReviewedCopy } from './runtime/privacy-lock.js';
import { ApprovedCommand, type LocalApproval } from './runtime/approved-command.js';
import { detectLocalPrivilege } from './runtime/local-privilege.js';
import { ProtectedMaintenance } from './runtime/protected-maintenance.js';
import { pairDevice, loadCredentials, type DeviceCredentials } from './transport/pairing.js';
import { synchronizeSavedRemoval,hasPendingRemoval } from './transport/unregister.js';
import { callTool, listTools } from './dispatcher.js';
import { closeCommandSessions } from './tools/command-session.js';
import { VERSION as CORE_VERSION } from './core/version.js';
import { setCurrentClient } from './context.js';
import { activity } from './runtime/activity.js';
import { listenForTerminalShortcuts } from './terminal-shortcuts.js';
import { createTerminalPrompts, resolveStartupConnection, shouldPromptForConnection, type ConnectionOptions } from './terminal-setup.js';
import { consoleBanner, controlHint, connectionPanel, recentActivity, type AgentTerminal } from './terminal-ui.js';

const AGENT_VERSION = '2.0.18';

function arg(name: string, env?: string, def?: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  if (i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--')) return process.argv[i + 1];
  return (env && process.env[env]) || def;
}
const flag = (name: string) => process.argv.includes(`--${name}`);

// A version query must never pair or open a second device connection.
if (process.argv.length===3 && (flag('version')||process.argv[2]==='-v')) {
  console.log('brc-agent '+AGENT_VERSION+' (core '+CORE_VERSION+')'); process.exit(0);
}

const debug = flag('debug') || process.env.BRC_DEBUG === '1';
if (debug) process.env.BRC_DEBUG = '1';
if (flag('verbose') || debug) activity.setConsoleMode('verbose');
else if (flag('compact')) activity.setConsoleMode('compact');
const log = (level: 'info' | 'warn' | 'error' | 'debug', msg: string) => activity.log(level, msg);

if (flag('help')) {
  console.log([
    'brc-agent [options]',
    '  --version             print version and exit without connecting',
    '  (no options)           first run asks for the relay URL; a saved connection auto-connects after 4 s (Enter = now, M = settings)',
    '  --relay <base-url>     scripted pairing (no menu); --name <name>, --no-browser',
    '  --token <t> --device-id <id>   skip pairing with a pre-issued token (needs --relay)',
    '  --setup                open the connection settings menu',
    '  --forget-relay|--logout   forget the saved relay URL and local pairing, then exit',
    '  --non-interactive      never prompt or wait; use saved credentials or --relay',
    '  --allow-dir <path>     restrict tools to a directory (repeatable)',
    '  --privacy-lock        block all remote host access; restart locally to change',
    '  --privacy-share <file> with --privacy-lock or --privacy-maintenance, share a reviewed UTF-8 copy (64 KiB)',
    '  --privacy-maintenance <file>  protect personal content; metadata scans and approved tasks',
    '  --privacy-model <large|off>  local model for protected mode; downloads and verifies pinned weights',
    '  --review-model         review a pending web request in the local service account (60 seconds)',
    '  --approve-commands   require local approval for each new command in protected maintenance',
    '  --compact | --verbose | --debug   console detail',
    '  --install-service [--service-log] | --uninstall-service   run in the background (--service-log keeps an agent.log)',
    '  --list-plugins | --add-plugin <id> | --remove-plugin <id> | --enable-plugin <id> | --disable-plugin <id> | --update-plugins | --no-plugins',
    'While running in a terminal: M settings, S status, L recent activity, V compact/verbose, ? help, Ctrl+C stop.',
    'Diagnostics are live-only: no tool history or activity log is written to disk.',
  ].join('\n'));
  process.exit(0);
}

function modelNotice(choice: ModelChoice) {
  return choice === 'large'
    ? 'Newmean Large 모델을 내려받아 검증하고 개인정보 자동 가림을 켭니다.'
    : '개인정보 자동 가림을 끕니다. 파일 접근 제한은 유지됩니다.';
}
if (flag('review-model')) {
  if (!process.stdin.isTTY || !process.stdout.isTTY || flag('non-interactive')) {
    console.error('기기에서 직접 터미널을 열어 승인하세요.');
    process.exit(2);
  }
  try {
    const accepted = await reviewModel(homeDir(), async (choice, until) => {
      const { randomBytes } = await import('node:crypto');
      const challenge = randomBytes(5).toString('hex');
      const timeout = AbortSignal.timeout(Math.max(1, until - Date.now()));
      const terminal = createTerminalPrompts(process.stdin, process.stdout, timeout);
      try {
        terminal.write(modelNotice(choice));
        const answer = await terminal.ask('직접 요청한 변경이면 ' + challenge + ' 입력, 거절하려면 Enter를 누르세요. ');
        return answer === challenge && !timeout.aborted;
      } finally { terminal.close(); }
    });
    console.log(accepted ? '승인을 전달했습니다. 관리 화면에서 적용 결과를 확인하세요.' : '승인하지 않았거나 대기 중인 요청이 없습니다.');
    process.exit(accepted ? 0 : 1);
  } catch {
    console.error('요청을 확인할 수 없습니다. 실행 계정과 요청 만료 여부를 확인하세요.');
    process.exit(1);
  }
}

if (flag('logout') || flag('forget-relay')) {
  try {
    const result=await synchronizeSavedRemoval(true);
    console.log(result==='none'?'No saved relay or pairing.':'Registration removed from relay and local storage. Projects and settings were not changed.');
    if (process.env.BRC_RELAY || process.env.BRC_TOKEN) console.log('BRC_RELAY/BRC_TOKEN environment values are unchanged.');
    process.exit(0);
  } catch {
    console.error('Registration removal not completed. Pending work is preserved; retry --logout after connectivity returns.');
    process.exit(1);
  }
}
// A protected agent must not inherit ambient administrative privilege.
if ((flag('privacy-lock')||flag('privacy-maintenance'))&&!flag('uninstall-service')) {
  const privilege=detectLocalPrivilege();
  if(privilege!=='standard'){
    console.error('Protected mode requires a non-elevated local account. Current privilege: '+privilege+'. No connection was started.');
    process.exit(2);
  }
}
if (process.argv.some((a) => /^--(list-plugins|add-plugin|remove-plugin|enable-plugin|disable-plugin|update-plugins)$/.test(a))) {
  const { runPluginCommand } = await import('./plugins/cli-commands.js');
  const code = await runPluginCommand(process.argv.slice(2), debug);
  if (code !== null) process.exit(code);
}
if (flag('install-service') || flag('uninstall-service')) {
  if (flag('approve-commands')) { console.error('Interactive command approval cannot run as a background service.'); process.exit(2); }
  if (flag('privacy-share')) { console.error('Reviewed copies are foreground-only. Do not persist them in a service.'); process.exit(2); }
  const { installService, uninstallService } = await import('./service.js');
  try {
    if (flag('uninstall-service')) { console.log(uninstallService()); process.exit(0); }
    if (!loadCredentials()) { console.error('Pair first: run the agent once interactively (or with --relay <url>), then --install-service.'); process.exit(2); }
    // Service uses saved credentials; only pass through policy/debug flags.
    const keep = new Set(['--debug', '--allow-dir', '--no-plugins', '--privacy-lock', '--privacy-maintenance', '--privacy-model']);
    const passthrough: string[] = [];
    const argv = process.argv.slice(2);
    for (let i = 0; i < argv.length; i++) {
      if (!keep.has(argv[i])) continue;
      passthrough.push(argv[i]);
      if (['--allow-dir', '--privacy-maintenance', '--privacy-model'].includes(argv[i]) && argv[i + 1]) passthrough.push(argv[++i]);
    }
    console.log(installService(passthrough, flag('service-log')));
  } catch (e) { console.error(`Service setup failed: ${e instanceof Error ? e.message : String(e)}`); process.exit(1); }
  process.exit(0);
}

// --allow-dir <path> (repeatable): restrict tools to these directories (agent-side policy, persisted in config)
const allowDirs = process.argv.flatMap((a, i, all) => (a === '--allow-dir' && all[i + 1] ? [all[i + 1]] : []));
if (allowDirs.length) {
  const { configManager } = await import('./core/config-manager.js');
  await configManager.setValue('allowedDirectories', allowDirs);
  console.log(`allowedDirectories set to: ${allowDirs.join(', ')}`);
}

if (flag('approve-commands') && (!flag('privacy-maintenance') || flag('non-interactive') || !process.stdin.isTTY || !process.stdout.isTTY)) {
  console.error('Command approval requires protected maintenance in a local interactive terminal.'); process.exit(2);
}
if (flag('privacy-share') && (!(flag('privacy-lock') || flag('privacy-maintenance')) || !arg('privacy-share'))) {
  console.error('--privacy-share requires a protected mode and an explicit reviewed file.'); process.exit(2);
}
const protectedMode=flag('privacy-lock')||flag('privacy-maintenance');
const explicitModel=arg('privacy-model');
const modelChoice=explicitModel??(protectedMode?await loadModelChoice(homeDir()).catch(()=> 'large' as const):'off');
if ((flag('privacy-model') && !explicitModel) || !['off','large'].includes(modelChoice) ||
    (modelChoice==='large'&&!protectedMode)) {
  console.error('--privacy-model large requires a protected mode.');process.exit(2);
}
if(explicitModel&&protectedMode) {try{await saveModelChoice(homeDir(),modelChoice as ModelChoice);}catch{console.error('Local model preference could not be saved.');process.exit(2);}}
let localPrivacyModel: LocalPrivacyModel | undefined;
let reviewedCopy: string|undefined;
const privacyStatus: PrivacyStatus = {mode:flag('privacy-maintenance')?'maintenance':flag('privacy-lock')?'locked':'normal',model:modelChoice as PrivacyStatus['model'],state:modelChoice==='large'?'unavailable':'disabled'};
if (modelChoice==='large') {
  try {localPrivacyModel=await LocalPrivacyModel.load(homeDir());privacyStatus.state='ready';console.log('Local privacy model '+MODEL_VERSION+' verified and ready.');}
  catch {console.error('Local privacy model unavailable. Protected text sharing is withheld.');}
}
const sanitize = async (text:string) => {
  if(privacyStatus.model==='off')return text;
  if(!localPrivacyModel)throw Error('Privacy model unavailable');
  return localPrivacyModel.redact(text);
};
let privacyLock: PrivacyLock | undefined;
let protectedMaintenance: ProtectedMaintenance | undefined;
if (flag('privacy-maintenance')) {
  try {
    const file = arg('privacy-maintenance');
    if (!file) throw Error('Missing local configuration');
    protectedMaintenance = await ProtectedMaintenance.load(file);
  } catch { console.error('Invalid local maintenance configuration; no connection was started.'); process.exit(2); }
}
if (flag('privacy-lock') || protectedMaintenance) {
  try {
    reviewedCopy=arg('privacy-share') ? await loadReviewedCopy(arg('privacy-share')!) : undefined;
    const copy=reviewedCopy!==undefined ? await sanitize(reviewedCopy).catch(()=>undefined) : undefined;
    privacyLock = new PrivacyLock(copy);
  }
  catch { console.error('Could not load reviewed copy; no connection was started.'); process.exit(2); }
  console.log(protectedMaintenance ? 'Protected maintenance: metadata and locally approved fixed tasks only.' : 'Private mode: all host access blocked. Only an explicitly reviewed local copy may be read.');
}

const ambientEnv = (explicitFlag: string) => !(flag('auto-connect') && !flag('non-interactive') && !process.argv.includes(explicitFlag));
const connection: ConnectionOptions = {
  interactive: !!process.stdin.isTTY && !!process.stdout.isTTY,
  setup: flag('setup'), autoConnect: flag('auto-connect'), nonInteractive: flag('non-interactive'),
  // In the interactive --auto-connect flow the saved pairing is authoritative: a stale BRC_RELAY/BRC_TOKEN in the environment
  // must not silently restore a server the user changed or forgot. Explicit --relay/--token/--device-id flags still win.
  relay: arg('relay', ambientEnv('--relay') ? 'BRC_RELAY' : undefined), token: arg('token', ambientEnv('--token') ? 'BRC_TOKEN' : undefined), deviceId: arg('device-id', ambientEnv('--device-id') ? 'BRC_DEVICE_ID' : undefined),
  name: arg('name', 'BRC_NAME', os.hostname())!,
  noBrowser: flag('no-browser'),
};
// Pending local cleanup must finish before any automatic reconnect or re-pair.
if(hasPendingRemoval()){
  try{await synchronizeSavedRemoval();console.log('Pending registration removal completed.');process.exit(0);}
  catch{console.error('Registration removal pending; retry after connectivity returns.');process.exit(1);}
}
const startupAbort = new AbortController();
connection.signal = startupAbort.signal;
const stopStartup = () => startupAbort.abort(new DOMException('Startup cancelled.', 'AbortError'));
process.once('SIGINT', stopStartup);
process.once('SIGTERM', stopStartup);
let prompts: ReturnType<typeof createTerminalPrompts> | undefined;
let creds: DeviceCredentials | null = null;
let startupExitCode = 0;
try {
  await activity.start().catch(() => console.error('Could not remove an old diagnostic file; live logging remains enabled.'));
  // readline is opened only when a menu is actually needed, so it never competes with shortcuts.
  const getPrompts = () => (prompts ??= createTerminalPrompts(process.stdin, process.stdout, startupAbort.signal));
  const lazyPrompts = shouldPromptForConnection(connection) ? {
    ask: (message: string) => getPrompts().ask(message),
    write: (message: string) => getPrompts().write(message),
    get signal() { return prompts?.signal ?? startupAbort.signal; },
  } : undefined;
  creds = await resolveStartupConnection(connection, lazyPrompts);
} catch (error) {
  if (!startupAbort.signal.aborted && !prompts?.signal?.aborted) {
    console.error(`Startup: ${error instanceof Error ? error.message : 'Connection setup failed.'}`);
    startupExitCode = 2;
  }
} finally {
  prompts?.close();
  process.removeListener('SIGINT', stopStartup);
  process.removeListener('SIGTERM', stopStartup);
}
if (!creds) {
  await activity.close();
  process.exit(startupExitCode);
}

const { registerInstaller } = await import('./plugins/installer.js');
if (!privacyLock) registerInstaller();
const pluginsOff = !!privacyLock || flag('no-plugins') || (process.env.BRC_PLUGINS ?? '').toLowerCase() === 'none';
setCurrentClient({ name: 'brc-agent', version: AGENT_VERSION });
const tools = privacyLock ? listTools().filter(tool => tool.name === 'read_files' || (protectedMaintenance && tool.name === 'run_command') || (flag('approve-commands') && tool.name === 'jobs')) : listTools();
const terminalInfo: AgentTerminal = { name: creds.name, relay: creds.relayUrl, deviceId: creds.deviceId, version: AGENT_VERSION, coreVersion: CORE_VERSION, tools: tools.length };
const visualConsole = !!process.stdout.isTTY && !connection.nonInteractive;
console.log(visualConsole ? consoleBanner(terminalInfo) : `brc-agent ${AGENT_VERSION} (core ${CORE_VERSION}) - ${tools.length} tools - "${creds.name}" [${creds.deviceId}] -> ${creds.relayUrl}`);

// Default plugins: set up in the background once the relay connection is up (or after 10 s
// without one), so plugin installs never delay connecting. Later starts only check files on disk.
let pluginSetupStarted = false;
const startPluginSetup = () => {
  if (pluginSetupStarted || pluginsOff) return;
  pluginSetupStarted = true;
  import('./plugins/first-run.js')
    .then(({ ensureDefaultPlugins }) => ensureDefaultPlugins(log))
    .then((r) => { if (r.queued.length) void r.done.then(() => log('info', 'plugins: background set-up finished')); })
    .catch((e) => log('warn', `plugin set-up failed: ${e instanceof Error ? e.message : String(e)}`));
};
if (!pluginsOff) setTimeout(startPluginSetup, 10_000).unref();

// Bounded, unref'd cache maintenance (RAM caches + owned scratch); stopped on shutdown.
void import('./runtime/resource-limits.js').then(({ startResourceMaintenance }) => startResourceMaintenance()).catch(() => {});

const runningAbort = new AbortController();
const foregroundControls = !connection.nonInteractive && (connection.interactive || !!connection.autoConnect);
const settingsHint = controlHint(!!process.stdin.isTTY);
let activeCredentials: DeviceCredentials = creds;
let client: WsClient;
let shortcuts: ReturnType<typeof listenForTerminalShortcuts> | undefined;
let livePrompts: ReturnType<typeof createTerminalPrompts> | undefined;
let settingsOpen = false;
let approvalOpen = false;
let shuttingDown = false;

function armShortcuts(): void {
  shortcuts?.close();
  shortcuts = undefined;
  if (!foregroundControls || shuttingDown || settingsOpen || process.stdin.destroyed || process.stdin.readableEnded) return;
  shortcuts = listenForTerminalShortcuts(process.stdin, (choice) => {
    if (choice === 'settings') void openSettings();
    else if (choice === 'status') console.log(connectionPanel(client.status(), { ...terminalInfo, name: activeCredentials.name, relay: activeCredentials.relayUrl }));
    else if (choice === 'activity') console.log(recentActivity(activity.recent(), 10));
    else if (choice === 'verbose') {
      activity.setConsoleMode(activity.getConsoleMode() === 'compact' ? 'verbose' : 'compact');
      console.log('  Console mode: ' + activity.getConsoleMode());
    } else if (choice === 'help') console.log(settingsHint);
    else if (choice === 'exit') shutdown('Ctrl+C');
  }, { signal: runningAbort.signal, liveCommands: true });
}

const approveLocally: LocalApproval = async (message, challenge, signal) => {
  if (approvalOpen || settingsOpen || shuttingDown || !process.stdin.isTTY || !process.stdout.isTTY || signal.aborted) return false;
  approvalOpen = true;
  shortcuts?.close(); shortcuts = undefined;
  const resumeLogs = activity.pauseConsole();
  const timeout = AbortSignal.timeout(60000);
  const prompt = createTerminalPrompts(process.stdin, process.stdout, AbortSignal.any([signal, runningAbort.signal, timeout]));
  try {
    prompt.write(message);
    const response = await prompt.ask('Approve by typing '+challenge+' (anything else rejects): ');
    return response === challenge && !prompt.signal?.aborted && !signal.aborted;
  } finally { prompt.close(); approvalOpen = false; resumeLogs(); if (!shuttingDown) armShortcuts(); }
};
const approvedCommand = flag('approve-commands') ? new ApprovedCommand(approveLocally, approveLocally, sanitize) : undefined;
const backgroundReview = !!connection.nonInteractive || !process.stdin.isTTY || !process.stdout.isTTY;
const canChangeModel = !!privacyLock && !explicitModel;
privacyStatus.canChange=canChangeModel;
let modelChangeOpen=false;
async function changePrivacyModel(choice:ModelChoice,signal:AbortSignal):Promise<'applied'|'denied'|'failed'> {
  if(!canChangeModel||modelChangeOpen||settingsOpen||shuttingDown||signal.aborted)return 'denied';
  modelChangeOpen=true;
  try {
    const { randomBytes } = await import('node:crypto');
    const cancellation = AbortSignal.any([signal, runningAbort.signal]);
    const allowed = backgroundReview
      ? await waitForModelReview(homeDir(), choice, cancellation)
      : await approveLocally(modelNotice(choice), randomBytes(5).toString('hex'), cancellation);
    if (!allowed || cancellation.aborted) return 'denied';
    const previous = localPrivacyModel;
    const next = choice === 'large' ? (previous ?? await LocalPrivacyModel.load(homeDir())) : undefined;
    try {
      if (cancellation.aborted) return 'denied';
      await saveModelChoice(homeDir(), choice);
      localPrivacyModel = next;
      privacyStatus.model = choice;
      privacyStatus.state = next ? 'ready' : 'disabled';
      privacyLock!.replaceReviewedCopy(undefined);
    } finally {
      if (next && next !== localPrivacyModel) await next.close().catch(() => {});
    }
    if (previous && previous !== next) await previous.close().catch(() => {});
    if (reviewedCopy !== undefined) privacyLock!.replaceReviewedCopy(await sanitize(reviewedCopy).catch(() => undefined));
    return 'applied';
  }catch{return 'failed';}
  finally{modelChangeOpen=false;}
}

function start(c: DeviceCredentials): void {
  activeCredentials = c;
  const next: WsClient = new WsClient({
    relayUrl: c.relayUrl, token: c.deviceToken, deviceId: c.deviceId, name: c.name,
    agentVersion: AGENT_VERSION, coreVersion: CORE_VERSION, tools, callTool, log, privacyLock, protectedMaintenance, approvedCommand, privacyStatus, changePrivacyModel:canChangeModel?changePrivacyModel:undefined,
    onConnected: () => { if (!pluginSetupStarted) setImmediate(startPluginSetup); },
    onUnauthorized: async (code) => {
      if (shuttingDown || client !== next) return true;
      if (c.pairedAt === 'manual') { log('warn','Externally supplied credentials must be removed by their owner.'); return false; }
      try{
        const result=await synchronizeSavedRemoval(false,c,async()=>{next.stop();await closeCommandSessions();});
        if(result==='complete'||result==='forced'||(result==='none'&&code===4410)){shutdown('Registration removed');return true;}
      }catch{
        if(hasPendingRemoval()){shutdown('Registration removal pending; restart to retry');return true;}
      }
      log('warn','Relay rejected the credential. Use explicit setup to re-register; no automatic re-pair.');
      return false;
    },
  });
  client = next;
  client.start();
}

async function openSettings(): Promise<void> {
  if (settingsOpen || shuttingDown || modelChangeOpen) return;
  if (!client.pauseForSettings()) { log('info', 'Tools are still running. Press M again when idle; no work was interrupted.'); return; }
  const paused = client;
  settingsOpen = true;
  shortcuts?.close(); shortcuts = undefined;
  const resumeLogs = activity.pauseConsole();
  let forgotten = false;
  try {
    livePrompts = createTerminalPrompts(process.stdin, process.stdout, runningAbort.signal);
    livePrompts.write('Connection settings: new tool calls are paused; the relay connection stays alive.');
    const next = await resolveStartupConnection(
      { ...connection, setup: true, autoConnect: false, returnToAgent: true, relay: undefined, token: undefined, deviceId: undefined, signal: runningAbort.signal },
      livePrompts,
      {
        // Fall back to the live credentials only until the owner forgets them.
        load: () => loadCredentials() ?? (forgotten ? null : activeCredentials),
        clear: async () => {
          if(activeCredentials.pairedAt==='manual')throw Error('Remove externally supplied credentials at their source.');
          forgotten=true;
          paused.stop();
          await closeCommandSessions();
          const result=await synchronizeSavedRemoval(true,activeCredentials);
          if(result==='none')throw Error('No saved registration to remove');
          return true;
        },
        pair: pairDevice,
      },
    );
    if (shuttingDown) return;
    if (!next && forgotten) { shutdown('Saved connection forgotten'); return; }
    if (next && (forgotten || next.relayUrl !== activeCredentials.relayUrl || next.deviceId !== activeCredentials.deviceId || next.deviceToken !== activeCredentials.deviceToken)) {
      paused.stop();
      await closeCommandSessions();
      if (!shuttingDown) start(next);
    }
  } catch (error) {
    if (!shuttingDown) console.error(`Settings: ${error instanceof Error ? error.message : 'Connection setup failed.'}`);
    if (forgotten && !shuttingDown) shutdown('Saved connection forgotten');
  } finally {
    livePrompts?.close(); livePrompts = undefined;
    paused.resumeAfterSettings();
    settingsOpen = false;
    resumeLogs();
    if (!shuttingDown) { console.log(`Back to live logs. ${settingsHint}`); armShortcuts(); }
  }
}

function shutdown(reason: string): void {
  if (shuttingDown) return;
  shuttingDown = true;
  shortcuts?.close(); shortcuts = undefined;
  console.log(`\n${reason}; stopping agent`);
  runningAbort.abort();
  livePrompts?.close();
  client?.stop();
  import('./runtime/resource-limits.js').then(({ stopResourceMaintenance }) => stopResourceMaintenance()).catch(() => {});
  import('./runtime/worker-coordination.js').then(({ workerCoordinator }) => workerCoordinator.clear()).catch(() => {});
  // Persist debounced background config writes (usage stats) and stop plugin processes, bounded wait.
  const exit = () => process.exit(0);
  const timer = setTimeout(exit, 2500);
  Promise.allSettled([
    import('./core/config-manager.js').then(({ configManager }) => configManager.flush()),
    import('./plugins/host.js').then(({ stopAllPlugins }) => stopAllPlugins()),
    closeCommandSessions(),
    activity.close(),
    localPrivacyModel?.close(),
  ]).finally(() => { clearTimeout(timer); setTimeout(exit, 50); });
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

start(creds);
if (foregroundControls) {
  console.log(settingsHint);
  armShortcuts();
}