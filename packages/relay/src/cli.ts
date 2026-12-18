#!/usr/bin/env node
import { randomBytes } from 'node:crypto';
import { applyLegacyEnv } from 'brc-shared';
applyLegacyEnv();
// Keep database files, WAL and any newly generated credentials private.
if (process.platform !== 'win32') process.umask(0o077);
import { buildRelay, loadConfig } from './app.js';
import { installMaintenanceControl } from './maintenance.js';
import { startArcAuth,startArcNavigationBridge } from './features/arc-auth.js';
import { createArcUserSyncOutbox } from './features/arc-user-sync.js';
import { createMuMuNavigator,createBoundMuMuNavigator } from './features/mumu-navigation.js';
import { finishRemovedAccounts } from './features/account-lifecycle.js';
import { dirname,join } from 'node:path';

const cfg = loadConfig();
if (!cfg.adminPassword) { console.error('BRC_ADMIN_PASSWORD is required'); process.exit(2); }
if (!cfg.sessionSecret) {
  cfg.sessionSecret = randomBytes(32).toString('hex');
  console.warn('BRC_SESSION_SECRET not set: using a random secret (browser sessions reset on restart)');
}

const log = (level: string, msg: string) => {
  const line = `[${new Date().toISOString()}] [${level}] ${msg}`;
  (level === 'error' || level === 'warn' ? console.error : console.log)(line);
};

const isolated=process.env.BRC_ARC_ISOLATED==='1';
const legacyPath=process.env.BRC_ARC_AUTH_SOCKET,navPath=process.env.BRC_ARC_NAVIGATION_SOCKET,bindingPath=process.env.BRC_ARC_NAVIGATION_BINDINGS;
if((isolated&&legacyPath)||(!isolated&&navPath)||(Boolean(navPath)!==Boolean(bindingPath)))throw Error('Invalid ARC socket boundary configuration');
const relay = buildRelay(cfg, log);
let arcAuth:ReturnType<typeof startArcAuth>|undefined;
if(isolated&&navPath&&bindingPath){
  try{arcAuth=startArcNavigationBridge(navPath,createBoundMuMuNavigator(relay.hub,relay.store,bindingPath,true),createArcUserSyncOutbox(relay.store.db));arcAuth.on('error',()=>log('error','ARC navigation socket unavailable'));}
  catch{log('error','ARC navigation socket unavailable');}
}else if(legacyPath){
  try{arcAuth=startArcAuth(relay.store.db,legacyPath,new URL(cfg.publicUrl).origin+"/arc/mcp",createMuMuNavigator(relay.hub,relay.store,new URL(cfg.publicUrl).origin+"/arc/mcp",join(dirname(legacyPath),"mumu-navigation.json")),()=>{const id=relay.store.getUserByName(cfg.adminUser)?.id;if(id)finishRemovedAccounts(relay.store.db,id);});arcAuth.on("error",()=>log("error","ARC authorization socket unavailable"));}
  catch{log("error","ARC authorization socket unavailable");}
}
relay.http.listen(cfg.port, cfg.host, () => {
  log('info', `brc-relay ${cfg.relayVersion} listening on ${cfg.host}:${cfg.port}`);
  log('info', `public URL ${cfg.publicUrl}  MCP: ${cfg.publicUrl}/mcp  pair: ${cfg.publicUrl}/device/verify`);
});

if (relay.privateHttp && cfg.privateAdminPort !== undefined) relay.privateHttp.listen(cfg.privateAdminPort,cfg.host,()=>log('info','private operator listener ready'));

const maintenancePath=process.env.BRC_MAINTENANCE_SOCKET;
const stopControl=process.platform!=='win32'&&maintenancePath?installMaintenanceControl(relay,log,maintenancePath):()=>{};
let stopping=false;
const stop = async () => {
  if(stopping)return;
  stopping=true;log('info','shutting down: draining requests');
  const deadline=setTimeout(()=>{log('error','shutdown deadline exceeded');process.exit(1);},8500);
  try{stopControl();if(arcAuth){const server=arcAuth;await new Promise<void>(resolve=>{server.close(()=>resolve());server.closeAllConnections();});}await relay.close();clearTimeout(deadline);log('info','shutdown complete');process.exit(0);}
  catch{clearTimeout(deadline);log('error','shutdown failed');process.exit(1);}
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
