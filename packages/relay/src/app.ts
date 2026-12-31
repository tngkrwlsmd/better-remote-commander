import { clientServices,clientServiceAccess,setClientServiceAccess,clientAccessDevices,clientIsSolelyOwned,hasExplicitClientAccess,type ClientService } from './auth/client-service-access.js';
import { connectionAccessKey,CONNECTION_ACCESS_SAVED,CONNECTION_ACCESS_SHARED_MESSAGE,type ConnectionAccessOptions,type ConnectionAccessView } from './pages/connection-access.js';
import { mcpOriginAllowed,rpcError } from 'brc-shared/relay-transport';
import { mcpInputWithinBudget } from './mcp/input-budget.js';
/**
 * BRC relay HTTP server (Express; MCP SDK's auth router is Express-native).
 * Routes:
 *   GET  /                      home / device list (cookie session)
 *   GET  /health
 *   .well-known/*, /authorize, /token, /register, /revoke  (mcpAuthRouter)
 *   GET|POST /auth/login, POST /auth/consent, GET /auth/logout
 *   POST /device/start, POST /device/poll, GET|POST /device/verify, POST /device/approve
 *   ALL  /mcp                   Streamable HTTP (bearer, stateless per request)
 *   WS   /ws                    agent socket (device token)
 *   GET  /admin, /brc/marketplace, POST /brc/plugins/*  (see plugins/admin-routes.ts)
 */
import express, { type Request, type Response, type NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import { createServer, type Server as HttpServer } from 'node:http';
import { trackServerSockets, closeTrackedServer, waitForIdle, type DeploymentCheck } from './lifecycle.js';
import { randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import { existsSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SecurityAlerts } from './auth/alerts.js';
import { DiscordAlerts, discordUrl, groups } from './auth/discord.js';
import { notificationPage, notificationPanel } from './pages/discord.js';
import { SecurityState, RequestBudget, base32, eventFilter } from './auth/security.js';
import { securityPage, securityEventSnapshot, enrollPage, recoveryPage, accessPage } from './pages/security.js';
import { operationRiskPage } from './pages/operation-risk.js';
import { WebSocketServer } from 'ws';
import { mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { DeviceHub } from './device-hub.js';
import { PRIVACY_ACTIONS, parsePrivacyStatus, type PrivacyAction } from 'brc-shared';
import { privacyCards, privacySection, type PrivacyDeviceView } from './pages/privacy.js';
import { DeviceOwnershipError, SqliteStore, verifyPassword, type ConnectionLinkRow, type AuditFilter } from './store/sqlite.js';
import { parseAuthorizeRequest, approveCallback } from './auth/client-recovery.js';
import { RelayOAuthProvider, SCOPES } from './auth/provider.js';
import { Sessions, IDLE_OPTIONS } from './auth/sessions.js';
import { createMcpServer } from './mcp/server.js';
import * as pages from './pages/html.js';
import * as adminPages from './pages/admin.js';
import { grantSection,connectionsPage,managedKeysPage } from './pages/credentials.js';
import { workspace } from './pages/workspace.js';
import { arcInventory, inventoryTable, dashboard, accountTable } from './pages/console.js';
import { registerArcAdminRoutes } from './features/arc-admin.js';
import { registerUnregisterRoutes,pendingRemoval,requestRemoval,cancelBrcRemoval,pruneRemovalReceipts } from './features/device-unregister.js';
import { accountState,accountDevices,changeAccount,finishRemovedAccounts } from './features/account-lifecycle.js';
import { registerArcOwnerRoutes } from './features/arc-owner.js';
import { registerInviteSignup,hasSignupInvite } from './features/invite-signup.js';
import { LoginLimiter } from './auth/rate-limit.js';
import { RegistryClient } from './plugins/registry.js';
import { registerPluginRoutes } from './plugins/admin-routes.js';
import { registerSkillsRoutes } from './features/skills-routes.js';
import { registerUsageRoutes, usageSection } from './features/usage-routes.js';
import { McpTrafficEstimator, mcpEstimatesEnabled } from './features/mcp-estimates.js';
import { ActivityStreams } from './features/activity-stream.js';
import { ACTIVITY_CLIENT_JS } from './features/activity-client.js';
import { UI_CLIENT_JS } from './features/ui-client.js';
import { sessionsPanel } from './pages/sessions.js';

export interface RelayConfig {
  port: number;
  host: string;
  publicUrl: string;
  trustProxy: boolean;
  dbFile: string;
  sessionSecret: string;
  adminUser: string;
  adminPassword: string;
  relayVersion: string;
  privateAdminPort?: number;
  privateAdminOrigin?: string;
}

export function loadConfig(): RelayConfig {
  const env = process.env;
  const port = Number(env.PORT ?? 3000);
  return {
    port,
    host: env.HOST ?? '0.0.0.0',
    publicUrl: (env.PUBLIC_URL ?? `http://localhost:${port}`).replace(/\/$/, ''),
    trustProxy: env.TRUST_PROXY === 'true' || env.TRUST_PROXY === '1',
    dbFile: env.BRC_DB ?? 'data/relay.sqlite',
    sessionSecret: env.BRC_SESSION_SECRET ?? '',
    adminUser: env.BRC_ADMIN_USER ?? 'admin',
    adminPassword: env.BRC_ADMIN_PASSWORD ?? '',
    relayVersion: '2.0.18',
    privateAdminPort: env.BRC_PRIVATE_ADMIN_PORT ? Number(env.BRC_PRIVATE_ADMIN_PORT) : undefined,
    privateAdminOrigin: env.BRC_PRIVATE_ADMIN_ORIGIN,
  };
}

const DEVICE_CODE_TTL_MS = 15 * 60_000;
const DEVICE_POLL_INTERVAL_S = 5;

export interface Relay { http: HttpServer; privateHttp?: HttpServer; hub: DeviceHub; store: SqliteStore; prepareDeploy(): Promise<DeploymentCheck>; resume(): void; close(): Promise<void> }

export function buildRelay(cfg: RelayConfig, log: (level: string, msg: string) => void): Relay {
  const store = new SqliteStore(cfg.dbFile);
  const isolated=process.env.BRC_ARC_ISOLATED==='1';
  if(isolated){
    for(const table of ['arc_reverse_devices','arc_enrollment_codes','arc_account_pending'])if(store.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(table)&&store.db.prepare('SELECT 1 FROM '+table+' LIMIT 1').get()){store.close();throw Error('ARC migration and detachment required');}
    if(store.db.prepare("SELECT 1 FROM tokens WHERE resource LIKE '%/arc/mcp' LIMIT 1").get()||store.db.prepare("SELECT 1 FROM api_keys WHERE service='arc' LIMIT 1").get()){store.close();throw Error('ARC credential detachment required');}
  }
  const activityStreams = new ActivityStreams(store);
  const admin = store.upsertUser(cfg.adminUser, cfg.adminPassword);
  const security = new SecurityState(store.db, cfg.sessionSecret);
  const sessions = new Sessions(cfg.sessionSecret, cfg.publicUrl.startsWith('https://'), userId => security.epoch(userId), store.db);
  const hub = new DeviceHub(cfg.relayVersion, log);
  if (mcpEstimatesEnabled()) hub.onWireTraffic = (owner, direction, bytes) => estimator.trackWireBytes(owner, direction, bytes);
  const registry = RegistryClient.fromEnv();
  const publicUrl = new URL(cfg.publicUrl);
  const privateOrigin = cfg.privateAdminOrigin ? new URL(cfg.privateAdminOrigin).origin : publicUrl.origin;
  if (cfg.privateAdminPort !== undefined && (!Number.isInteger(cfg.privateAdminPort) || cfg.privateAdminPort < 0 || cfg.privateAdminPort > 65535 || !cfg.privateAdminOrigin)) throw new Error('Invalid private admin listener configuration');
  const privateRequests = new WeakSet<object>();
  // Opt-in features, all OFF unless their env var is set to 1.
  const skillsOn = process.env.BRC_SKILLS === '1';
  const estimator = new McpTrafficEstimator(store, log, mcpEstimatesEnabled());

  let draining=false;
  let closing: Promise<void>|undefined;
  const app = express();
  app.set('trust proxy', cfg.trustProxy ? 1 : false);
  app.disable('x-powered-by');
  app.use(cookieParser());
  app.use(express.urlencoded({ extended: false, limit: '64kb' }));
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'unsafe-hashes' 'sha256-xc/2HEKPy9miURRnpN03u1z493VE3n/R1MgyENDWHIQ=' 'sha256-6X4hD1qbc3pSmS2/pIjPooCHx6maKbx4rO2JuN+QonI=' 'sha256-ZiMSn1UeC5NnTljOLiYKGAPGfGzqhXMSHhhkg28QMDM=' 'sha256-Xlho0IxUzZb4hZ7tv810XFSu/944RJtjHj5h/zJafIg=' 'sha256-+TJdgVvkZFvM1XIglH9VMEu1bFutpWHRkrxu/p5WjUY=' 'sha256-ar3Y49v61a51K2CrVZeLB6NCC248mNxYcOJvWAec7Ok=' 'sha256-biFQTroSCI3Z5BmsMGyEE2jFZdwjjG1Oe7JLytgH6jM='; script-src-elem 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'");
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    // Preserve the browser Origin on same-origin form POSTs; never send a cross-origin referrer.
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('Cache-Control', 'no-store');
    if (cfg.publicUrl.startsWith('https://')) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    next();
  });

  if(isolated)app.use((req,res,next)=>/^\/(?:arc(?:\/|$)|admin\/arc(?:\/|$)|\.well-known\/oauth-(?:authorization-server|protected-resource)\/arc(?:\/|$))/i.test(req.path)?res.status(404).json({error:'not_found'}):next());
  app.get('/health', (_req,res)=>res.json({ok:true}));
  app.get('/ready', (_req,res)=>res.status(draining?503:200).json({ready:!draining}));
  app.use((_req,res,next)=>{
    if (!draining) return next();
    res.setHeader('Connection','close');
    res.setHeader('Retry-After','5');
    return res.status(503).json({error:'relay_draining',message:'Request was not dispatched; retry after maintenance'});
  });

  const alerts = new SecurityAlerts(process.env.BRC_SECURITY_ALERT_WEBHOOK, log);
  const discord = new DiscordAlerts(store.db,cfg.sessionSecret,fetch,{publicUrl:cfg.publicUrl,log});
  const notifyDiscord = (kind: string) => { try { discord.notify(kind); } catch { log('warn','external security notification processing failed'); } };
  const currentUser = (req: Request) => { const id = sessions.userId(req); return id && store.getUser(id) ? id : undefined; };
  app.use((req,_res,next)=>{
    const id=currentUser(req);
    if(!id)return next();
    const operator=id===admin.id;
    const user=store.getUser(id)!;
    const path=req.path.replace(/\/+$/,'')||'/';
    const console=operator&&(cfg.privateAdminPort===undefined||privateRequests.has(req))&&
      (/^\/admin(?:\/|$)/i.test(path)||/^\/auth\/clients(?:\/|$)/i.test(path)||(/^\/auth\/security(?:\/|$)/i.test(path)&&!/^\/auth\/security\/(?:sessions|personal)(?:\/|$)/i.test(path)));
    workspace.run({username:user.username,operator,console,path,publicOrigin:publicUrl.origin,privateOrigin,isolated},next);
  });
  const operatorOnly = (req: Request, res: Response, next: NextFunction) => {
    if (cfg.privateAdminPort !== undefined && !privateRequests.has(req)) return res.sendStatus(403);
    if (!['GET','HEAD'].includes(req.method) && (req.get('sec-fetch-site')==='cross-site' || req.get('sec-fetch-site')==='same-site' || (req.get('origin') && req.get('origin')!==(privateRequests.has(req)?privateOrigin:publicUrl.origin)))) return res.sendStatus(403);
    const id=currentUser(req);
    if (!id) return req.originalUrl.startsWith('/api/') ? res.sendStatus(401) : res.redirect('/auth/login?returnTo='+encodeURIComponent(req.originalUrl));
    return id===admin.id ? next() : res.sendStatus(403);
  };
  // The ingress channel is established by the server, not by HTTP headers.
  app.use(['/admin','/auth/clients','/api/activity/security'],operatorOnly);
  app.use('/auth/security',(req,res,next)=>{
    if (/^\/(?:sessions\/?$|personal(?:\/|$))/i.test(req.path)) return next();
    return operatorOnly(req,res,next);
  });

  const event = (kind: string, ip: string, ok: boolean, userId?:string) => {
    try { security.record(kind, ip, ok,userId??null); } catch { log('error', 'security audit write failed'); }
    try { store.recordActivity(admin.id, 'security_event', { ts: Date.now(), event: kind, ip, ok }); if(userId&&userId!==admin.id)store.recordActivity(userId,'security_event',{ts:Date.now(),event:kind,ip,ok}); } catch { log('error', 'security activity write failed'); }
    if (!ok) { log('warn', 'security event: ' + kind); alerts.notify(kind); }
    notifyDiscord(kind);
  };
  const rateEventAt = new Map<string, number>();
  // Every auth failure counts toward external alert thresholds; audit rows stay limited to one per minute.
  const authFailure = (kind: string, throttleKey: string, ip: string) => {
    const now = Date.now();
    if (now - (rateEventAt.get(throttleKey) ?? 0) >= 60_000) {
      rateEventAt.set(throttleKey, now); event(kind, ip, false);
    } else notifyDiscord(kind);
  };
  const limit = (kind: string, perIp: number, total: number, poll = false, back?:string) => {
    const budget = new RequestBudget(perIp, total);
    return (req: Request, res: Response, next: NextFunction) => {
      const ip = req.ip ?? req.socket.remoteAddress ?? 'unknown';
      if (budget.allow(ip)) return next();
      const now = Date.now();
      if (now - (rateEventAt.get(kind) ?? 0) >= 60_000) {
        rateEventAt.set(kind, now); event('rate_limit:' + kind, ip, false);
      }
      res.setHeader('Retry-After', '60');
      if(back)return res.status(429).type('html').send(pages.layout('요청 횟수 제한','<h1>요청 횟수 제한</h1><p class="err" role="alert">요청이 너무 많습니다. 잠시 후 다시 시도하세요.</p><a class="btn secondary" href="'+pages.esc(back)+'">돌아가기</a>','narrow'));
      return res.status(429).json({ error: poll ? 'slow_down' : 'too_many_requests' });
    };
  };
  app.use('/auth/login', limit('login', 20, 240));
  app.use('/auth/security', limit('security_setup', 30, 180));
  app.use('/authorize', limit('authorize', 60, 600));
  app.use('/register', limit('register', 10, 100));
  app.use('/token', limit('token', 60, 600));
  app.use('/revoke', limit('revoke', 30, 300));
  registerUnregisterRoutes(app,store.db,limit('device_unregister',120,1200),(kind,id)=>{if(kind==='brc')hub.get(id)?.socket.close(4410,'registration removal pending');},()=>{finishRemovedAccounts(store.db,admin.id);},isolated?'brc':undefined);
  app.use('/device/start', limit('device_start', 10, 100));
  app.use('/device/poll', limit('device_poll', 180, 1200, true));
  const crossSite = (req: Request) => {
    if (req.get('sec-fetch-site') === 'cross-site') return true;
    const origin = req.get('origin');
    return !!origin && origin !== (privateRequests.has(req) ? privateOrigin : publicUrl.origin);
  };
  const enrollments = new Map<string, { secret: Buffer; csrf: string; expires: number }>();
  const loginPage = (ret: string, error?: string, invited=false) => pages.loginPage(ret, error, security.anyEnabled(),invited);

  /* ---------- OAuth ---------- */
  const oauthResource = (resourcePath: string) => new URL(resourcePath, cfg.publicUrl).toString();
  const provider = new RelayOAuthProvider({
    store,
    currentUserId: (res) => currentUser(res.req) ?? null,
    renderLogin: (res, returnTo) => res.redirect(`/auth/login?returnTo=${encodeURIComponent(returnTo)}`),
    renderConsent: (res, pendingId, client, scopes, redirectUri) =>
      res.type('html').send(pages.consentPage(pendingId, client.client_name ?? client.client_id, redirectUri, scopes, sessions.csrfToken(res.req))),
    issuer: cfg.publicUrl,
    resource: oauthResource('/mcp'),
    allowedResources: (isolated?['/mcp']:['/mcp','/arc/mcp']).map(oauthResource),
    onSecurityEvent: (kind, userId) => event(kind, '', false, userId ?? undefined),
  });

  // Publish OAuth metadata explicitly so ChatGPT sees the current MCP OAuth 2.1 contract.
  const oauthMetadata = {
    issuer: cfg.publicUrl,
    authorization_endpoint: `${cfg.publicUrl}/authorize`,
    token_endpoint: `${cfg.publicUrl}/token`,
    registration_endpoint: `${cfg.publicUrl}/register`,
    revocation_endpoint: `${cfg.publicUrl}/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: SCOPES,
    authorization_response_iss_parameter_supported: true,
  };
  const protectedResourceMetadata = {
    resource: oauthResource('/mcp'),
    authorization_servers: [cfg.publicUrl],
    scopes_supported: SCOPES,
    resource_name: 'Better Remote Commander (BRC)',
  };
  app.get('/.well-known/oauth-authorization-server', (_req, res) => res.json(oauthMetadata));
  app.get('/.well-known/oauth-protected-resource', (_req, res) => res.json(protectedResourceMetadata));
  app.get('/.well-known/oauth-protected-resource/mcp', (_req, res) => res.json(protectedResourceMetadata));

  // /authorize is served only by the SDK router below. An unknown client_id or an unregistered callback gets
  // its standard OAuth error (invalid_client / Unregistered redirect_uri) so clients can re-register via /register.

  app.use(mcpAuthRouter({
    provider,
    issuerUrl: publicUrl,
    baseUrl: publicUrl,
    resourceServerUrl: new URL('/mcp', publicUrl),
    scopesSupported: SCOPES,
    resourceName: 'Better Remote Commander (BRC)',
    clientRegistrationOptions: { clientSecretExpirySeconds: undefined },
  }));

  // Consent page re-entry after login (provider.authorize parked the request under `pending`).
  app.get('/auth/consent', (req, res) => {
    const pendingId = String(req.query.pending ?? '');
    const p = provider.pending.get(pendingId);
    if (!p) return res.status(400).type('html').send(pages.messagePage('만료됨', '인증 요청이 만료되었습니다. AI 클라이언트에서 다시 시도하세요.', false));
    if (!currentUser(req)) return res.redirect(`/auth/login?returnTo=${encodeURIComponent(req.originalUrl)}`);
    if (!Array.isArray(p.client.redirect_uris) || !p.client.redirect_uris.includes(p.params.redirectUri)) return res.status(400).type('html').send(pages.messagePage('잘못된 요청', '등록되지 않은 콜백 주소입니다.', false));
    res.type('html').send(pages.consentPage(pendingId, p.client.client_name ?? p.client.client_id, p.params.redirectUri, p.params.scopes ?? SCOPES, sessions.csrfToken(req)));
  });

  app.post('/auth/consent', (req, res) => {
    const userId = currentUser(req);
    if (!userId) return res.status(401).type('html').send(pages.messagePage('로그인 필요', '먼저 로그인하세요.', false));
    if (crossSite(req) || !sessions.verifyCsrf(req, req.body?.csrf)) { event('consent_csrf_rejected', req.ip ?? '', false); return res.status(403).type('html').send(pages.messagePage('요청 차단', '인증 화면을 새로고침하고 다시 시도하세요.', false)); }
    const pendingId = String(req.body.pending ?? '');
    if (req.body.decision !== 'allow') {
      const url = provider.denyCode(pendingId);
      return url ? res.redirect(url) : res.type('html').send(pages.messagePage('거부됨', '인증 요청을 거부했습니다.', false));
    }
    try { const url = provider.issueCode(pendingId, userId); event('oauth_consent_approved', req.ip ?? '', true,userId); res.redirect(url); }
    catch { res.status(400).type('html').send(pages.messagePage('만료됨', '인증 요청이 만료되었습니다. AI 클라이언트에서 다시 시도하세요.', false)); }
  });

  app.use((req,res,next)=>{
    const browserPath=req.path==='/'||/^\/(admin|brc|arc\/manage|auth|device\/verify|device\/approve)(\/|$)/.test(req.path);
    if(browserPath&&!crossSite(req)&&(req.method==='GET'||(req.method==='POST'&&sessions.verifyCsrf(req,req.body?.csrf))))sessions.touch(req,req.method==='GET'?res:undefined);
    next();
  });
  app.get('/assets/ui.js',(_req,res)=>res.type('application/javascript').send(UI_CLIENT_JS));
  app.get('/api/session/status',limit('session_status',60,240),(req,res)=>{
    if(crossSite(req)||req.get('sec-fetch-site')==='same-site')return res.sendStatus(403);
    const data=sessions.status(req);if(!data)return res.sendStatus(401);return res.json(data);
  });
  app.post('/api/session/activity',limit('session_activity',30,120),(req,res)=>{
    if(!currentUser(req))return res.sendStatus(401);
    if(crossSite(req)||req.get('sec-fetch-site')==='same-site'||!sessions.verifyCsrf(req,req.body?.csrf))return res.sendStatus(403);
    sessions.touch(req,res);return res.json(sessions.status(req));
  });

  /* ---------- login / logout / home ---------- */
  const safeReturn = (v: unknown) => {
    if (typeof v !== 'string' || !v.startsWith('/') || v.startsWith('//') || v.includes('\\') || /[\x00-\x1f\x7f]/.test(v)) return '/';
    const target = new URL(v, cfg.publicUrl);
    return target.origin === publicUrl.origin && !target.pathname.startsWith('//') ? target.pathname + target.search + target.hash : '/';
  };

  app.get('/auth/login', (req, res) => res.type('html').send(loginPage(safeReturn(req.query.returnTo),req.query.invite==='invalid'?'사용할 수 없는 초대 링크입니다.':req.query.invite==='signed-in'?'로그아웃 후 초대 링크를 다시 열어 주세요.':undefined,hasSignupInvite(store,req))));
  const limiter = new LoginLimiter();
  const ipFailures = new LoginLimiter(10, 5 * 60_000);
  app.post('/auth/login', (req, res) => {
    const { username, password, returnTo, factor } = (req.body ?? {}) as Record<string, string>;
    const ip = req.ip ?? 'unknown';
    if (crossSite(req)) { event('login_cross_site_rejected', ip, false); return res.status(403).type('html').send(loginPage('/', '요청 출처를 확인할 수 없습니다.')); }
    const key = ip + '|' + String(username ?? '').toLowerCase().slice(0, 128);
    const wait = Math.max(limiter.locked(key), ipFailures.locked(ip));
    if (wait) return res.status(429).type('html').send(loginPage(safeReturn(returnTo), '시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.'));
    const user = store.getUserByName(String(username ?? ''));
    const validPassword = !!user && accountState(store.db,user.id)==='active' && verifyPassword(String(password ?? ''), user.password_hash);
    let valid = validPassword;
    if (valid && user && security.enabled(user.id)) {
      try { valid = security.verify(user.id, String(factor ?? '').trim()); } catch { valid = false; }
    }
    if (!user || !valid) {
      limiter.fail(key); ipFailures.fail(ip);
      event(validPassword ? 'mfa_login_failed' : 'login_failed', ip, false,user?.id);
      return res.status(401).type('html').send(loginPage(safeReturn(returnTo), '로그인 정보 또는 인증번호가 올바르지 않습니다.'));
    }
    limiter.ok(key); ipFailures.ok(ip);
    sessions.issue(res, user.id);
    event(security.enabled(user.id) ? 'mfa_login_success' : 'login_success', ip, true,user.id);
    res.redirect(safeReturn(returnTo));
  });
  app.get('/auth/logout', (req,res) => {
    if(!currentUser(req)){sessions.clear(res);return res.redirect('/');}
    res.type('html').send(pages.layout('로그아웃','<h1>로그아웃</h1><p>현재 브라우저의 로그인 세션을 종료합니다. MCP 연결과 기기는 유지됩니다.</p><form method="post" action="/auth/logout"><input type="hidden" name="csrf" value="'+pages.esc(sessions.csrfToken(req))+'"><div class="row"><button class="primary" type="submit">로그아웃</button><a class="btn secondary" href="/brc">취소</a></div></form>','auth'));
  });
  app.post('/auth/logout',(req,res)=>{
    if(!currentUser(req))return res.redirect('/');
    if(crossSite(req)||!sessions.verifyCsrf(req,req.body?.csrf))return res.sendStatus(403);
    const userId=currentUser(req)!;sessions.logout(req,res);event('session_logout',req.ip??'',true,userId);return res.redirect('/');
  });

  app.get('/', (req, res) => {
    if (currentUser(req)) return res.redirect(privateRequests.has(req)?'/admin':'/brc');
    res.type('html').send(pages.homePage(cfg.publicUrl, false, [], process.env.BRC_INVITES_ENABLED==='1'));
  });

  // Public liveness only; operational details stay behind authenticated interfaces.

  /* ---------- device pairing (OAuth device-authorization style) ---------- */
  // Optional device_id offered by the agent at /device/start; returns null when absent, undefined when malformed.
  const requestedPairingDeviceId = (value: unknown): string | null | undefined => {
    if (value === undefined || value === null || value === '') return null;
    if (typeof value !== 'string' || value.length > 256 || /[\x00-\x1f\x7f-\x9f]/.test(value)) return undefined;
    return value;
  };
  // What approving this pairing code would do for the signed-in user: new device, replacement, or another account's device.
  const pairingTarget = (userId: string, row: { device_id: string | null }) => {
    const deviceId = row.device_id ?? '';
    const existing = deviceId ? store.getDevice(deviceId) : undefined;
    const state: 'new' | 'replace' | 'foreign' = !existing ? 'new' : existing.user_id === userId ? 'replace' : 'foreign';
    return { deviceId, existing, state };
  };
  app.post('/device/start', express.json({ limit: '4kb' }), (req, res) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const clientName = String(body?.client_name ?? 'brc-agent').slice(0, 80);
    const deviceId = requestedPairingDeviceId(body?.device_id);
    if (deviceId === undefined) return res.status(400).json({ error: 'invalid_request', error_description: 'invalid device_id' });
    const row = store.createDeviceCode(clientName, DEVICE_CODE_TTL_MS, deviceId);
    event('device_pairing_started', req.ip ?? '', true);
    res.json({
      device_code: row.device_code, user_code: row.user_code,
      verification_uri: `${cfg.publicUrl}/device/verify`,
      verification_uri_complete: `${cfg.publicUrl}/device/verify?user_code=${row.user_code}`,
      expires_in: DEVICE_CODE_TTL_MS / 1000, interval: DEVICE_POLL_INTERVAL_S,
    });
  });

  app.post('/device/poll', express.json({ limit: '4kb' }), (req, res) => {
    const { device_code, device_id, name, platform } = (req.body ?? {}) as Record<string, string | undefined>;
    const row = device_code ? store.getDeviceCode(device_code) : undefined;
    if (!row) return res.status(400).json({ error: 'invalid_grant', error_description: 'unknown device_code' });
    if (row.expires_at < Date.now()) { store.deleteDeviceCode(row.device_code); return res.status(400).json({ error: 'expired_token' }); }
    if (row.denied) { store.deleteDeviceCode(row.device_code); return res.status(400).json({ error: 'access_denied' }); }
    if (!row.approved || !row.user_id) return res.status(400).json({ error: 'authorization_pending', interval: DEVICE_POLL_INTERVAL_S });
    const pinnedId = row.device_id ?? '';
    const suppliedId = typeof device_id === 'string' ? device_id : '';
    if (pinnedId && suppliedId && suppliedId !== pinnedId) {
      event('pairing_device_mismatch', req.ip ?? '', false, row.user_id);
      return res.status(400).json({ error: 'invalid_grant', error_description: 'device_id does not match the approved device' });
    }
    const deviceId = pinnedId || suppliedId || `dev_${row.user_code.replace('-', '').toLowerCase()}`;
    if(!store.getUser(row.user_id))return res.status(403).json({error:'access_denied'});
    if(pendingRemoval(store.db,'brc',deviceId))return res.status(409).json({error:'unregister_pending'});
    const existing=store.getDevice(deviceId);
    if(existing && existing.user_id!==row.user_id){event('pairing_owner_mismatch',req.ip??'',false,row.user_id);return res.status(403).json({error:'access_denied'});}
    if(existing && existing.user_id===row.user_id && !(pinnedId && row.replace_approved)){
      // Never silently re-key an existing device: replacing it needs explicit approval on the device approval page.
      event('pairing_replace_required', req.ip ?? '', false, row.user_id);
      store.deleteDeviceCode(row.device_code);
      return res.status(409).json({ error: 'replacement_required', error_description: 'This device is already registered. Approve the replacement from the device approval page to re-pair it.' });
    }
    let token: string;
    try {
      token = store.issueDeviceToken(deviceId, row.user_id, name || row.client_name, platform ?? null);
    } catch (error) {
      if (error instanceof DeviceOwnershipError) {
        event('pairing_owner_mismatch', req.ip ?? '', false);
        return res.status(409).json({ error: 'device_already_paired', error_description: 'This device ID is already paired to another account. Remove it from its current account before pairing it here.' });
      }
      throw error;
    }
    store.deleteDeviceCode(row.device_code);
    log('info', `device paired: ${name || row.client_name} [${deviceId}] for user ${row.user_id}`);
    res.json({ device_token: token, device_id: deviceId, token_type: 'bearer', ws_url: cfg.publicUrl.replace(/^http/, 'ws') + '/ws' });
  });

  const requireLogin = (req: Request, res: Response, next: NextFunction) =>
    currentUser(req) ? next() : res.redirect(`/auth/login?returnTo=${encodeURIComponent(req.originalUrl)}`);

  // CSRF for the signed-in forms (device pairing approval, device admin, API keys, OAuth clients).
  // Pages get a session-bound hidden `csrf` field added to every POST form that lacks one;
  // POST handlers then require it (the plugin routes check it themselves).
  const withCsrfFields = (req: Request, res: Response, next: NextFunction) => {
    const token = sessions.csrfToken(req);
    if (!token) return next();
    const send = res.send.bind(res);
    res.send = ((body: unknown) => {
      if (typeof body === 'string' && body.includes('<form')) {
        body = body.replace(/<form method="post"[^>]*>/g, (tag: string, offset: number, all: string) => {
          const end = all.indexOf('</form>', offset);
          const inner = all.slice(offset, end === -1 ? undefined : end);
          return inner.includes('name="csrf"') ? tag : `${tag}<input type="hidden" name="csrf" value="${token}">`;
        });
      }
      return send(body as never);
    }) as typeof res.send;
    next();
  };
  const requireCsrf = (req: Request, res: Response, next: NextFunction) => {
    if (req.get('sec-fetch-site') === 'cross-site' || !sessions.verifyCsrf(req, (req.body as Record<string, unknown> | undefined)?.csrf)) {
      log('warn', `CSRF check failed for ${req.path} from ${req.ip}`);
      return res.status(403).type('html').send(pages.messagePage('요청 차단', '양식이 만료되었거나 다른 사이트에서 전송되었습니다. 페이지를 새로고침하고 다시 시도하세요.', false));
    }
    next();
  };
  for (const p of ['/admin', '/brc', '/arc/manage', '/auth/clients', '/auth/connections', '/auth/apikeys', '/auth/links', '/device/verify']) app.use(p, withCsrfFields);

  // Local, private release artifact. Never serve an arbitrary requested path or operating data.
  const securityAgentName='brc-agent-2.0.18-security.20261211.2.tgz';
  const securityAgentPath=fileURLToPath(new URL('./release/'+securityAgentName,import.meta.url));
  const securityAgentAvailable=()=>existsSync(securityAgentPath)&&statSync(securityAgentPath).isFile();
  app.get('/device/download-security-agent', requireLogin, (req,res)=>{
    if(currentUser(req)!==admin.id)return res.sendStatus(403);
    if(!securityAgentAvailable())return res.status(404).type('html').send(pages.messagePage('설치 파일 없음','보안 설치 패키지를 사용할 수 없습니다.',true));
    res.setHeader('Cache-Control','no-store');
    return res.download(securityAgentPath,securityAgentName,{dotfiles:'deny'});
  });
  app.get('/device/verify', requireLogin, (req, res) => res.type('html').send(pages.deviceVerifyPage(String(req.query.user_code ?? ''),undefined,securityAgentAvailable(),cfg.publicUrl)));
  app.post('/device/verify', requireLogin, requireCsrf, (req, res) => {
    const row = store.getDeviceCodeByUserCode(String(req.body.user_code ?? ''));
    if (!row || row.expires_at < Date.now()) return res.status(404).type('html').send(pages.deviceVerifyPage('', '등록 코드가 없거나 만료되었습니다.',securityAgentAvailable(),cfg.publicUrl));
    const target = pairingTarget(currentUser(req)!, row);
    res.type('html').send(pages.deviceApprovePage(row.user_code, row.client_name, target));
  });
  app.post('/device/approve', requireLogin, requireCsrf, (req, res) => {
    const userId = currentUser(req)!;
    const row = store.getDeviceCodeByUserCode(String(req.body.user_code ?? ''));
    if (!row || row.expires_at < Date.now() || row.approved || row.denied) return res.status(404).type('html').send(pages.messagePage('코드 확인 실패', '등록 코드가 없거나 만료 또는 사용되었습니다.', false));
    if (req.body.decision !== 'allow') { store.denyDeviceCode(row.device_code); return res.type('html').send(pages.messagePage('거부됨', '기기 등록을 거부했습니다.', false)); }
    const target = pairingTarget(userId, row);
    if (target.state === 'foreign') {
      event('pairing_owner_mismatch', req.ip ?? '', false, userId);
      return res.status(403).type('html').send(pages.messagePage('등록 불가', '이 기기 ID는 다른 계정에 이미 등록되어 있어 승인할 수 없습니다.', false));
    }
    const replace = target.state === 'replace';
    if (replace && req.body.replace !== 'yes') {
      event('pairing_replace_required', req.ip ?? '', false, userId);
      return res.status(400).type('html').send(pages.messagePage('교체 승인 필요', '이미 등록된 기기입니다. 기존 등록을 교체하시려면 승인 화면에서 교체 확인을 선택한 뒤 다시 승인하세요.', false));
    }
    if(!store.approveDeviceCode(row.device_code, userId, target.deviceId, replace)) return res.sendStatus(409);
    event(replace ? 'device_pairing_replaced' : 'device_pairing_approved', req.ip ?? '', true, userId);
    res.type('html').send(pages.messagePage('기기 등록 승인', `${row.client_name} 기기가 연결할 수 있습니다. 에이전트가 자동으로 등록을 완료합니다.`));
  });


  /* ---------- OAuth clients registered automatically via DCR ---------- */
  const clientRows = () => store.listClients().map((c) => {
    const m = JSON.parse(c.metadata) as { client_name?: string; redirect_uris?: string[] };
    return { client_id: c.client_id, name: m.client_name ?? c.client_id, redirect_uris: m.redirect_uris ?? [], hasSecret: !!c.client_secret, created_at: c.created_at, disabled:store.oauthClientDisabled(c.client_id) };
  });
  app.get('/auth/clients', requireLogin, (req, res) => {
    const pasted = typeof req.query.authorize === 'string' ? req.query.authorize : '';
    let recovery; let feedback;
    if (pasted) {
      try { const d = parseAuthorizeRequest(pasted, cfg.publicUrl); recovery = { authorizeUrl: d.authorizeUrl!, clientId: d.clientId, redirectUri: d.redirectUri }; }
      catch (error) { feedback = { ok: false, message: error instanceof Error ? error.message : 'Invalid authorization request' }; }
    }
    res.type('html').send(pages.clientsPage(clientRows(), recovery, feedback,grantSection(store.oauthGrants(),true,cfg.publicUrl)));
  });
  // Approving a callback lets a site receive authorization codes: require CSRF, an explicit trust tick AND the admin password again.
  const approveLimiter = new LoginLimiter(5, 5 * 60_000);
  app.post('/auth/clients/import', requireLogin, requireCsrf, (req, res) => {
    const userId = currentUser(req)!;
    const key = `approve:${userId}`;
    const fail = (status: number, message: string) => res.status(status).type('html').send(pages.clientsPage(clientRows(), undefined, { ok: false, message }));
    if (approveLimiter.locked(key)) return fail(429, '시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.');
    if (req.body?.trust !== 'yes') return fail(400, '콜백 주소를 확인하고 직접 승인해야 합니다.');
    const user = store.getUser(userId);
    if (!user || !verifyPassword(String(req.body?.password ?? ''), user.password_hash)) { approveLimiter.fail(key); return fail(403, '관리자 비밀번호가 올바르지 않습니다.'); }
    approveLimiter.ok(key);
    try {
      const input = parseAuthorizeRequest(String(req.body?.authorization_url ?? '').trim(), cfg.publicUrl);
      const outcome = approveCallback(store, input, String(req.body?.client_name ?? ''));
      log('info', `oauth callback approved by admin (${outcome}): ${new URL(input.redirectUri).host}`);
      // Only ever redirect back to the validated same-issuer /authorize URL; the SDK still checks PKCE and the exact callback.
      return res.redirect(303, input.authorizeUrl!);
    } catch (error) {
      return fail(400, error instanceof Error ? error.message : 'Could not approve callback');
    }
  });
  app.post('/auth/clients/delete', requireLogin, requireCsrf, (req, res) => {
    store.deleteClient(String(req.body.client_id ?? ''));
    event('oauth_client_deleted',req.ip??'',true);
    res.redirect('/auth/clients');
  });

  const disconnect=(adminMode:boolean)=>(req:Request,res:Response)=>{
    if(crossSite(req)||req.get('sec-fetch-site')==='same-site')return res.sendStatus(403);
    const userId=adminMode?String(req.body.user_id??''):currentUser(req)!;
    const clientId=String(req.body.client_id??''),resource=String(req.body.resource??'');
    if(!userId||!store.oauthGrants(userId).some(g=>g.client_id===clientId&&g.resource===resource))return res.sendStatus(404);
    store.revokeOAuthGrant(userId,clientId,resource);
    event('oauth_connection_revoked',req.ip??'',true,currentUser(req)!);
    return res.redirect(303,adminMode?'/auth/clients':'/auth/connections');
  };
  app.get('/auth/connections',requireLogin,(req,res)=>{
  const userId=currentUser(req)!;
  const grants=store.oauthGrants(userId);
  const resource=oauthResource('/mcp');
  const devices=clientAccessDevices(store.db,userId,'brc');
  const views=new Map<string,ConnectionAccessView>();
  for(const g of grants){
  const sole=clientIsSolelyOwned(store.db,g.client_id,userId);
  const state=g.disabled?'disabled':g.revoked?'revoked':g.resource!==resource?'unsupported':sole?'editable':'shared';
  views.set(connectionAccessKey(g.client_id,g.resource),{clientId:g.client_id,resource:g.resource,state,policy:clientServiceAccess(store.db,g.client_id,'brc'),devices,legacy:!hasExplicitClientAccess(store.db,g.client_id,'brc')});
  }
  const access:ConnectionAccessOptions={action:'/auth/connections/access',csrf:sessions.csrfToken(req),views,notice:req.query.saved==='1'?CONNECTION_ACCESS_SAVED:''};
  res.set('Cache-Control','no-store').type('html').send(connectionsPage(grants,cfg.publicUrl,access));
  });
  app.post('/auth/connections/access',requireLogin,requireCsrf,limit('oauth_connection_access',20,100),(req,res)=>{
  const userId=currentUser(req)!;
  const fail=(status:number,message:string)=>res.status(status).type('html').send(pages.messagePage('접근 권한 설정',message,false));
  if(crossSite(req)){event('oauth_access_origin_rejected',req.ip??'',false,userId);return fail(403,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.');}
  const clientId=typeof req.body?.client_id==='string'?req.body.client_id:'';
  const mode=req.body?.mode;
  if(req.body?.service!==undefined&&req.body.service!=='brc')return fail(400,'클라이언트 또는 접근 수준을 확인하세요.');
  if(typeof mode!=='string'||!['read','full'].includes(mode))return fail(400,'클라이언트 또는 접근 수준을 확인하세요.');
  const resource=oauthResource('/mcp');
  const grant=store.oauthGrants(userId).find(g=>g.client_id===clientId&&g.resource===resource);
  if(!grant)return fail(403,'본인이 연결한 OAuth 클라이언트만 변경할 수 있습니다.');
  if(grant.revoked||grant.disabled)return fail(400,'연결이 해제되었거나 비활성화된 클라이언트입니다.');
  if(!clientIsSolelyOwned(store.db,clientId,userId))return fail(403,CONNECTION_ACCESS_SHARED_MESSAGE);
  const raw=req.body?.device_ids;
  if(raw!==undefined&&typeof raw!=='string'&&(!Array.isArray(raw)||raw.some((id:unknown)=>typeof id!=='string')))return fail(400,'기기 선택을 확인하세요.');
  const ids:string[]=raw===undefined?[]:Array.isArray(raw)?raw:[raw];
  const owned=new Set(clientAccessDevices(store.db,userId,'brc').map(d=>d.id));
  if(ids.length>100||ids.some(id=>typeof id!=='string'||id.startsWith('arc:')||!owned.has(id)))return fail(400,'기기 선택을 확인하세요.');
  try{setClientServiceAccess(store.db,clientId,'brc',mode as 'read'|'full',ids);}catch{return fail(400,'기기 선택을 확인하세요.');}
  event('oauth_access_policy_changed',req.ip??'',true,userId);
  return res.redirect(303,'/auth/connections?saved=1');
  });
  app.post('/auth/connections/disconnect',requireLogin,requireCsrf,limit('oauth_disconnect',20,100),disconnect(false));
  app.post('/auth/clients/disconnect',requireLogin,requireCsrf,limit('oauth_admin_disconnect',20,100),disconnect(true));
  // History cleanup for revoked OAuth grants. Mirrors the API key history deletion:
  // only rows whose state is "연결 해제" (revoked and not a disabled client) can ever be removed;
  // active grants, client registrations, tokens and access policies are left untouched.
  const deleteGrants=(adminMode:boolean)=>(req:Request,res:Response)=>{
    if(crossSite(req)||req.get('sec-fetch-site')==='same-site')return res.sendStatus(403);
    const back=adminMode?'/auth/clients':'/auth/connections',actor=currentUser(req)!;
    const body=(req.body??{}) as Record<string,unknown>;
    if(body.all==='yes'){
      if(['client_id','resource','user_id'].some(k=>body[k]!==undefined))return res.sendStatus(400);
      const n=store.deleteRevokedOAuthGrants(adminMode?undefined:actor);
      if(!n)return res.sendStatus(404);
    }else{
      if(body.all!==undefined||(!adminMode&&body.user_id!==undefined))return res.sendStatus(400);
      const owner=adminMode?(typeof body.user_id==='string'?body.user_id:''):actor;
      const clientId=typeof body.client_id==='string'?body.client_id:'',resource=typeof body.resource==='string'?body.resource:'';
      if(!owner||!clientId||!resource||clientId.length>256||resource.length>2048)return res.sendStatus(400);
      if(!store.deleteRevokedOAuthGrant(owner,clientId,resource))return res.sendStatus(404);
    }
    event('oauth_grant_record_deleted',req.ip??'',true,actor);
    return res.redirect(303,back);
  };
  app.post('/auth/connections/delete',requireLogin,requireCsrf,limit('oauth_grant_delete',20,100),deleteGrants(false));
  app.post('/auth/clients/grants/delete',requireLogin,requireCsrf,limit('oauth_grant_admin_delete',20,100),deleteGrants(true));
  app.post('/auth/clients/status',requireLogin,requireCsrf,limit('oauth_client_status',20,100),(req,res)=>{
    const clientId=String(req.body.client_id??''),status=String(req.body.status??'');
    if(!store.getClient(clientId)||!['disable','enable'].includes(status))return res.sendStatus(400);
    store.setOAuthClientDisabled(clientId,status==='disable');
    event('oauth_client_'+status,req.ip??'',true);
    return res.redirect(303,'/auth/clients');
  });

  /* ---------- MCP endpoint (stateless: new server + transport per request) ---------- */
  const bearer = requireBearerAuth({ verifier: provider, requiredScopes: SCOPES, resourceMetadataUrl: `${cfg.publicUrl}/.well-known/oauth-protected-resource/mcp` });

  const handleMcp = async (req: Request, res: Response, userId: string, clientId: string, access: 'read' | 'full' = 'full', allowedDeviceIds: string[] | null = null) => {
    if(!store.getUser(userId))return res.sendStatus(401);
    if(!mcpOriginAllowed(req.headers.origin,publicUrl.origin))return res.status(403).json(rpcError(null,-32600,'Invalid origin'));
    if (!mcpInputWithinBudget(req.body)) return res.status(413).json(rpcError(null,-32600,'Request structure exceeds limit; split the operation into smaller requests'));
    const server = createMcpServer(hub, store, { userId, clientId }, cfg.relayVersion, access, { estimator, allowedDeviceIds, modelHint: typeof req.headers['x-brc-model'] === 'string' ? req.headers['x-brc-model'] : undefined });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => { void transport.close(); void server.close(); });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      // Never log the request URL or body: a private link carries its secret in the path.
      log('error', `mcp request failed: ${err instanceof Error ? err.name : 'unexpected error'}`);
      if (!res.headersSent) res.status(500).json(rpcError(null,-32603,'internal error'));
    }
  };

  app.use('/mcp', limit('mcp', 600, 6000));
  app.use('/mcp',(req,res,next)=>{res.once('finish',()=>{if(res.statusCode===401||res.statusCode===403)authFailure('mcp_auth_failed','mcp_auth',req.ip??'');});next();});
  app.all('/mcp', bearer, express.json({ limit: '32mb' }), async (req, res) => {
    const auth = (req as Request & { auth?: AuthInfo }).auth!;
    const userId = String(auth.extra?.userId ?? '');
    if (!userId) return res.status(401).json({ error: 'invalid_token' });
    if(!store.getUser(userId))return res.sendStatus(401);
    const policy=clientServiceAccess(store.db,auth.clientId,'brc');
    await handleMcp(req, res, userId, auth.clientId, policy.mode, policy.deviceIds);
  });

  // OAuth-free capability URLs. A fresh hashed lookup on EVERY request, so revocation/expiry apply to the next call.
  // Failed lookups are rate limited per client IP to make guessing impractical (keys carry 256 bits anyway).
  const linkLimiter = new LoginLimiter(30, 5 * 60_000);
  app.all('/c/:key/mcp', limit('private_mcp', 600, 6000), (req, res, next) => {
    const ip = `link:${req.ip}`;
    if (linkLimiter.locked(ip)) return res.status(429).json({ error: 'too_many_requests' });
    const link = store.getConnectionLink(String(req.params.key ?? ''));
    if (!link) { linkLimiter.fail(ip); return res.status(404).json({ error: 'invalid_connection' }); }
    res.locals.connectionLink = link;
    next();
  }, express.json({ limit: '32mb' }), async (req, res) => {
    const link = res.locals.connectionLink as ConnectionLinkRow;
    await handleMcp(req, res, link.user_id, `link:${link.id}`, link.mode);
  });

  /* ---------- plugins: marketplace, per-device plugin admin, AI install requests ---------- */
  const pluginUi = registerPluginRoutes({ app, hub, store, sessions, registry, requireLogin, log });
  if (skillsOn) registerSkillsRoutes(app, store, requireLogin, requireCsrf, currentUser);
  registerUsageRoutes(app, store, log);

  /* ---------- authenticated, user-scoped live activity stream ---------- */
  app.get('/assets/activity.js', (_req,res) => res.type('application/javascript').send(ACTIVITY_CLIENT_JS));
  app.get('/api/activity/stream', limit('activity_stream',20,120), (req,res) => {
    const userId = currentUser(req);
    if (!userId) return res.status(401).type('text/plain').send('Authentication required');
    const origin = req.get('origin');
    const fetchSite = req.get('sec-fetch-site');
    if (fetchSite === 'cross-site' || fetchSite === 'same-site' || (origin && origin !== publicUrl.origin))
      return res.status(403).type('text/plain').send('Cross-origin stream denied');
    const headerCursor = req.get('last-event-id');
    const queryCursor = req.query.after;
    const rawCursor = headerCursor !== undefined ? headerCursor : (typeof queryCursor === 'string' ? queryCursor : '0');
    if (!/^(0|[1-9][0-9]{0,15})$/.test(rawCursor)) return res.status(400).type('text/plain').send('Invalid event cursor');
    const cursor = Number(rawCursor);
    if (!Number.isSafeInteger(cursor) || cursor > store.activityState(userId).latestId)
      return res.status(400).type('text/plain').send('Invalid event cursor');
    if (!activityStreams.subscribe(userId,res,cursor,() => currentUser(req) === userId,req.query.audit==="1"&&!!process.env.BRC_ARC_AUDIT_DB))
      return res.status(429).setHeader('Retry-After','30').type('text/plain').send('Too many activity streams');
  });

  const auditSelection=(req:Request):adminPages.AuditSelection=>{
    const get=(key:string)=>typeof req.query[key]==='string'?String(req.query[key]).trim().slice(0,80):'';
    return {service:get('service'),auth:get('auth'),result:get('result'),period:get('period'),q:get('q'),owner:get('owner')};
  };
  const auditViews=(userId:string|null,selection:adminPages.AuditSelection={}):adminPages.AuditView[]=>{
    const filter:AuditFilter={};
    if(selection.service==='brc'||selection.service==='arc')filter.service=selection.service;
    if(selection.auth==='oauth'||selection.auth==='apikey'||selection.auth==='link'||selection.auth==='admin')filter.auth=selection.auth;
    if(selection.result==='success'||selection.result==='failed')filter.ok=selection.result==='success'?1:0;
    if(selection.period==='24h'||selection.period==='1h')filter.since=Date.now()-(selection.period==='24h'?86400000:3600000);
    const names=new Map<string,string>();
    const owners=new Map<string,string>();
    const addNames=(table:'devices'|'arc_reverse_devices',prefix:string)=>{
      if(!store.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(table))return;
      const sql='SELECT device_id,name,user_id FROM '+table;
      const rows=(userId===null?store.db.prepare(sql).all():store.db.prepare(sql+' WHERE user_id=?').all(userId));
      for(const d of rows)names.set(prefix+String(d.device_id),String(d.name));
    };
    addNames('devices','');addNames('arc_reverse_devices','arc:');
    if(userId===null)for(const u of store.db.prepare('SELECT id,username FROM users').all())owners.set(String(u.id),String(u.username));
    if(selection.q){filter.query=selection.q;const q=selection.q.toLowerCase();filter.deviceIds=[...names].filter(([,n])=>n.toLowerCase().includes(q)).map(([id])=>id);}
    return store.recentAudit(userId,100,filter).map(a=>({
      ts:a.ts,service:a.id<0?'ARC':'BRC',owner:owners.get(a.user_id??''),
      device:names.get(a.device_id??'')??(a.device_id??'—'),
      auth:!a.client?'기록 없음':a.client.startsWith('apikey:')?'API 키':a.client.startsWith('link:')?'비공개 링크':a.client==='admin'?'관리 화면':'OAuth',
      client:a.client,tool:a.tool,ok:a.ok,ms:a.ms,error:a.error
    }));
  };
  app.get('/admin/audit',operatorOnly,(req,res)=>{
    const owners=store.db.prepare('SELECT id,username FROM users ORDER BY username').all() as unknown as {id:string;username:string}[];
    const selection=auditSelection(req);
    if(selection.owner&&!owners.some(u=>u.id===selection.owner))return res.sendStatus(400);
    // Owner display is needed for both global and filtered admin queries.
    const rows=auditViews(selection.owner||null,selection);
    if(selection.owner){const name=owners.find(u=>u.id===selection.owner)?.username;for(const row of rows)row.owner=name;}
    const arcAvailable=process.env.BRC_ARC_AUDIT_DB?store.arcAuditStamp(admin.id)!=='unavailable':undefined;
    return res.set('Cache-Control','no-store').type('html').send(adminPages.allAuditPage(rows,selection,owners,arcAvailable));
  });
  app.get('/api/activity/audit',limit('activity_audit',60,240,true),(req,res)=>{
    const userId=currentUser(req);
    if(!userId)return res.sendStatus(401);
    const origin=req.get('origin'),site=req.get('sec-fetch-site');
    if(site==='cross-site'||site==='same-site'||(origin&&origin!==publicUrl.origin))return res.sendStatus(403);
    res.setHeader('Cache-Control','no-store');
    return res.json({rows:adminPages.renderAuditRows(auditViews(userId,auditSelection(req))),stats:store.auditStats(userId)});
  });

  /* ---------- BRC device privacy ---------- */
  hub.onPrivacy=(id,status)=>{
    if(!store.getDevice(id)||pendingRemoval(store.db,'brc',id))return;
    store.db.prepare('INSERT INTO device_privacy(device_id,status) VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET status=excluded.status').run(id,JSON.stringify(status));
  };
  const privacyViews=(userId:string):PrivacyDeviceView[]=>store.listDevices(userId).map(dev=>{
    const live=hub.get(dev.device_id), online=live?.ownerId===userId;
    let status=online?live?.privacy:undefined;
    const stale=!status;
    if(stale){const row=store.db.prepare('SELECT status FROM device_privacy WHERE device_id=?').get(dev.device_id) as {status:string}|undefined;
      try{if(row)status=parsePrivacyStatus(JSON.parse(row.status));}catch{/* invalid cache */}}
    return {id:dev.device_id,name:dev.name,platform:dev.platform,online,paused:!!dev.paused||store.operatorDisabled(dev.device_id)||!!pendingRemoval(store.db,'brc',dev.device_id),status,stale};
  });
  app.get('/brc/privacy/status',requireLogin,(req,res)=>res.set('Cache-Control','no-store').json({html:privacyCards(privacyViews(currentUser(req)!),sessions.csrfToken(req))}));
  app.post('/brc/privacy/action',requireLogin,requireCsrf,(req,res)=>{
    if(crossSite(req))return res.sendStatus(403);
    const id=typeof req.body?.device_id==='string'?req.body.device_id:'',action=req.body?.action as PrivacyAction;
    const dev=store.getDevice(id),user=currentUser(req)!;
    if(!dev||dev.user_id!==user)return res.sendStatus(404);
    if(!PRIVACY_ACTIONS.includes(action))return res.sendStatus(400);
    if(dev.paused||store.operatorDisabled(id)||pendingRemoval(store.db,'brc',id)||hub.get(id)?.ownerId!==user||!hub.privacyAction(id,action))
      return res.status(409).type('html').send(pages.messagePage('개인정보보호','기기가 오프라인이거나 현재 이 작업을 실행할 수 없습니다. 관리 화면에서 상태를 확인하세요.',false));
    return res.redirect(303,'/brc#privacy');
  });

  /* ---------- admin dashboard ---------- */
  app.get('/brc', requireLogin, (req, res) => {
    const userId = currentUser(req)!;
    const online = new Set(hub.list(userId).map((d) => d.deviceId));
    const devices = store.listDevices(userId).map((d) => ({ ...d, online: online.has(d.device_id), unregisterPending:!!pendingRemoval(store.db,'brc',d.device_id) }));
    const selection=auditSelection(req);
    const audit = auditViews(userId,selection);
    res.type('html').send(adminPages.adminPage(cfg.publicUrl, devices, audit, store.auditStats(userId), privacySection(privacyViews(userId),sessions.csrfToken(req))+pluginUi.adminSections(req, userId), pluginUi.flash(req), usageSection(store, userId), store.activityState(userId).latestId,selection));
  });
  app.post('/brc/device', requireLogin, requireCsrf, (req, res) => {
    const userId = currentUser(req)!;
    const { device_id, action, name } = req.body as Record<string, string>;
    const dev = store.getDevice(String(device_id ?? ''));
    if (!dev || dev.user_id !== userId) return res.status(404).type('html').send(pages.messagePage('기기 없음', '등록되지 않은 기기입니다.', false));
    if(crossSite(req))return res.sendStatus(403);
    if(action==='delete'||action==='force-delete')return res.redirect(303,'/brc/device/unregister?device_id='+encodeURIComponent(dev.device_id));
    if(pendingRemoval(store.db,'brc',dev.device_id))return res.status(409).type('html').send(pages.messagePage('등록 해제 대기','클라이언트 정리 완료를 기다리는 중입니다.',false));
    switch (action) {
      case 'rename': store.renameDevice(dev.device_id, String(name ?? '').trim().slice(0, 80) || dev.name); break;
      case 'pause': store.setDevicePaused(dev.device_id, true); break;
      case 'resume': if(store.operatorDisabled(dev.device_id))return res.status(403).type('html').send(pages.messagePage('접근 거부','관리자가 비활성화한 기기입니다.',false));store.setDevicePaused(dev.device_id, false); break;
      default: return res.sendStatus(400);
    }
    log('info', `admin: ${action} device ${dev.device_id}`);
    res.redirect('/brc');
  });

  const unregisterPath='/brc/device/unregister';
  const unregisterPage=(req:Request,res:Response,notice='',status=200)=>{
    const value=req.method==='POST'?req.body?.device_id:req.query.device_id;
    const id=typeof value==='string'?value:'';
    const dev=store.getDevice(id),userId=currentUser(req);
    if(!dev||dev.user_id!==userId)return res.sendStatus(404);
    const pending=pendingRemoval(store.db,'brc',id);
    return res.status(status).set('Cache-Control','no-store').type('html').send(adminPages.unregisterDevicePage(dev,!!hub.get(id),pending?{canCancel:pending.receipt_hash===null&&(pending.prior_paused===0||pending.prior_paused===1)}:null,sessions.csrfToken(req),notice));
  };
  app.get(unregisterPath,requireLogin,(req,res)=>unregisterPage(req,res));
  app.post(unregisterPath,requireLogin,requireCsrf,(req,res)=>{
    if(crossSite(req))return res.sendStatus(403);
    const id=typeof req.body?.device_id==='string'?req.body.device_id:'',userId=currentUser(req)!;
    const dev=store.getDevice(id);
    if(!dev||dev.user_id!==userId)return res.sendStatus(404);
    if(req.body?.confirm!=='yes')return unregisterPage(req,res,'등록 해제 확인이 필요합니다.',400);
    if(req.body.action==='cancel'){
      if(!cancelBrcRemoval(store.db,id,userId))return unregisterPage(req,res,'클라이언트 정리 시작 여부를 확인할 수 없어 취소할 수 없습니다.',409);
      event('device_unregister_cancelled',req.ip??'',true,userId);
      return res.redirect(303,'/brc');
    }
    if(req.body.action!=='request')return res.sendStatus(400);
    if(pendingRemoval(store.db,'brc',id))return res.redirect(303,'/brc');
    if(!requestRemoval(store.db,'brc',id,userId))return res.sendStatus(404);
    hub.get(id)?.socket.close(4410,'registration removal pending');
    event('device_unregister_requested',req.ip??'',true,userId);
    return res.redirect(303,'/brc');
  });

  /* ---------- Private service operator and personal ARC ---------- */
  const brcInventory=()=>{
    const rows=store.db.prepare('SELECT d.device_id,d.user_id,d.name,d.platform,d.paused,d.last_seen,u.username FROM devices d JOIN users u ON u.id=d.user_id ORDER BY u.username,d.name').all() as unknown as {device_id:string;name:string;platform:string|null;paused:number;last_seen:number|null;username:string;user_id:string}[];
    return rows.map(d=>{const pending=pendingRemoval(store.db,'brc',d.device_id);return {...d,online:!!hub.get(d.device_id),unregisterPending:!!pending,canCancel:!!pending&&pending.receipt_hash===null&&(pending.prior_paused===0||pending.prior_paused===1)&&accountState(store.db,d.user_id)!=='removing'};});
  };
  app.get('/admin', operatorOnly, (_req,res)=>{
    const users=store.db.prepare('SELECT COUNT(*) AS n FROM users').get() as {n:number};
    const clients=store.db.prepare('SELECT COUNT(*) AS n FROM oauth_clients').get() as {n:number};
    const keys=store.db.prepare('SELECT COUNT(*) AS n FROM api_keys'+(isolated?" WHERE service='brc'":'')).get() as {n:number};
    res.set('Cache-Control','no-store').type('html').send(dashboard(users.n,brcInventory(),isolated?[]:arcInventory(store.db),clients.n,isolated,keys.n,security.failures(),security.recent(eventFilter({period:'24h'})).slice(0,5)));
  });
  app.get('/admin/accounts',operatorOnly,(_req,res)=>{
    const users=store.db.prepare('SELECT id,username,created_at FROM users ORDER BY username').all() as unknown as {id:string;username:string;created_at:number}[];
    res.type('html').send(accountTable(users.map(u=>({id:u.id,username:u.username,created_at:u.created_at,operator:u.id===admin.id,state:accountState(store.db,u.id)}))));
  });
  app.post('/admin/accounts',operatorOnly,requireCsrf,(_req,res)=>res.sendStatus(410));
  app.get('/admin/brc',operatorOnly,(_req,res)=>res.type('html').send(inventoryTable(brcInventory())));
  const confirmPage=(req:Request,res:Response,title:string,target:string,detail:string,route:string,id:string,action:string,back:string,reauth=false,notice='',status=200)=>{
    const hidden=(name:string,value:string)=>'<input type="hidden" name="'+name+'" value="'+pages.esc(value)+'">';
    return res.status(status).set('Cache-Control','no-store').type('html').send(pages.layout(title,'<h1>'+pages.esc(title)+'</h1><div class="panel"><h2>'+pages.esc(target)+'</h2><p>'+pages.esc(detail)+'</p>'+(notice?'<p role="alert" class="err">'+pages.esc(notice)+'</p>':'')+'<form method="post" action="'+route+'">'+hidden('csrf',sessions.csrfToken(req))+hidden('id',id)+hidden('action',action)+(reauth?'<label>현재 비밀번호<input name="password" type="password" required autocomplete="current-password"></label>'+(security.enabled(currentUser(req)!)?'<label>인증번호 또는 복구 코드<input name="factor" autocomplete="one-time-code" required></label>':''):'')+'<label><input type="checkbox" name="confirm" value="yes" required> 변경 내용을 확인했습니다.</label><div class="row"><button type="submit" class="danger">'+pages.esc(title)+'</button><a class="btn secondary" href="'+back+'">취소</a></div></form></div>','narrow'));
  };
  const formValue=(req:Request,name:string)=>{const v=req.method==='POST'?req.body?.[name]:req.query[name];return typeof v==='string'?v:'';};
  const accountAction=(req:Request,res:Response,self:boolean)=>{
    const id=self?currentUser(req)!:formValue(req,'id'),action=self?'remove':formValue(req,'action');
    const u=store.db.prepare('SELECT id,username FROM users WHERE id=?').get(id);
    if(!u)return res.sendStatus(404);
    if(id===admin.id)return res.sendStatus(403);
    const state=accountState(store.db,id);
    if(state==='removing'||!['disable','enable','remove'].includes(action)||(action==='enable'&&state!=='disabled')||(action==='disable'&&state!=='active'))return res.sendStatus(409);
    const title=self?'회원 탈퇴':action==='remove'?'계정 제거':action==='disable'?'계정 비활성화':'계정 재활성화';
    const detail=action==='remove'?'로그인과 모든 접근 권한을 폐기합니다. 등록 기기는 클라이언트의 정리 완료까지 보존하며 모든 기기 정리 후 계정 데이터를 제거합니다. 오프라인 기기가 있으면 탈퇴 완료가 지연됩니다.':action==='disable'?'로그인·기기 연결을 차단하고 기존 세션과 접근 자격 증명을 폐기합니다. 계정과 등록 데이터는 보존합니다.':'로그인과 등록 기기 사용을 다시 허용합니다. 폐기된 접근 자격 증명은 새로 발급해야 합니다.';
    const route=self?'/auth/account/withdraw':'/admin/accounts/confirm',back=self?'/auth/security/personal':'/admin/accounts';
    const render=(notice='',status=200)=>confirmPage(req,res,title,String(u.username),detail,route,id,action,back,self,notice,status);
    if(req.method==='GET')return render();
    if(crossSite(req))return res.sendStatus(403);
    if(req.body?.confirm!=='yes')return render('최종 확인이 필요합니다.',400);
    if(self){
      const key='withdraw:'+id+'|'+(req.ip??'');
      if(setupFailures.locked(key))return render('시도 횟수를 초과했습니다.',429);
      const user=store.getUser(id);
      let valid=!!user&&verifyPassword(String(req.body?.password??''),user.password_hash);
      if(valid&&security.enabled(id)){try{valid=security.verify(id,String(req.body?.factor??'').trim());}catch{valid=false;}}
      if(!valid){setupFailures.fail(key);event('account_withdraw_auth_failed',req.ip??'',false,id);return render('본인 인증에 실패했습니다.',403);}
      setupFailures.ok(key);
    }
    const devices=accountDevices(store.db,id);
    if(!changeAccount(store.db,id,admin.id,action as 'disable'|'enable'|'remove'))return res.sendStatus(409);
    if(action!=='enable')for(const d of devices)if(d.kind==='brc'){
      if(action==='remove')hub.get(d.deviceId)?.socket.close(4410,'registration removal pending');
      else hub.get(d.deviceId)?.socket.close(1012,'account disabled');
    }
    event('account_'+action,req.ip??'',true,action==='remove'?(self?undefined:admin.id):id);
    finishRemovedAccounts(store.db,admin.id);
    if(self){sessions.clear(res);return res.type('html').send(pages.messagePage('회원 탈퇴 요청 완료',devices.length?'계정 접근 권한이 폐기됐습니다. 모든 기기의 등록 정리가 확인되면 계정 데이터도 제거됩니다.':'회원 탈퇴가 완료됐습니다.',false));}
    return res.redirect(303,back);
  };
  app.get('/auth/account/withdraw',requireLogin,(req,res)=>accountAction(req,res,true));
  app.post('/auth/account/withdraw',requireLogin,requireCsrf,(req,res)=>accountAction(req,res,true));
  app.get('/admin/accounts/confirm',operatorOnly,(req,res)=>accountAction(req,res,false));
  app.post('/admin/accounts/confirm',operatorOnly,requireCsrf,(req,res)=>accountAction(req,res,false));
  const adminDeviceAction=(req:Request,res:Response)=>{
    const id=formValue(req,'id'),action=formValue(req,'action'),d=store.getDevice(id);
    if(!d)return res.sendStatus(404);
    const pending=pendingRemoval(store.db,'brc',id);
    if(!['disable','enable','remove','cancel'].includes(action))return res.sendStatus(400);
    if((pending&&action!=='cancel')||(!pending&&action==='cancel')||(action==='cancel'&&accountState(store.db,d.user_id)==='removing'))return res.sendStatus(409);
    const title=action==='disable'?'기기 비활성화':action==='enable'?'기기 재활성화':action==='cancel'?'등록 해제 요청 취소':'기기 등록 해제';
    const detail=action==='remove'?'클라이언트 등록 정보 정리 완료를 확인할 때까지 서버 등록과 연동 데이터를 보존합니다.':action==='cancel'?'클라이언트 정리 시작 전 요청만 취소할 수 있습니다.':action==='disable'?'기기 명령 실행을 중지하며 등록 정보는 보존합니다.':'기기 명령 실행을 다시 허용합니다.';
    const render=(notice='',status=200)=>confirmPage(req,res,title,d.name,detail,'/admin/brc/confirm',id,action,'/admin/brc',false,notice,status);
    if(req.method==='GET')return render();
    if(crossSite(req))return res.sendStatus(403);
    if(req.body?.confirm!=='yes')return render('최종 확인이 필요합니다.',400);
    if(action==='remove'){if(!requestRemoval(store.db,'brc',id,d.user_id))return res.sendStatus(404);hub.get(id)?.socket.close(4410,'registration removal pending');}
    else if(action==='cancel'){if(!cancelBrcRemoval(store.db,id,d.user_id))return render('정리 시작 후에는 취소할 수 없습니다.',409);}
    else store.setOperatorDeviceDisabled(id,action==='disable');
    event('admin_device_'+action,req.ip??'',true,d.user_id);
    return res.redirect(303,'/admin/brc');
  };
  app.get('/admin/brc/confirm',operatorOnly,(req,res)=>adminDeviceAction(req,res));
  app.post('/admin/brc/confirm',operatorOnly,requireCsrf,(req,res)=>adminDeviceAction(req,res));

  if(!isolated) registerArcOwnerRoutes({app,db:store.db,currentUser,requireLogin,requireCsrf,rateLimit:limit('arc_owner',30,120),crossSite,publicUrl:cfg.publicUrl});
  registerInviteSignup({app,store,publicOrigin:publicUrl.origin,operatorOnly,requireCsrf,rateLimit:limit('signup',5,30),linkRateLimit:limit('signup_link',20,120),issueRateLimit:limit('signup_issue',30,120,false,'/admin/invite'),cancelRateLimit:limit('signup_cancel',30,120,false,'/admin/invite'),deleteRateLimit:limit('signup_history_delete',30,120,false,'/admin/invite'),currentUser,audit:event});
  /* ---------- Administrator security ---------- */
  const requireSecurityAdmin = (req: Request, res: Response, next: NextFunction) =>
    currentUser(req) === admin.id ? next() : res.status(403).type('html').send(pages.messagePage('접근 거부', '관리자 로그인이 필요합니다.', false));
  if (!isolated && process.env.BRC_ARC_ADMIN === '1') registerArcAdminRoutes({
    app,db:store.db,requireLogin,requireAdmin:requireSecurityAdmin,requireCsrf,
    rateLimit:limit('arc_admin',20,100),crossSite,csrf:req=>sessions.csrfToken(req),
    audit:event
  });
  const renderSecurity = (req: Request, res: Response, notice = '', status = 200) =>
    res.status(status).type('html').send(securityPage(security.enabled(admin.id), security.recoveryRemaining(admin.id), security.failures(), security.recent(eventFilter(req.query)), sessions.csrfToken(req), notice, eventFilter(req.query), notificationPanel(discord.view()), store.activityState(admin.id).latestId));
  app.get('/auth/security', requireLogin, requireSecurityAdmin, (req,res) => renderSecurity(req,res));
  app.get('/auth/security/operations', requireLogin, requireSecurityAdmin, (_req,res)=>res.set('Cache-Control','no-store').type('html').send(operationRiskPage(store.operationRisk)));
  const personalSecurity=(req:Request)=>/^\/auth\/security\/personal(?:\/|$)/i.test(req.path);
  const renderOwnSecurity=(req:Request,res:Response,notice='',status=200,sessionNotice='')=>{
    const userId=currentUser(req)!;
    const f=eventFilter(req.query);
    return res.status(status).type('html').send(securityPage(security.enabled(userId),security.recoveryRemaining(userId),security.failures(userId),security.recent(f,userId),sessions.csrfToken(req),notice,f,'',0,true,sessionsPanel(sessions.list(req),sessions.policy(userId),sessions.csrfToken(req),sessionNotice,status>=400)));
  };
  const renderAccountSecurity=(req:Request,res:Response,notice='',status=200)=>personalSecurity(req)?renderOwnSecurity(req,res,notice,status):renderSecurity(req,res,notice,status);
  const accountSecurityAccess=(req:Request,res:Response,next:NextFunction)=>personalSecurity(req)?next():requireSecurityAdmin(req,res,next);
  app.get('/auth/security/personal',requireLogin,(req,res)=>renderOwnSecurity(req,res));
  app.get('/api/activity/own-security',requireLogin,(req,res)=>{
    if(crossSite(req)||req.get('sec-fetch-site')==='same-site')return res.sendStatus(403);
    const userId=currentUser(req)!,f=eventFilter(req.query);
    return res.set('Cache-Control','no-store').json(securityEventSnapshot(security.recent(f,userId),sessions.csrfToken(req),f,security.failures(userId),true));
  });

  app.get('/api/activity/security',limit('security_snapshot',30,120),(req,res)=>{
    if(!currentUser(req))return res.sendStatus(401);
    if(crossSite(req)||req.get('sec-fetch-site')==='same-site')return res.sendStatus(403);
    const filter=eventFilter(req.query),userId=currentUser(req)!;
    if(userId!==admin.id)return res.sendStatus(403);
    return res.json(securityEventSnapshot(security.recent(filter),sessions.csrfToken(req),filter,security.failures()));
  });
  const sessionRender=(req:Request,res:Response,notice='',status=200)=>{
    const userId=currentUser(req);if(!userId){sessions.clear(res);return res.redirect('/auth/login?returnTo=/auth/security/personal');}
    return renderOwnSecurity(req,res,'',status,notice);
  };
  app.get('/auth/security/sessions',requireLogin,(_req,res)=>res.redirect(302,'/auth/security/personal#login-sessions'));
  app.post('/auth/security/sessions',requireLogin,requireCsrf,(req,res)=>{
    if(crossSite(req))return res.sendStatus(403);
    const userId=currentUser(req)!;const action=req.body?.action;
    if(action==='policy'){
      const value=req.body?.idle;
      if(typeof value!=='string'||!IDLE_OPTIONS.some(v=>String(v)===value)||!sessions.setPolicy(userId,Number(value)))return sessionRender(req,res,'유지 시간을 확인하세요.',400);
      sessions.touch(req,res);
      event('session_policy_changed',req.ip??'',true,userId);
      return sessionRender(req,res,'세션 유지 시간을 저장했습니다.');
    }
    const current=sessions.status(req);
    if(action==='revoke'){
      if(typeof req.body?.id!=='string'||!sessions.revoke(req,req.body.id))return sessionRender(req,res,'세션을 찾을 수 없습니다.',404);
      event('session_revoked',req.ip??'',true,userId);
      if(current?.id===req.body.id){sessions.clear(res);return res.redirect('/');}
    }else if(action==='others'){sessions.revokeOthers(req);event('session_others_revoked',req.ip??'',true,userId);}
    else if(action==='all'){sessions.revokeAll(req);sessions.clear(res);event('session_all_revoked',req.ip??'',true,userId);return res.redirect('/');}
    else return sessionRender(req,res,'잘못된 요청입니다.',400);
    return sessionRender(req,res,'선택한 세션을 종료했습니다.');
  });
  const notificationRender=(req:Request,res:Response,notice='',status=200)=>res.status(status).type('html').send(notificationPage(discord.view(),sessions.csrfToken(req),notice));
  const discordFailures=new LoginLimiter(5,5*60_000);
  app.get('/auth/security/notifications',requireLogin,requireSecurityAdmin,(req,res)=>notificationRender(req,res,req.query.updated==='targets'?'알림 대상이 변경되었습니다. 기존 수신 주소와 자동 알림 상태는 유지됩니다.':''));
  app.get('/auth/security/discord',requireLogin,requireSecurityAdmin,(_req,res)=>res.redirect('/auth/security/notifications'));
  const saveNotificationSettings=async(req:Request,res:Response)=>{
    if(crossSite(req))return notificationRender(req,res,'요청 출처를 확인할 수 없습니다.',403);
    const action=req.body?.action;
    if(action==='test'){
      const ok=await discord.test();
      event(ok?'discord_test_success':'discord_test_failed',req.ip??'',ok);
      return notificationRender(req,res,ok?'테스트 알림을 전송했습니다. 등록한 수신처를 확인하세요.':'전송 실패 또는 요청 제한입니다. 수신 주소와 최근 전송 상태를 확인하세요.',ok?200:400);
    }
    if(!['save','delete','targets'].includes(action))return notificationRender(req,res,'잘못된 요청입니다.',400);
    const key=admin.id+'|'+(req.ip??'');
    if(action!=='targets'&&discordFailures.locked(key))return notificationRender(req,res,'시도 횟수를 초과했습니다.',429);
    const raw=typeof req.body?.webhook==='string'?req.body.webhook.trim():'';
    const selected=req.body?.events===undefined?(action==='targets'?[]:discord.view().selected):Array.isArray(req.body.events)?req.body.events:[req.body.events];
    if(action==='targets'){
      const current=discord.view();
      if(!current.configured)return notificationRender(req,res,'먼저 알림 수신 주소를 등록하세요.',400);
      if(selected.some((v:unknown)=>!groups.some(g=>g[0]===v)))return notificationRender(req,res,'알림 대상을 확인하세요.',400);
      try{discord.save('',current.enabled,selected);}catch{return notificationRender(req,res,'알림 대상을 변경하지 못했습니다. 진행 중인 전송이 끝난 뒤 다시 시도하세요.',409);}
      event('discord_targets_saved',req.ip??'',true);
      return res.redirect('/auth/security/notifications?updated=targets');
    }
    if(action==='save'){
      try{if(raw)discordUrl(raw);if(!raw&&!discord.view().configured)throw Error();if(selected.some((v:unknown)=>!groups.some(g=>g[0]===v)))throw Error();}catch{return notificationRender(req,res,'올바른 알림 수신 주소를 입력하고 알림 대상을 확인하세요.',400);}
    }
    const u=store.getUser(admin.id);
    if(!u||!verifyPassword(String(req.body?.password??''),u.password_hash)){
      discordFailures.fail(key);event('discord_settings_auth_failed',req.ip??'',false);return notificationRender(req,res,'현재 관리자 비밀번호를 확인하세요.',403);
    }
    try{if(action==='delete')discord.remove();else discord.save(raw,req.body?.enabled==='yes',selected);}catch{return notificationRender(req,res,'설정을 변경하지 못했습니다. 진행 중인 전송이 끝난 뒤 다시 시도하세요.',409);}
    discordFailures.ok(key);event(action==='delete'?'discord_removed':'discord_settings_saved',req.ip??'',true);
    return res.redirect('/auth/security/notifications');
  };
  app.post('/auth/security/notifications',requireLogin,requireSecurityAdmin,requireCsrf,limit('notification_settings',10,60),saveNotificationSettings);
  app.post('/auth/security/discord',requireLogin,requireSecurityAdmin,requireCsrf,limit('notification_settings',10,60),saveNotificationSettings);
  app.post('/auth/security/events/review',requireLogin,requireSecurityAdmin,requireCsrf,(req,res)=>{
    if(crossSite(req))return renderSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);
    const id=Number(req.body?.event_id),review=req.body?.review;
    if(!security.reviewEvent(id,review))return renderSecurity(req,res,'분류할 이벤트 또는 분류 값이 올바르지 않습니다.',400);
    event('security_event_reviewed',req.ip??'',true);
    const ret=safeReturn(req.body?.return_to);
    return res.redirect(ret==='/auth/security'||ret.startsWith('/auth/security?')?ret:'/auth/security');
  });
  app.post(['/auth/security/mfa-change','/auth/security/personal/mfa-change'],requireLogin,accountSecurityAccess,requireCsrf,(req,res)=>{
    const userId=currentUser(req)!,personal=personalSecurity(req);
    if(crossSite(req))return renderAccountSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);
    const action=req.body?.action;
    if(!security.enabled(userId)||!['disable','regenerate'].includes(action)||(action==='disable'&&req.body?.confirm_disable!=='yes'))return renderAccountSecurity(req,res,'요청한 인증 변경을 확인할 수 없습니다.',400);
    const key=userId+'|'+(req.ip??'');
    if(setupFailures.locked(key))return renderAccountSecurity(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
    const user=store.getUser(userId);
    let result:string[]|true|null=null;
    if(user&&verifyPassword(String(req.body?.password??''),user.password_hash)){
      try{result=security.changeMfa(userId,String(req.body?.factor??'').trim(),action);}catch{log('error','MFA change failed');return renderAccountSecurity(req,res,'인증 설정을 변경하지 못했습니다.',500);}
    }
    if(!result){setupFailures.fail(key);event('mfa_change_failed',req.ip??'',false,userId);return renderAccountSecurity(req,res,'비밀번호 또는 새 인증번호 / 복구 코드를 확인하세요.',403);}
    setupFailures.ok(key);enrollments.delete(userId);sessions.issue(res,userId);
    event(action==='disable'?'mfa_disabled':'mfa_recovery_regenerated',req.ip??'',true,userId);
    if(result===true)return res.redirect(personal?'/auth/security/personal':'/auth/security');
    return res.type('html').send(recoveryPage(result,true,personal));
  });
  const policyDevices=(service:ClientService)=>service==='brc'
    ?store.listDevices(admin.id).map(d=>({id:d.device_id,name:d.name}))
    :((store.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get()?store.db.prepare("SELECT device_id,name FROM arc_reverse_devices WHERE user_id=?").all(admin.id):[]) as {device_id:string;name:string}[]).map(d=>({id:"arc:"+d.device_id,name:d.name}));
  const renderAccess = (req:Request,res:Response,notice='',status=200) => res.status(status).type('html').send(accessPage(
    store.listClients().map(c => {
      const name=(JSON.parse(c.metadata) as {client_name?:string}).client_name ?? c.client_id;
      const services=clientServices(store.db,c.client_id,publicUrl.origin).filter(s=>!isolated||s==='brc');
      return services.length?services.map(service=>({id:c.client_id,name,service,policy:clientServiceAccess(store.db,c.client_id,service),devices:policyDevices(service)}))
        :[{id:c.client_id,name,service:null,policy:null,devices:[]}];
    }).flat(),sessions.csrfToken(req),notice));
  app.get('/auth/security/access',requireLogin,requireSecurityAdmin,(req,res)=>renderAccess(req,res));
  app.post('/auth/security/access',requireLogin,requireSecurityAdmin,requireCsrf,(req,res)=>{
    if(crossSite(req)){event('security_origin_rejected',req.ip??'',false);return renderAccess(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403);}
    const key='access:'+admin.id+'|'+(req.ip??'');
    if(setupFailures.locked(key))return renderAccess(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
    const user=store.getUser(admin.id);
    if(!user||!verifyPassword(String(req.body?.password??''),user.password_hash)){setupFailures.fail(key);event('access_policy_password_failed',req.ip??'',false);return renderAccess(req,res,'관리자 비밀번호가 올바르지 않습니다.',403);}
    const id=String(req.body?.client_id??''),mode=req.body?.mode,service=req.body?.service;
    if((isolated&&service!=='brc')||!store.getClient(id)||!['read','full'].includes(mode)||!['brc','arc'].includes(service)||!clientServices(store.db,id,publicUrl.origin).includes(service))return renderAccess(req,res,'클라이언트 또는 접근 수준을 확인하세요.',400);
    // The visible checkboxes are the complete allowlist, even if every device is checked.
    if(req.body?.device_scope!==undefined)return renderAccess(req,res,'페이지를 새로고침한 후 다시 저장하세요.',400);
    const raw=req.body?.device_ids;
    if(raw!==undefined&&typeof raw!=='string'&&(!Array.isArray(raw)||raw.some(id=>typeof id!=='string')))return renderAccess(req,res,'기기 선택을 확인하세요.',400);
    const ids:string[]=raw===undefined?[]:Array.isArray(raw)?raw:[raw];
    const owned=new Set(policyDevices(service).map(d=>d.id));
    if(ids.length>100||ids.some(id=>!owned.has(id)))return renderAccess(req,res,'기기 선택을 확인하세요.',400);
    setClientServiceAccess(store.db,id,service,mode,ids);setupFailures.ok(key);event('access_policy_changed',req.ip??'',true);
    return renderAccess(req,res,'접근 정책을 저장했습니다.');
  });
  const setupFailures = new LoginLimiter(5, 5 * 60_000);
  app.post(['/auth/security/enroll','/auth/security/personal/enroll'], requireLogin, accountSecurityAccess, requireCsrf, (req,res) => {
    const userId=currentUser(req)!,personal=personalSecurity(req);
    if (crossSite(req)) { event('security_origin_rejected',req.ip??'',false,userId); return renderAccountSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403); }
    if (security.enabled(userId)) return renderAccountSecurity(req,res,'이미 이중 인증이 활성화되어 있습니다.',409);
    if (publicUrl.protocol !== 'https:' && !['localhost','127.0.0.1','[::1]'].includes(publicUrl.hostname)) return renderAccountSecurity(req,res,'HTTPS 연결이 필요합니다.',400);
    const key=userId+'|'+(req.ip??'');
    if (setupFailures.locked(key)) return renderAccountSecurity(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
    const user=store.getUser(userId);
    if (!user || !verifyPassword(String(req.body?.password??''),user.password_hash)) {
      setupFailures.fail(key); event('mfa_setup_password_failed',req.ip??'',false,userId);return renderAccountSecurity(req,res,'비밀번호가 올바르지 않습니다.',403);
    }
    const secret=randomBytes(20),csrf=sessions.csrfToken(req);
    enrollments.set(userId,{secret,csrf,expires:Date.now()+600_000});
    return res.type('html').send(enrollPage(base32(secret),csrf,'',store.getUser(userId)!.username,personal));
  });
  app.post(['/auth/security/confirm','/auth/security/personal/confirm'], requireLogin, accountSecurityAccess, requireCsrf, (req,res) => {
    const userId=currentUser(req)!,personal=personalSecurity(req);
    if (crossSite(req)) { event('security_origin_rejected',req.ip??'',false,userId); return renderAccountSecurity(req,res,'요청 출처를 확인할 수 없습니다. 페이지를 새로고침하세요.',403); }
    const pending=enrollments.get(userId), csrf=sessions.csrfToken(req), key=userId+'|'+(req.ip??'');
    if (security.enabled(userId) || !pending || pending.expires<=Date.now() || pending.csrf!==csrf) return renderAccountSecurity(req,res,'설정이 만료되었거나 이미 완료되었습니다. 다시 시작하세요.',400);
    if (setupFailures.locked(key)) return renderAccountSecurity(req,res,'시도 횟수를 초과했습니다. 잠시 후 다시 시도하세요.',429);
    const codes=security.enable(userId,pending.secret,String(req.body?.factor??'').trim());
    if(!codes){setupFailures.fail(key);event('mfa_setup_code_failed',req.ip??'',false,userId);return res.status(400).type('html').send(enrollPage(base32(pending.secret),csrf,'인증번호가 올바르지 않습니다.',store.getUser(userId)!.username,personal));}
    enrollments.delete(userId);setupFailures.ok(key);
    sessions.issue(res,userId); event('mfa_enabled',req.ip??'',true,userId);
    return res.type('html').send(recoveryPage(codes,false,personal));
  });

  /* ---------- private MCP links ---------- */
  app.get('/auth/links', requireLogin, (req, res) => res.type('html').send(adminPages.connectionLinksPage(store.listConnectionLinks(currentUser(req)!), sessions.csrfToken(req))));
  app.post('/auth/links', requireLogin, requireCsrf, (req, res) => {
    const userId = currentUser(req)!;
    const csrf = sessions.csrfToken(req);
    try {
      const publicUrl = new URL(cfg.publicUrl);
      if (publicUrl.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(publicUrl.hostname)) throw new Error('A public connection URL requires HTTPS.');
      const mode = req.body?.mode === 'full' ? 'full' : req.body?.mode === 'read' ? 'read' : null;
      if (!mode) throw new Error('접근 권한을 선택하세요.');
      const created = store.createConnectionLink(userId, String(req.body?.name ?? ''), mode, Number(req.body?.days));
      log('info', `private link created: ${mode}`);
      res.type('html').send(adminPages.connectionLinksPage(store.listConnectionLinks(userId), csrf, { name: String(req.body?.name ?? '').trim().slice(0, 80), url: `${cfg.publicUrl}/c/${created.key}/mcp`, expiresAt: created.expiresAt }));
    } catch (error) {
      res.status(400).type('html').send(adminPages.connectionLinksPage(store.listConnectionLinks(userId), csrf, undefined, error instanceof Error ? error.message : '잘못된 요청입니다.'));
    }
  });
  app.post('/auth/links/revoke', requireLogin, requireCsrf, (req, res) => {
    store.revokeConnectionLink(currentUser(req)!, String(req.body?.link_id ?? ''));
    log('info', 'private link revoked');
    res.redirect('/auth/links');
  });

  /* ---------- API keys ---------- */
  const renderKeys=(req:Request,res:Response,created?:{name:string;raw:string;service:string})=>res.set('Cache-Control','no-store').type('html').send(managedKeysPage(store.managedApiKeys(currentUser(req)!),cfg.publicUrl,false,created,created?.service??(req.query.service==='arc'?'arc':'brc')));
  app.get('/auth/apikeys',requireLogin,(req,res)=>renderKeys(req,res));
  app.post('/auth/apikeys',requireLogin,requireCsrf,limit('apikey_create',10,30),(req,res)=>{
    if(crossSite(req))return res.sendStatus(403);
    const service=String(req.body.service??'brc'),days=String(req.body.days??'30');
    if((isolated&&service!=='brc')||(service!=='brc'&&service!=='arc')||!['30','90','365','0'].includes(days))return res.sendStatus(400);
    const userId=currentUser(req)!,name=String(req.body.name??'').trim().slice(0,80)||'api-key';
    const {raw}=store.createApiKey(userId,name,service,days==='0'?null:Date.now()+Number(days)*86400000);
    event('api_key_created_'+service,req.ip??'',true,currentUser(req)!);
    return renderKeys(req,res,{name,raw,service});
  });
  const revokeKey=(adminMode:boolean)=>(req:Request,res:Response)=>{
    if(crossSite(req))return res.sendStatus(403);
    const service=String(req.body.service??'brc');
    if((isolated&&service!=='brc')||(service!=='brc'&&service!=='arc'))return res.sendStatus(400);
    const userId=adminMode?String(req.body.user_id??''):currentUser(req)!,prefix=String(req.body.prefix??'');
    if(!userId||!store.managedApiKeys(userId).some(k=>k.prefix===prefix&&k.service===service))return res.sendStatus(404);
    store.revokeApiKey(userId,prefix,service);
    event('api_key_revoked_'+service,req.ip??'',true,currentUser(req)!);
    return res.redirect(303,adminMode?'/admin/apikeys':'/auth/apikeys');
  };
  app.post('/auth/apikeys/revoke',requireLogin,requireCsrf,limit('apikey_revoke',20,100),revokeKey(false));
  app.get('/admin/apikeys',operatorOnly,(_req,res)=>res.set('Cache-Control','no-store').type('html').send(managedKeysPage(store.managedApiKeys(),cfg.publicUrl,true)));
  app.post('/admin/apikeys/revoke',operatorOnly,requireCsrf,limit('apikey_admin_revoke',20,100),revokeKey(true));

  // Both views share the same deletion logic; personal scope is derived from the session.
  const revokedKeySelection=(input:{all?:unknown;user_id?:unknown;service?:unknown;prefix?:unknown},owner?:string)=>{
    if(owner!==undefined&&input.user_id!==undefined)return null;
    if(input.all==='yes'&&input.user_id===undefined&&input.service===undefined&&input.prefix===undefined)
      return owner===undefined?{where:'revoked=1',args:[] as string[],all:true}:{where:'revoked=1 AND user_id=?',args:[owner],all:true};
    const userId=owner??input.user_id;
    if(input.all!==undefined||typeof userId!=='string'||!userId||typeof input.prefix!=='string'||!input.prefix||input.prefix.length>80||(input.service!=='brc'&&input.service!=='arc'))return null;
    return {where:'revoked=1 AND user_id=? AND service=? AND prefix=?',args:[userId,input.service,input.prefix],all:false};
  };
  for(const adminMode of [false,true]){
    const back=adminMode?'/admin/apikeys':'/auth/apikeys',route=back+'/delete',guard=adminMode?operatorOnly:requireLogin;
    const keyDeleteResult=(res:Response,status:number,notice:string)=>res.status(status).type('html').send(pages.layout('API 키 기록 삭제','<h1>API 키 기록 삭제</h1><p role="status">'+pages.esc(notice)+'</p><a class="btn secondary" href="'+back+'">돌아가기</a>','narrow'));
    app.get(route,guard,(req,res)=>{
      const owner=adminMode?undefined:currentUser(req);
      if(!adminMode&&!owner)return res.sendStatus(403);
      const selection=revokedKeySelection(req.query,owner);
      if(!selection)return keyDeleteResult(res,400,'삭제할 기록을 확인하세요.');
      const n=Number(store.db.prepare('SELECT COUNT(*) n FROM api_keys WHERE '+selection.where).get(...selection.args)?.n??0);
      if(!n)return keyDeleteResult(res,404,'삭제할 폐기 기록이 없습니다.');
      const hidden=(name:string,value:string)=>'<input type="hidden" name="'+pages.esc(name)+'" value="'+pages.esc(value)+'">';
      const fields=selection.all?hidden('all','yes'):(adminMode?hidden('user_id',selection.args[0]):'')+hidden('service',selection.args[1])+hidden('prefix',selection.args[2]);
      return res.type('html').send(pages.layout('API 키 기록 삭제','<h1>API 키 기록 삭제</h1><div class="panel"><p>폐기된 API 키 기록 '+n+'개를 삭제하시겠습니까? 활성 키 및 보안 감사 기록은 유지됩니다.</p><form method="post" action="'+route+'">'+fields+'<div class="row"><button class="secondary danger" type="submit" name="confirm" value="yes">기록 삭제</button><a class="btn secondary" href="'+back+'">돌아가기</a></div></form></div>','narrow'));
    });
    app.post(route,guard,requireCsrf,limit(adminMode?'apikey_history_delete':'apikey_personal_history_delete',30,120,false,back),(req,res)=>{
      if(crossSite(req))return res.sendStatus(403);
      const owner=adminMode?undefined:currentUser(req);
      if(!adminMode&&!owner)return res.sendStatus(403);
      const selection=revokedKeySelection(req.body??{},owner);
      if(!selection||req.body?.confirm!=='yes')return keyDeleteResult(res,400,'삭제 확인이 필요합니다.');
      const n=Number(store.db.prepare('DELETE FROM api_keys WHERE '+selection.where).run(...selection.args).changes);
      if(!n)return keyDeleteResult(res,404,'삭제할 폐기 기록이 없습니다.');
      event('api_key_history_deleted',req.ip??'',true,currentUser(req)!);
      return res.redirect(303,back);
    });
  }

  /* ---------- agent WebSocket (device token) ---------- */
  const http = createServer(app);
  const privateHttp = cfg.privateAdminPort === undefined ? undefined : createServer((req,res)=>{privateRequests.add(req);app(req,res);});
  const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 * 1024 });
  const sockets=trackServerSockets(http), privateSockets=privateHttp?trackServerSockets(privateHttp):undefined;

  const upgradeBudget = new RequestBudget(120, 1200);
  http.on('upgrade', (req, socket, head) => {
    if(draining){socket.end('HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');return;}
    const url = new URL(req.url ?? '/', cfg.publicUrl);
    if (url.pathname !== '/ws') return socket.destroy();
    if (url.searchParams.has('token')) {
      log('warn', 'agent auth rejected URL token from ' + req.socket.remoteAddress);
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      return socket.destroy();
    }
    // Same single trusted reverse-proxy hop as Express; never trust an arbitrary first XFF value.
    const remote = req.socket.remoteAddress ?? 'unknown';
    const forwarded = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'].split(',').pop()?.trim() : undefined;
    const ip = cfg.trustProxy && forwarded && isIP(forwarded) ? forwarded : remote;
    if (!upgradeBudget.allow(ip)) {
      const now=Date.now();
      if(now-(rateEventAt.get('ws_limit')??0)>=60_000){rateEventAt.set('ws_limit',now);event('rate_limit:agent_ws',ip,false);}
      socket.end('HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');return;
    }
    const h = req.headers.authorization;
    const token = typeof h === 'string' && /^Bearer\s+/i.test(h) ? h.replace(/^Bearer\s+/i, '').trim() : undefined;
    const dev = token ? store.getDeviceByToken(token) : undefined;
    if (!dev) { authFailure('agent_auth_failed','agent_auth',ip); socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); return socket.destroy(); }
    if(pendingRemoval(store.db,'brc',dev.device_id)){socket.end('HTTP/1.1 410 Gone\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');return;}
    if(!store.getUser(dev.user_id)){socket.end('HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');return;}
    wss.handleUpgrade(req, socket, head, (ws) => {
      hub.attach(ws, dev.user_id, dev.device_id,()=>{
        const current=store.getDevice(dev.device_id);
        return !!current&&!!store.getUser(dev.user_id)&&current.user_id===dev.user_id&&current.token_hash===dev.token_hash&&!pendingRemoval(store.db,'brc',dev.device_id);
      });
      store.touchDevice(dev.device_id);
    });
  });

  const housekeeping = setInterval(() => { store.vacuumExpired(); sessions.prune(); pruneRemovalReceipts(store.db); try{finishRemovedAccounts(store.db,admin.id);}catch{log('error','Account removal reconciliation failed');} }, 10 * 60_000);
  housekeeping.unref();
  const usagePrune = setInterval(() => { try { store.pruneUsage(); } catch { /* best effort */ } }, 6 * 3_600_000);
  usagePrune.unref();

  log('info', `admin user "${admin.username}" ready; db ${cfg.dbFile}`);

  return {
    http, privateHttp, hub, store,
    prepareDeploy: async () => {
      if (closing) return {ready:false,pending:hub.pendingCount(),activeJobs:0,unknownDevices:0};
      draining=true;
      const check=await hub.deploymentCheck();
      const online=new Set(hub.list().map(d=>d.deviceId));
      const registered=store.db.prepare("SELECT device_id FROM devices").all() as {device_id:string}[];
      return {...check,offlineDevices:registered.filter(d=>!online.has(d.device_id)).length};
    },
    resume: () => { if (!closing) {draining=false;hub.resume();} },
    close: () => {
      if(closing) return closing;
      draining=true;hub.beginDrain();
      closing=(async()=>{
        activityStreams.close();alerts.close();discord.close();clearInterval(housekeeping);clearInterval(usagePrune);
        const httpDone=closeTrackedServer(http,sockets);
        const privateDone=privateHttp&&privateSockets?closeTrackedServer(privateHttp,privateSockets):Promise.resolve();
        const estimatesDone=estimator.close();
        await waitForIdle(()=>hub.pendingCount(),1500);
        hub.close();
        // Include upgraded sockets that did not complete agent hello.
        const wsDone=new Promise<void>(r=>wss.close(()=>r()));
        for(const ws of wss.clients) ws.terminate();
        await Promise.all([httpDone,privateDone,estimatesDone,wsDone]);
        store.close();
      })();
      return closing;
    },
  };
}
