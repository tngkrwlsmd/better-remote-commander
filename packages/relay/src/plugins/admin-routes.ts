/**
 * /brc plugin routes (all behind the admin session; every POST also needs the session-bound CSRF
 * token rendered into the forms):
 *   GET  /brc/marketplace              search the MCP Registry, custom install form
 *   GET  /brc/marketplace/install      install form for one registry server
 *   POST /brc/plugins/install          install (registry or custom) on selected devices; approves a request
 *   POST /brc/plugins/action           enable | disable | remove | refresh
 *   POST /brc/plugins/env              set / remove env vars (values go to the agent only)
 *   GET  /brc/plugins/request          review a pending AI request (install form, prefilled)
 *   POST /brc/plugins/request/reject   reject a pending AI request
 * Env and header values are forwarded to the agent and never stored, logged or audited.
 */
import type { Express, NextFunction, Request, Response } from 'express';
import {
  ENV_NAME_RE, PLUGIN_ID_RE, parseCustomSpec, pluginIdForSource, validateEnv, validatePluginDefinition,
  type PluginAdminAction, type PluginDefinition, type PluginStatusSummary,
} from 'brc-shared';
import type { DeviceHub, PluginAdminOutcome } from '../device-hub.js';
import type { SqliteStore, PluginRequestRow } from '../store/sqlite.js';
import type { Sessions } from '../auth/sessions.js';
import { buildDefinition, type RegistryClient, type RegistryEntry, type InputKind } from './registry.js';
import * as pages from '../pages/html.js';
import * as pp from '../pages/plugins.js';

export interface PluginRouteDeps {
  app: Express;
  hub: DeviceHub;
  store: SqliteStore;
  sessions: Sessions;
  registry: RegistryClient;
  requireLogin: (req: Request, res: Response, next: NextFunction) => void;
  log: (level: string, msg: string) => void;
}

/** How long the browser waits for an install; the install keeps running on the device after that. */
const INSTALL_PAGE_WAIT_MS = Number(process.env.BRC_PLUGIN_INSTALL_WAIT_MS) || 25_000;
const INSTALL_MAX_MS = 15 * 60_000;
const ACTION_WAIT_MS = 30_000;

type Body = Record<string, string | string[] | undefined>;
const one = (b: Body, k: string): string => { const v = b[k]; return typeof v === 'string' ? v : Array.isArray(v) ? String(v[0] ?? '') : ''; };
const many = (b: Body, k: string): string[] => { const v = b[k]; return typeof v === 'string' ? [v] : Array.isArray(v) ? v.map(String) : []; };
const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Friendly text for DeviceHub errors. */
export function adminErrorText(e: unknown): string {
  const m = errMsg(e);
  if (m.startsWith('DEVICE_OFFLINE')) return '기기가 오프라인입니다.';
  if (m.startsWith('PLUGINS_UNSUPPORTED')) return '현재 에이전트는 플러그인을 지원하지 않습니다. brc-agent를 업데이트하세요.';
  if (m.startsWith('ADMIN_TIMEOUT')) return '기기에서 실행 중입니다. 관리 화면에서 상태를 확인하세요.';
  return m;
}

/** Collect the extra env rows (xenv_name_N / xenv_value_N). Throws on invalid names. */
export function extraEnv(b: Body): Record<string, string> {
  const env: Record<string, string> = {};
  for (let i = 1; i <= 8; i++) {
    const name = one(b, `xenv_name_${i}`).trim();
    if (!name) continue;
    if (!ENV_NAME_RE.test(name)) throw new Error(`invalid environment variable name "${name.slice(0, 40)}"`);
    env[name] = one(b, `xenv_value_${i}`);
  }
  return env;
}

/** Collect registry inputs (in_<kind>_<NAME>). */
export function registryValues(b: Body): Record<InputKind, Record<string, string>> {
  const out: Record<InputKind, Record<string, string>> = { env: {}, header: {}, var: {}, arg: {} };
  for (const key of Object.keys(b)) {
    const m = key.match(/^in_(env|header|var|arg)_(.{1,128})$/);
    if (m) out[m[1] as InputKind][m[2]] = one(b, key);
  }
  return out;
}

export function registerPluginRoutes(d: PluginRouteDeps) {
  const { app, hub, store, sessions, registry, requireLogin, log } = d;
  hub.onPlugins = (deviceId, plugins) => { try { store.saveDevicePlugins(deviceId, plugins); } catch (e) { log('warn', `saving plugin list failed: ${errMsg(e)}`); } };

  const userOf = (req: Request) => sessions.userId(req)!;

  const requireCsrf = (req: Request, res: Response, next: NextFunction) => {
    if (req.get('sec-fetch-site') === 'cross-site' || !sessions.verifyCsrf(req, (req.body as Body | undefined)?.csrf)) {
      log('warn', `admin: CSRF check failed for ${req.path} from ${req.ip}`);
      res.status(403).type('html').send(pages.messagePage('접근 거부', '양식이 만료되었거나 다른 사이트에서 전송되었습니다. 새로고침 후 다시 시도하세요.', false));
      return;
    }
    next();
  };

  const audit = (userId: string, deviceId: string | null, tool: string, ok: boolean, ms: number, error: string | null, ref: string | null = null) =>
    store.audit({ ts: Date.now() - ms, user_id: userId, device_id: deviceId, client: 'admin', tool, args_hash: ref, ok: ok ? 1 : 0, ms, error: error ? error.slice(0, 500) : null });

  const targetDevices = (userId: string): pp.TargetDevice[] => store.listDevices(userId).map((dev) => {
    const live = hub.get(dev.device_id);
    const online = !!live && live.ownerId === userId;
    return { device_id: dev.device_id, name: dev.name, online, supported: online && !!live!.plugins };
  });

  const ownedOnline = (userId: string, deviceId: string) => {
    const dev = store.getDevice(deviceId);
    if (!dev || dev.user_id !== userId) return { error: '등록되지 않은 기기입니다.' } as const;
    if(dev.paused)return {error:'제어가 중지된 기기입니다.'} as const;
    const live = hub.get(deviceId);
    if (!live || live.ownerId !== userId) return { error: `${dev.name} 기기가 오프라인입니다.` } as const;
    return { dev } as const;
  };

  /** HTML for /admin: pending requests + per-device plugin lists. */
  function adminSections(req: Request, userId: string): string {
    const csrf = sessions.csrfToken(req);
    const devices = store.listDevices(userId);
    const views: pp.PluginDeviceView[] = devices.map((dev) => {
      const live = hub.get(dev.device_id);
      const online = !!live && live.ownerId === userId;
      if (online && live!.plugins) return { device_id: dev.device_id, name: dev.name, online, supported: true, plugins: live!.plugins, stale: false, updatedAt: live!.pluginsAt };
      const last = store.getDevicePlugins(dev.device_id);
      return { device_id: dev.device_id, name: dev.name, online, supported: false, plugins: (last?.plugins ?? []) as PluginStatusSummary[], stale: true, updatedAt: last?.updated_at };
    });
    const requests = store.listPluginRequests(userId, { limit: 20 });
    const shown = [...requests.filter((r) => r.status === 'pending'), ...requests.filter((r) => r.status !== 'pending').slice(0, 5)];
    return pp.pluginStyles + pp.requestsSection(shown, new Map(devices.map((x) => [x.device_id, x.name])), csrf) + pp.pluginsSection(views, csrf);
  }

  function flash(req: Request): string {
    const msg = typeof req.query.pmsg === 'string' ? req.query.pmsg.slice(0, 300) : '';
    return pp.flashBanner(msg, req.query.pok !== '0');
  }

  const back = (res: Response, deviceId: string | null, msg: string, ok: boolean) =>
    res.redirect(`/brc?pmsg=${encodeURIComponent(msg.slice(0, 300))}&pok=${ok ? 1 : 0}${deviceId ? `#plugins-${encodeURIComponent(deviceId)}` : '#plugins'}`);

  /* ---------- marketplace ---------- */
  app.get('/brc/marketplace', requireLogin, async (req, res) => {
    const userId = userOf(req);
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 100) : '';
    const cursor = typeof req.query.cursor === 'string' ? req.query.cursor.slice(0, 300) : undefined;
    const device = typeof req.query.device === 'string' ? req.query.device.slice(0, 200) : undefined;
    let entries: RegistryEntry[] = [];
    let nextCursor: string | undefined;
    let error: string | undefined;
    try {
      const r = await registry.search(q, 20, cursor);
      entries = r.entries;
      nextCursor = r.nextCursor;
    } catch (e) {
      error = `레지스트리 검색 실패: ${errMsg(e)}`;
    }
    res.type('html').send(pp.marketplacePage({ q, entries, nextCursor, error, registrySource: registry.source, devices: targetDevices(userId), selectedDevice: device, csrf: sessions.csrfToken(req) }));
  });

  app.get('/brc/marketplace/install', requireLogin, async (req, res) => {
    const userId = userOf(req);
    const name = typeof req.query.name === 'string' ? req.query.name : '';
    const device = typeof req.query.device === 'string' ? req.query.device.slice(0, 200) : undefined;
    let entry: RegistryEntry | null = null;
    let error: string | undefined;
    try { entry = await registry.get(name); } catch (e) { error = `레지스트리 조회 실패: ${errMsg(e)}`; }
    if (!entry && !error) error = 'MCP 레지스트리에 해당 서버가 없습니다.';
    res.status(entry ? 200 : 404).type('html').send(pp.installPage({ csrf: sessions.csrfToken(req), devices: targetDevices(userId), selectedDevice: device, entry: entry ?? undefined, error }));
  });

  /* ---------- AI requests ---------- */
  app.get('/brc/plugins/request', requireLogin, async (req, res) => {
    const userId = userOf(req);
    const r = store.getPluginRequest(typeof req.query.id === 'string' ? req.query.id : '');
    if (!r || r.user_id !== userId) return res.status(404).type('html').send(pages.messagePage('요청 없음', '알 수 없는 플러그인 요청입니다.', false));
    if (r.status !== 'pending') return res.status(409).type('html').send(pages.messagePage('처리된 요청', `요청 상태: ${r.status}.`, false));
    const base = { csrf: sessions.csrfToken(req), devices: targetDevices(userId), selectedDevice: r.device_id ?? undefined, request: r };
    if (r.registry_name) {
      let entry: RegistryEntry | null = null;
      let error: string | undefined;
      try { entry = await registry.get(r.registry_name); } catch (e) { error = `레지스트리 조회 실패: ${errMsg(e)}`; }
      if (!entry && !error) error = `${r.registry_name} is no longer in the MCP Registry.`;
      return res.type('html').send(pp.installPage({ ...base, entry: entry ?? undefined, error }));
    }
    res.type('html').send(pp.installPage({ ...base, custom: { type: r.custom_type ?? 'npm', spec: r.custom_spec ?? '', pluginId: r.plugin_id ?? undefined } }));
  });

  app.post('/brc/plugins/request/reject', requireLogin, requireCsrf, (req, res) => {
    const userId = userOf(req);
    const id = one(req.body as Body, 'id');
    const r = store.getPluginRequest(id);
    if (!r || r.user_id !== userId) return res.status(404).type('html').send(pages.messagePage('요청 없음', '알 수 없는 플러그인 요청입니다.', false));
    const ok = store.setPluginRequestStatus(id, 'rejected', 'rejected by owner', ['pending']);
    if (ok) {
      audit(userId, r.device_id, `plugin.reject(${(r.plugin_id ?? r.registry_name ?? r.custom_type ?? '?').slice(0, 60)})`, true, 0, null, id);
      log('info', `admin: rejected plugin request ${id}`);
    }
    back(res, null, ok ? '플러그인 요청을 거부했습니다.' : `이미 처리된 요청입니다: ${r.status}.`, ok);
  });

  /* ---------- install ---------- */
  app.post('/brc/plugins/install', requireLogin, requireCsrf, async (req, res) => {
    const userId = userOf(req);
    const b = req.body as Body;
    const fail = (status: number, msg: string) => res.status(status).type('html').send(pp.installResultPage('설치 실패', [], `${msg} 이전 화면에서 수정하세요.`));

    let request: PluginRequestRow | undefined;
    const requestId = one(b, 'request_id');
    if (requestId) {
      request = store.getPluginRequest(requestId);
      if (!request || request.user_id !== userId) return fail(404, '알 수 없는 플러그인 요청입니다.');
      if (request.status !== 'pending') return fail(409, `이미 처리된 요청입니다: ${request.status}.`);
    }

    const deviceIds = [...new Set(many(b, 'device_id'))].slice(0, 20);
    if (!deviceIds.length) return fail(400, '온라인 기기를 한 대 이상 선택하세요.');
    const targets: { id: string; name: string }[] = [];
    for (const id of deviceIds) {
      const t = ownedOnline(userId, id);
      if ('error' in t) return fail(400, t.error ?? '등록되지 않은 기기입니다.');
      targets.push({ id, name: t.dev.name });
    }

    let definition: PluginDefinition;
    let env: Record<string, string>;
    try {
      const source = one(b, 'source');
      if (source === 'registry') {
        const entry = await registry.get(one(b, 'registry_name'));
        if (!entry) throw new Error('MCP 레지스트리에 해당 서버가 없습니다.');
        const v = registryValues(b);
        ({ definition, env } = buildDefinition(entry, { pluginId: one(b, 'plugin_id').trim(), name: one(b, 'name').trim(), env: v.env, headers: v.header, vars: v.var, args: v.arg }));
      } else if (source === 'custom') {
        const src = parseCustomSpec(one(b, 'custom_type'), one(b, 'custom_spec'));
        const id = one(b, 'plugin_id').trim() || pluginIdForSource(src);
        definition = { id, name: one(b, 'name').trim() || id, source: src, origin: 'user', enabled: true };
        env = {};
      } else {
        throw new Error('알 수 없는 플러그인 출처입니다.');
      }
      if (!PLUGIN_ID_RE.test(definition.id)) throw new Error('Plugin id must be 1-64 chars of a-z, 0-9 and "-".');
      env = { ...env, ...extraEnv(b) };
      const bad = validatePluginDefinition(definition) ?? validateEnv(env);
      if (bad) throw new Error(bad);
    } catch (e) {
      return fail(400, `${errMsg(e)}.`);
    }

    for(const target of targets){const t=ownedOnline(userId,target.id);if('error' in t)return fail(409,t.error??'등록 상태가 변경되었습니다.');}
    if (request) {
      if (!store.setPluginRequestStatus(request.id, 'approved', null, ['pending'])) return fail(409, '요청이 이미 처리되었습니다.');
      audit(userId, request.device_id, `plugin.approve(${definition.id})`, true, 0, null, request.id);
    }
    log('info', `admin: install plugin ${definition.id} (${definition.source.type}) on ${targets.map((t) => t.id).join(', ')}${request ? ` for request ${request.id}` : ''}`);

    const tool = `plugin.install(${definition.id})`;
    const runs = targets.map((t) => {
      const t0 = Date.now();
      const p = hub.pluginAdmin(t.id, { action: 'install', plugin: definition, env }, INSTALL_MAX_MS)
        .then((r) => { audit(userId, t.id, tool, r.ok, Date.now() - t0, r.ok ? null : r.error ?? 'failed', request?.id ?? null); return r; })
        .catch((e): PluginAdminOutcome => { audit(userId, t.id, tool, false, Date.now() - t0, adminErrorText(e), request?.id ?? null); return { ok: false, error: adminErrorText(e) }; });
      return { t, p };
    });
    // The request's final status is recorded when every device finished, even after the page returned.
    if (request) {
      const rid = request.id;
      void Promise.all(runs.map((r) => r.p)).then((outs) => {
        const failed = outs.map((o, i) => (o.ok ? null : `${targets[i].name}: ${o.error ?? 'failed'}`)).filter(Boolean);
        store.setPluginRequestStatus(rid, failed.length ? 'failed' : 'installed', failed.length ? failed.join('; ') : `installed as ${definition.id}`, ['approved']);
      });
    }
    const waited = await Promise.all(runs.map(({ t, p }) => Promise.race([
      p.then((o) => ({ device: t.name, ok: o.ok, message: o.ok ? `설치됨${o.plugin?.status && o.plugin.status !== 'installed' ? ` (${o.plugin.status})` : ''}` : o.error ?? 'failed' })),
      new Promise<pp.InstallOutcomeView>((r) => { const tm = setTimeout(() => r({ device: t.name, ok: true, message: '기기에서 설치 중입니다. 관리 화면에서 상태를 확인하세요.' }), INSTALL_PAGE_WAIT_MS); tm.unref?.(); }),
    ])));
    res.type('html').send(pp.installResultPage(`${definition.name} (${definition.id})`, waited));
  });

  /* ---------- enable / disable / remove / refresh ---------- */
  app.post('/brc/plugins/action', requireLogin, requireCsrf, async (req, res) => {
    const userId = userOf(req);
    const b = req.body as Body;
    const deviceId = one(b, 'device_id');
    const pluginId = one(b, 'plugin_id');
    const action = one(b, 'action') as PluginAdminAction;
    if (!['enable', 'disable', 'remove', 'refresh'].includes(action)) return back(res, deviceId, '지원하지 않는 작업입니다.', false);
    if (!PLUGIN_ID_RE.test(pluginId)) return back(res, deviceId, '플러그인 ID가 올바르지 않습니다.', false);
    const t = ownedOnline(userId, deviceId);
    if ('error' in t) return back(res, null, t.error ?? '등록되지 않은 기기입니다.', false);
    const t0 = Date.now();
    try {
      const r = await hub.pluginAdmin(deviceId, { action, pluginId }, action === 'refresh' ? 90_000 : ACTION_WAIT_MS);
      audit(userId, deviceId, `plugin.${action}(${pluginId})`, r.ok, Date.now() - t0, r.ok ? null : r.error ?? 'failed');
      log('info', `admin: ${action} plugin ${pluginId} on ${deviceId}: ${r.ok ? 'ok' : 'failed'}`);
      back(res, deviceId, r.ok ? `${pluginId}: ${({enable:'활성화',disable:'비활성화',remove:'삭제',refresh:'도구 새로고침'} as Record<string,string>)[action]} 완료${action === 'refresh' && r.plugin?.toolCount !== undefined ? ` (도구 ${r.plugin.toolCount}개)` : ''}.` : `${pluginId}: ${r.error ?? 'failed'}`, r.ok);
    } catch (e) {
      audit(userId, deviceId, `plugin.${action}(${pluginId})`, false, Date.now() - t0, adminErrorText(e));
      back(res, deviceId, `${pluginId}: ${adminErrorText(e)}`, false);
    }
  });

  /* ---------- env ---------- */
  app.post('/brc/plugins/env', requireLogin, requireCsrf, async (req, res) => {
    const userId = userOf(req);
    const b = req.body as Body;
    const deviceId = one(b, 'device_id');
    const pluginId = one(b, 'plugin_id');
    if (!PLUGIN_ID_RE.test(pluginId)) return back(res, deviceId, '플러그인 ID가 올바르지 않습니다.', false);
    const t = ownedOnline(userId, deviceId);
    if ('error' in t) return back(res, null, t.error ?? '등록되지 않은 기기입니다.', false);
    let env: Record<string, string>;
    const unsetEnv: string[] = [];
    try {
      env = extraEnv(b);
      for (const key of Object.keys(b)) {
        let m = key.match(/^set_(.+)$/);
        if (m && ENV_NAME_RE.test(m[1]) && one(b, key) !== '') env[m[1]] = one(b, key);
        m = key.match(/^unset_(.+)$/);
        if (m && ENV_NAME_RE.test(m[1])) unsetEnv.push(m[1]);
      }
      for (const k of unsetEnv) delete env[k];
      const bad = validateEnv(env);
      if (bad) throw new Error(bad);
    } catch (e) {
      return back(res, deviceId, errMsg(e), false);
    }
    if (!Object.keys(env).length && !unsetEnv.length) return back(res, deviceId, '변경할 내용이 없습니다.', true);
    const t0 = Date.now();
    try {
      const r = await hub.pluginAdmin(deviceId, { action: 'set_env', pluginId, env, unsetEnv }, ACTION_WAIT_MS);
      // Audit only the variable names, never values.
      audit(userId, deviceId, `plugin.set_env(${pluginId})`, r.ok, Date.now() - t0, r.ok ? null : r.error ?? 'failed');
      log('info', `admin: set_env plugin ${pluginId} on ${deviceId} keys=[${Object.keys(env).join(',')}] unset=[${unsetEnv.join(',')}]`);
      back(res, deviceId, r.ok ? `${pluginId}: 환경 변수 변경 완료 (설정 ${Object.keys(env).length}개, 삭제 ${unsetEnv.length}개).` : `${pluginId}: ${r.error ?? 'failed'}`, r.ok);
    } catch (e) {
      audit(userId, deviceId, `plugin.set_env(${pluginId})`, false, Date.now() - t0, adminErrorText(e));
      back(res, deviceId, `${pluginId}: ${adminErrorText(e)}`, false);
    }
  });

  return { adminSections, flash };
}
