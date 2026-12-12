import http from 'node:http';
import { readFileSync } from 'node:fs';
import { Transform } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { checkToken } from './gateway.mjs';
import { createRegistryResolver } from './resolver.mjs';

const MAX_BODY = 32 * 1024 * 1024;
const SCOPE = 'mcp:tools';
const REQUEST_HEADERS = ['accept', 'content-type', 'content-length', 'mcp-session-id', 'mcp-protocol-version', 'last-event-id', 'cache-control', 'user-agent'];
const RESPONSE_HEADERS = ['content-type', 'content-length', 'mcp-session-id', 'mcp-protocol-version', 'cache-control', 'retry-after', 'vary'];
const PUBLIC_BASE = 'https://relay.example.invalid';
const RESOURCE_PATHS = new Set(['/arc-emulator/mcp', '/mcp']);
const METADATA_PATH = '/.well-known/oauth-protected-resource/arc-emulator/mcp';

function json(res, status, data, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
}

export function createEmulatorGateway({ dbPath, ownerId, tokenPath, publicBase = PUBLIC_BASE, upstreamHost = '100.74.24.113', upstreamPort = 18081, resolveBackend }) {
  if (!resolveBackend && !ownerId) throw new Error('Missing gateway owner configuration');
  const audience = publicBase + '/arc-emulator/mcp';
  const metadata = publicBase + METADATA_PATH;
  const corsOrigin = new URL(publicBase).origin;
  const server = http.createServer({ maxHeaderSize: 16384 }, (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && (url.pathname === '/metadata' || url.pathname === METADATA_PATH)) {
      return json(res, 200, {
        resource: audience,
        authorization_servers: [publicBase],
        scopes_supported: [SCOPE],
        resource_name: 'Android Remote Control (ARC) Emulator'
      });
    }
    if (!RESOURCE_PATHS.has(url.pathname)) return json(res, 404, { error: 'not_found' });
    if (!['GET', 'POST', 'DELETE'].includes(req.method ?? '')) return json(res, 405, { error: 'method_not_allowed' }, { Allow: 'GET, POST, DELETE' });
    if (req.headers.origin && req.headers.origin !== corsOrigin) return json(res, 403, { error: 'invalid_origin' });

    let auth;
    try {
      auth = checkToken(dbPath, resolveBackend ? null : ownerId, audience, req.headers.authorization);
    } catch {
      return json(res, 503, { error: 'authorization_unavailable' });
    }
    if (auth.status !== 200) {
      return json(res, auth.status, { error: auth.error }, {
        'WWW-Authenticate': 'Bearer error="' + auth.error + '", scope="' + SCOPE + '", resource_metadata="' + metadata + '"'
      });
    }

    let backend;
    try {
      backend = resolveBackend ? resolveBackend(auth.userId) : {host:upstreamHost,port:upstreamPort,token:readFileSync(tokenPath,'utf8').trim()};
    } catch { return json(res,503,{error:'emulator_not_configured'}); }
    if (!backend) return json(res,403,{error:'device_not_registered'});
    if (!backend.token || /[\r\n]/.test(backend.token)) return json(res,503,{error:'emulator_not_configured'});

    const size = Number(req.headers['content-length'] ?? 0);
    if (!Number.isSafeInteger(size) || size < 0 || size > MAX_BODY) return json(res, 413, { error: 'request_too_large' });
    const headers = { authorization: 'Bearer ' + backend.token };
    for (const name of REQUEST_HEADERS) if (req.headers[name] !== undefined) headers[name] = req.headers[name];

    const upstream = http.request({
      hostname: backend.host,
      port: backend.port,
      path: '/mcp' + url.search,
      method: req.method,
      headers
    }, incoming => {
      upstream.setTimeout(0);
      console.log('ARC emulator OAuth authorized upstream response: ' + req.method + ' ' + incoming.statusCode);
      if ([401, 403].includes(incoming.statusCode)) {
        incoming.resume();
        return json(res, 502, { error: 'arc_authentication_failed' });
      }
      const out = {};
      for (const name of RESPONSE_HEADERS) if (incoming.headers[name] !== undefined) out[name] = incoming.headers[name];
      res.writeHead(incoming.statusCode ?? 502, out);
      incoming.on('error', () => res.destroy());
      incoming.pipe(res);
    });

    let seen = 0;
    const limiter = new Transform({
      transform(chunk, encoding, callback) {
        seen += chunk.length;
        if (seen > MAX_BODY) callback(new Error('request_too_large'));
        else callback(null, chunk);
      }
    });
    limiter.on('error', () => {
      upstream.destroy();
      if (!res.headersSent) json(res, 413, { error: 'request_too_large' });
      else res.destroy();
    });
    upstream.setTimeout(120000, () => upstream.destroy(new Error('upstream_timeout')));
    upstream.on('error', () => {
      if (!res.headersSent) json(res, 502, { error: 'arc_unavailable' });
      else res.destroy();
    });
    req.on('aborted', () => upstream.destroy());
    req.on('error', () => upstream.destroy());
    res.on('close', () => { if (!res.writableEnded) upstream.destroy(); });
    req.pipe(limiter).pipe(upstream);
  });

  server.headersTimeout = 15000;
  server.requestTimeout = 120000;
  server.maxConnections = 64;
  server.on('clientError', (_error, socket) => socket.destroy());
  return server;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const server = createEmulatorGateway({dbPath:'/data/relay.sqlite',resolveBackend:createRegistryResolver('/gateway/routes')});
  server.listen(8890,'127.0.0.1',()=>console.log('ARC emulator OAuth gateway listening on loopback:8890'));
}
