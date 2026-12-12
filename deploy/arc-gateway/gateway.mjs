import http from 'node:http';
import { createRegistryResolver } from './resolver.mjs';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { Transform } from 'node:stream';
import { pathToFileURL } from 'node:url';

const MAX_BODY = 32 * 1024 * 1024;
const SCOPE = 'mcp:tools';
const REQUEST_HEADERS = ['accept','content-type','content-length','mcp-session-id','mcp-protocol-version','last-event-id','cache-control','user-agent'];
const RESPONSE_HEADERS = ['content-type','content-length','mcp-session-id','mcp-protocol-version','cache-control','retry-after','vary'];

export function checkToken(dbPath, ownerId, audience, auth, now=Date.now()) {
  const match = typeof auth === 'string' && /^Bearer (brc_at_[A-Za-z0-9_-]{32,256})$/i.exec(auth);
  if (!match) return {status:401,error:'invalid_token'};
  const db = new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
  try {
    const row=db.prepare("SELECT user_id,scopes,resource,expires_at,revoked FROM tokens WHERE token_hash=? AND kind='access'").get(createHash('sha256').update(match[1]).digest('hex'));
    if (!row || row.revoked !== 0 || !Number.isSafeInteger(row.expires_at) || row.expires_at<=now || row.resource!==audience)
      return {status:401,error:'invalid_token'};
    if ((ownerId != null && row.user_id!==ownerId) || typeof row.user_id !== 'string' || !row.user_id || !row.scopes.split(/\s+/).includes(SCOPE))
      return {status:403,error:'insufficient_scope'};
    return {status:200,userId:row.user_id};
  } finally { db.close(); }
}
function json(res,status,data,headers={}) {
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers});
  res.end(JSON.stringify(data));
}
export function createGateway({dbPath,ownerId,arcToken,publicBase,upstreamHost='127.0.0.1',upstreamPort=8081,resolveBackend}) {
  if (!resolveBackend && (!ownerId || !arcToken || /[\r\n]/.test(arcToken))) throw new Error('Missing or invalid gateway configuration');
  const audience=publicBase+'/arc/mcp', metadata=publicBase+'/.well-known/oauth-protected-resource/arc/mcp';
  const corsOrigin=new URL(publicBase).origin;
  const server=http.createServer({maxHeaderSize:16384},(req,res)=>{
    const url=new URL(req.url??'/', 'http://127.0.0.1');
    if (req.method==='GET' && ['/metadata','/.well-known/oauth-protected-resource/arc/mcp','/'].includes(url.pathname)) {
      return json(res,200,{resource:audience,authorization_servers:[publicBase],scopes_supported:[SCOPE],resource_name:'Android Remote Control (ARC)'});
    }
    if (url.pathname!=='/mcp' && url.pathname!=='/arc/mcp') return json(res,404,{error:'not_found'});
    if (!['GET','POST','DELETE'].includes(req.method??'')) return json(res,405,{error:'method_not_allowed'},{Allow:'GET, POST, DELETE'});
    if (req.headers.origin && req.headers.origin!==corsOrigin) return json(res,403,{error:'invalid_origin'});
    let auth;
    try { auth=checkToken(dbPath,resolveBackend ? null : ownerId,audience,req.headers.authorization); }
    catch { return json(res,503,{error:'authorization_unavailable'}); }
    if (auth.status!==200) return json(res,auth.status,{error:auth.error},{'WWW-Authenticate':`Bearer error="${auth.error}", scope="${SCOPE}", resource_metadata="${metadata}"`});
    let backend;
    try { backend=resolveBackend ? resolveBackend(auth.userId) : {host:upstreamHost,port:upstreamPort,token:arcToken}; }
    catch { return json(res,503,{error:'backend_configuration_unavailable'}); }
    if (!backend) return json(res,403,{error:'device_not_registered'});
    const size=Number(req.headers['content-length']??0);
    if (!Number.isSafeInteger(size)||size<0||size>MAX_BODY) return json(res,413,{error:'request_too_large'});
    const headers={authorization:'Bearer '+backend.token};
    for (const n of REQUEST_HEADERS) if (req.headers[n]!==undefined) headers[n]=req.headers[n];
    const upstream=http.request({hostname:backend.host,port:backend.port,path:'/mcp'+url.search,method:req.method,headers},incoming=>{
      upstream.setTimeout(0);
      console.log('ARC OAuth authorized upstream response: '+req.method+' '+incoming.statusCode);
      if ([401,403].includes(incoming.statusCode)) { incoming.resume(); return json(res,502,{error:'arc_authentication_failed'}); }
      const out={};
      for(const n of RESPONSE_HEADERS) if(incoming.headers[n]!==undefined) out[n]=incoming.headers[n];
      res.writeHead(incoming.statusCode??502,out);
      incoming.on('error',()=>res.destroy());
      incoming.pipe(res);
    });
    let seen=0;
    const limiter=new Transform({transform(chunk,enc,cb){seen+=chunk.length;if(seen>MAX_BODY) cb(new Error('request_too_large'));else cb(null,chunk);}});
    limiter.on('error',()=>{upstream.destroy();if(!res.headersSent)json(res,413,{error:'request_too_large'});else res.destroy();});
    upstream.setTimeout(120000,()=>upstream.destroy(new Error('upstream_timeout')));
    upstream.on('error',()=>{if(!res.headersSent)json(res,502,{error:'arc_unavailable'});else res.destroy();});
    req.on('aborted',()=>upstream.destroy());
    req.on('error',()=>upstream.destroy());
    res.on('close',()=>{if(!res.writableEnded)upstream.destroy();});
    req.pipe(limiter).pipe(upstream);
  });
  server.headersTimeout=15000; server.requestTimeout=120000; server.maxConnections=64;
  server.on('clientError',(_err,socket)=>socket.destroy());
  return server;
}
if (import.meta.url===pathToFileURL(process.argv[1]??'').href) {
  const dbPath='/data/relay.sqlite';
  createGateway({dbPath,publicBase:'https://relay.example.invalid',resolveBackend:createRegistryResolver('/gateway/routes')}).listen(8889,'127.0.0.1',()=>console.log('ARC OAuth gateway listening on loopback'));
}
