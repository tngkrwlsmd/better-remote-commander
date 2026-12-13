import http from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { Transform } from 'node:stream';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { createArcMultiplexer } from './multiplexer.mjs';
import { createDatabaseResolver,loadKey,validDeviceId } from './resolver.mjs';

const SCOPE = 'mcp:tools';
const MAX_BODY = 32 * 1024 * 1024;
const REQUEST_HEADERS = ['accept','content-type','content-length','mcp-protocol-version','last-event-id','cache-control','user-agent'];
const RESPONSE_HEADERS = ['content-type','content-length','mcp-protocol-version','cache-control','retry-after','vary'];
const TYPES = {
  phone: {prefix:'/arc', name:'Android Remote Control (ARC)'},
  emulator: {prefix:'/arc-emulator', name:'Android Remote Control (ARC) Emulator'}
};
const sha = value => createHash('sha256').update(value).digest('hex');
const validId = value => typeof value === 'string' && value.length > 0 && value.length <= 1024 && /^[\x21-\x7e]+$/.test(value);
function json(res,status,body,headers={}) {
  res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});
  res.end(JSON.stringify(body));
}
export function verifyToken(dbPath,audience,auth,now=Date.now()) {
  const match = typeof auth === 'string' && /^Bearer (brc_at_[A-Za-z0-9_-]{32,256})$/i.exec(auth);
  if (!match) return {status:401,error:'invalid_token'};
  const db = new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
  try {
    const row = db.prepare("SELECT user_id,client_id,scopes,resource,expires_at,revoked FROM tokens WHERE token_hash=? AND kind='access'").get(sha(match[1]));
    if (!row || row.revoked !== 0 || !Number.isSafeInteger(row.expires_at) || row.expires_at <= now || row.resource !== audience)
      return {status:401,error:'invalid_token'};
    if (typeof row.user_id !== 'string' || !row.user_id || typeof row.client_id !== 'string' || !row.client_id ||
        typeof row.scopes !== 'string' || !row.scopes.split(/\s+/).includes(SCOPE)) return {status:403,error:'insufficient_scope'};
    return {status:200,userId:row.user_id,clientId:row.client_id};
  } finally { db.close(); }
}

export function createUnifiedGateway({
  dbPath, publicBase, resolveBackend, maxConnections=128, maxSessions=4096,
  perUserSessions=64, sessionTtlMs=24*60*60*1000, clock=Date.now, multiplex
}) {
  const base = new URL(publicBase).origin;
  if (typeof resolveBackend!=='function') throw new Error('missing resolver');
  const sessions = new Map();
  const paths = new Map();
  for (const [type,config] of Object.entries(TYPES)) {
    const audience = base+config.prefix+'/mcp';
    const metadataPath = '/.well-known/oauth-protected-resource'+config.prefix+'/mcp';
    const route = {type,audience,resourcePath:config.prefix+'/mcp',metadata:base+metadataPath,name:config.name};
    paths.set(config.prefix+'/mcp',{...route,metadataOnly:false});
    paths.set(config.prefix,{...route,metadataOnly:true});
    paths.set(config.prefix+'/',{...route,metadataOnly:true});
    paths.set(metadataPath,{...route,metadataOnly:true});
    paths.set('/metadata/'+type,{...route,metadataOnly:true});
  }
  const clean = () => {
    const now=clock();
    for(const [id,s] of sessions) if(now-s.touched>=sessionTtlMs && s.active===0) sessions.delete(id);
  };
  const server = http.createServer({maxHeaderSize:16384},(req,res)=>{
    let url;
    try { url=new URL(req.url??'/', 'http://127.0.0.1'); } catch { return json(res,400,{error:'invalid_request'}); }
    const route=paths.get(url.pathname);
    if(!route) return json(res,404,{error:'not_found'});
    if(route.metadataOnly) {
      if(req.method!=='GET') return json(res,405,{error:'method_not_allowed'},{Allow:'GET'});
      return json(res,200,{resource:route.audience,authorization_servers:[base],scopes_supported:[SCOPE],resource_name:route.name});
    }
    if(multiplex && route.resourcePath==='/arc/mcp') {
      void multiplex(req,res,route).catch(()=>{if(!res.headersSent)json(res,500,{error:'gateway_error'});else res.destroy();});
      return;
    }
    if(!['GET','POST','DELETE'].includes(req.method??'')) return json(res,405,{error:'method_not_allowed'},{Allow:'GET, POST, DELETE'});
    if(req.headers.origin && req.headers.origin!==base) return json(res,403,{error:'invalid_origin'});
    let auth;
    try {auth=verifyToken(dbPath,route.audience,req.headers.authorization,clock());}
    catch {return json(res,503,{error:'authorization_unavailable'});}
    if(auth.status!==200) return json(res,auth.status,{error:auth.error},{'WWW-Authenticate':`Bearer error="${auth.error}", scope="${SCOPE}", resource_metadata="${route.metadata}"`});
    const selected=url.searchParams.getAll('device_id');
    if(selected.length>1 || (selected.length===1 && !validDeviceId(selected[0])))return json(res,400,{error:'invalid_device_id'});
    const publicId=req.headers['mcp-session-id'];
    clean();
    let session;
    if(publicId!==undefined) {
      if(!validId(publicId)) return json(res,400,{error:'invalid_session_id'});
      session=sessions.get(publicId);
      if(!session || session.userId!==auth.userId || session.clientId!==auth.clientId || session.resourcePath!==route.resourcePath ||
         (selected.length && selected[0]!==session.deviceId))return json(res,404,{error:'session_not_found'});
    }
    let backend;
    try {backend=resolveBackend(auth.userId,route.resourcePath,selected[0]??session?.deviceId);}
    catch {return json(res,503,{error:'backend_configuration_unavailable'});}
    if(!backend) return json(res,session?404:403,{error:session?'session_not_found':'device_not_registered'});
    if(!validDeviceId(backend.deviceId))return json(res,503,{error:'backend_configuration_unavailable'});
    // The selector is for the gateway only, not the Android server.
    if(selected.length)url.searchParams.delete('device_id');
    if(typeof backend.token!=='string' || !backend.token || /[\r\n]/.test(backend.token)) return json(res,503,{error:'backend_configuration_unavailable'});
    const size=Number(req.headers['content-length']??0);
    if(!Number.isSafeInteger(size)||size<0||size>MAX_BODY) return json(res,413,{error:'request_too_large'});
    const owner=JSON.stringify([auth.userId,auth.clientId,route.resourcePath,backend.deviceId,backend.host,backend.port,sha(backend.token)]);
    if(session) {
      if(session.owner!==owner)return json(res,404,{error:'session_not_found'});
      session.touched=clock(); session.active++;
    }
    let assignedId;
    let finished=false;
    const finish=()=>{
      if(finished)return;
      finished=true;
      if(session){session.active=Math.max(0,session.active-1);session.touched=clock();}
    };
    res.once('finish',finish);
    res.once('close',finish);
    const headers={authorization:'Bearer '+backend.token};
    for(const n of REQUEST_HEADERS) if(req.headers[n]!==undefined) headers[n]=req.headers[n];
    if(session) headers['mcp-session-id']=session.upstream;
    let upstream;
    try {
      upstream=http.request({hostname:backend.host,port:backend.port,path:'/mcp'+url.search,method:req.method,headers},incoming=>{
        upstream.setTimeout(0);
        const status=incoming.statusCode??502;
        if(status===401||status===403){incoming.resume();return json(res,502,{error:'arc_authentication_failed'});}
        if(session&&(status===404||(req.method==='DELETE'&&status>=200&&status<300))) sessions.delete(publicId);
        const out={};
        for(const n of RESPONSE_HEADERS) if(incoming.headers[n]!==undefined) out[n]=incoming.headers[n];
        const returned=incoming.headers['mcp-session-id'];
        if(returned!==undefined && status>=200 && status<300){
          if(!validId(returned) || (session && returned!==session.upstream) || (!session && req.method!=='POST')){
            incoming.destroy();return json(res,502,{error:'invalid_upstream_session'});
          }
          if(!session){
            clean();
            let userCount=0;
            for(const s of sessions.values())if(s.userId===auth.userId)userCount++;
            if(sessions.size>=maxSessions||userCount>=perUserSessions){incoming.destroy();return json(res,503,{error:'session_capacity_exceeded'});}
            assignedId=randomUUID();
            session={owner,userId:auth.userId,clientId:auth.clientId,resourcePath:route.resourcePath,deviceId:backend.deviceId,upstream:returned,touched:clock(),active:1};
            sessions.set(assignedId,session);
          }
          // Never expose an upstream session identifier.
          out['mcp-session-id']=publicId??assignedId;
        }
        res.writeHead(status,out);
        incoming.on('error',()=>{if(assignedId)sessions.delete(assignedId);res.destroy();});
        incoming.pipe(res);
      });
    } catch {finish();return json(res,502,{error:'arc_unavailable'});}
    let seen=0;
    const limiter=new Transform({transform(chunk,_enc,cb){seen+=chunk.length;if(seen>MAX_BODY)cb(new Error('request_too_large'));else cb(null,chunk);}});
    limiter.on('error',()=>{upstream.destroy();if(!res.headersSent)json(res,413,{error:'request_too_large'});else res.destroy();});
    upstream.setTimeout(120000,()=>upstream.destroy(new Error('upstream_timeout')));
    upstream.on('error',()=>{if(assignedId)sessions.delete(assignedId);if(!res.headersSent)json(res,502,{error:'arc_unavailable'});else res.destroy();});
    req.on('aborted',()=>upstream.destroy());
    req.on('error',()=>upstream.destroy());
    res.on('close',()=>{if(!res.writableEnded)upstream.destroy();});
    req.pipe(limiter).pipe(upstream);
  });
  server.headersTimeout=15000;
  server.requestTimeout=120000;
  server.maxConnections=maxConnections;
  server.on('clientError',(_err,socket)=>socket.destroy());
  return server;
}

if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
  const port=Number(process.env.ARC_GATEWAY_PORT??8889);
  const dbPath='/data/relay.sqlite';
  const resolveBackend=createDatabaseResolver(dbPath,loadKey('/arc-key/key'));
  const db=new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
  try {
    for(const row of db.prepare('SELECT g.user_id,g.resource_path,g.device_id FROM arc_device_grants g JOIN arc_devices d ON d.device_id=g.device_id AND d.user_id=g.user_id WHERE d.enabled=1').all())
      if(!resolveBackend(row.user_id,row.resource_path,row.device_id))throw Error('invalid ARC grant');
  } finally {db.close();}
  const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url),'utf8'));
  const listDevices=(userId,path)=>{
    const d=new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
    try{return d.prepare('SELECT d.device_id,d.name FROM arc_devices d JOIN arc_device_grants g ON d.device_id=g.device_id AND d.user_id=g.user_id WHERE g.user_id=? AND g.resource_path=? AND d.enabled=1 ORDER BY d.name').all(userId,path);}
    finally{d.close();}
  };
  const multiplex=createArcMultiplexer({catalog,listDevices,resolveBackend,verify:(audience,auth,now)=>verifyToken(dbPath,audience,auth,now)});
  createUnifiedGateway({
    dbPath,
    multiplex,
    publicBase:'https://relay.example.invalid',
    resolveBackend
  }).listen(port,'127.0.0.1',()=>console.log('Unified ARC gateway listening on loopback:'+port));
}
