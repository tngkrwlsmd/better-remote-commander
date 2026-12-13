import http from 'node:http';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createReverseHub } from './reverse-hub.mjs';
import { createArcMcp } from './mcp.mjs';
import { publishArcStatus } from './status-snapshot.mjs';

const SCOPE = 'mcp:tools';
const sha = value => createHash('sha256').update(value).digest('hex');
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

export function createArcRelay({dbPath,publicBase,catalog,WebSocketServer,reverseHub,clock=Date.now,maxConnections=128,mcpOptions={}}){
 const base=new URL(publicBase).origin;
 const hub=reverseHub??createReverseHub({dbPath,WebSocketServer,publicBase:base});
 const metadataPath='/.well-known/oauth-protected-resource/arc/mcp';
 const route={audience:base+'/arc/mcp',metadata:base+metadataPath};
 const mcp=createArcMcp({catalog,listDevices:hub.list,resolveDevice:hub.resolve,invoke:hub.invoke,verify:(audience,auth,now)=>verifyToken(dbPath,audience,auth,now),clock,...mcpOptions});
 const server=http.createServer({maxHeaderSize:16384},(req,res)=>{
  let path;
  try{path=new URL(req.url??'/','http://127.0.0.1').pathname;}catch{return json(res,400,{error:'invalid_request'});}
  if(path==='/health'){
   if(req.method!=='GET')return json(res,405,{error:'method_not_allowed'},{Allow:'GET'});
   return json(res,200,{ok:true});
  }
  if(path===metadataPath||path==='/arc'||path==='/arc/'){
   if(req.method!=='GET')return json(res,405,{error:'method_not_allowed'},{Allow:'GET'});
   return json(res,200,{resource:route.audience,authorization_servers:[base],scopes_supported:[SCOPE],resource_name:'Android Remote Control (ARC)'});
  }
  if(path!=='/arc/mcp')return json(res,404,{error:'not_found'});
  void mcp(req,res,route).catch(()=>{if(!res.headersSent)json(res,500,{error:'relay_error'});else res.destroy();});
 });
 server.headersTimeout=15000;
 server.requestTimeout=120000;
 server.maxConnections=maxConnections;
 server.on('clientError',(_err,socket)=>socket.destroy());
 hub.attach(server);
 return {server,hub};
}

if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 const port=Number(process.env.ARC_RELAY_PORT??8889);
 const publicBase=process.env.ARC_PUBLIC_ORIGIN??'https://relay.example.invalid';
 const dbPath='/data/relay.sqlite';
 const catalog=JSON.parse(readFileSync(new URL('./android-tools.json',import.meta.url),'utf8'));
 const {WebSocketServer}=createRequire('/app/package.json')('ws');
 const {server,hub}=createArcRelay({dbPath,publicBase,catalog,WebSocketServer});
 const stop=publishArcStatus(dbPath,hub);
 server.once('close',stop);
 server.listen(port,'127.0.0.1',()=>console.log('ARC Relay listening on loopback:'+port));
}
