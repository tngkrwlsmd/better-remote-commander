import { request, createServer, type Server } from 'node:http';
import { chmodSync, lstatSync, unlinkSync } from 'node:fs';
import { createConnection } from 'node:net';

export type ArcAuthOperation = 'ping'|'access'|'oauthUsed'|'apiKey'|'deviceToken'|'device'|'devices'|'allDevices'|'mumuNavigate'|'boundNavigate'|'unregisterReady'|'unregister'|'arcUsersPending'|'arcUserAck';
export type ArcAuthQuery = {op:ArcAuthOperation; args:string[]};
const lengths:Record<ArcAuthOperation,number>={ping:0,access:1,oauthUsed:1,apiKey:1,deviceToken:1,device:2,devices:1,allDevices:0,mumuNavigate:3,boundNavigate:3,unregisterReady:0,unregister:3,arcUsersPending:0,arcUserAck:2};
export function validArcAuthQuery(v:unknown):v is ArcAuthQuery {
  if(!v||typeof v!=='object')return false;
  const q=v as ArcAuthQuery;
  if(!Object.hasOwn(lengths,q.op)||!Array.isArray(q.args)||q.args.length!==lengths[q.op])return false;
  if(q.op==='unregister'){
    const [action,credential,body]=q.args;
    if(typeof action!=='string'||typeof credential!=='string'||typeof body!=='string'||body.length>2048)return false;
    return action==='ack'?/^unreg_[A-Za-z0-9_-]{43}$/.test(credential):
      (action==='status'||action==='begin')&&/^arc_dev_[A-Za-z0-9_-]{43}$/.test(credential);
  }
  if(q.op==='arcUserAck')return /^[A-Za-z0-9_-]{8,128}$/.test(q.args[0])&&['synced','conflict','rejected'].includes(q.args[1]);
  if(q.op==='boundNavigate')return q.args.every(x=>typeof x==='string')&&/^[A-Za-z0-9_-]{1,80}$/.test(q.args[0])&&/^[A-Za-z0-9_-]{1,80}$/.test(q.args[1])&&['home','recents','probe_home','probe_recents'].includes(q.args[2]);
  return q.args.every(x=>typeof x==='string'&&x.length>0&&x.length<=256) &&
    (!['access','oauthUsed','apiKey','deviceToken','mumuNavigate'].includes(q.op)||/^[a-f0-9]{64}$/.test(q.args[0])) &&
    (q.op!=='mumuNavigate'||(/^[A-Za-z0-9_-]{1,80}$/.test(q.args[1])&&['home','recents','probe_home','probe_recents'].includes(q.args[2])));
}
// A private Unix socket, not a public HTTP route. No arbitrary SQL accepted.
export function serveArcAuth(path:string,query:(q:ArcAuthQuery)=>unknown):Server {
  const server=createServer({maxHeaderSize:2048},async(req,res)=>{
    const reply=(status:number,value:unknown)=>{if(!res.destroyed){res.writeHead(status,{'Content-Type':'application/json','Connection':'close','Cache-Control':'no-store'});res.end(JSON.stringify(value));}};
    if(req.method!=='POST'||req.url!=='/query')return reply(404,{});
    let bytes=0;const chunks:Buffer[]=[];
    try{
      for await(const chunk of req){const b=Buffer.from(chunk);bytes+=b.length;if(bytes>4096){req.destroy();return;}chunks.push(b);}
      const q:unknown=JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if(!validArcAuthQuery(q))return reply(400,{});
      if(q.op==='mumuNavigate'||q.op==='boundNavigate')req.socket.setTimeout(25000);
      const value=JSON.stringify((await query(q))??null);
      if(Buffer.byteLength(value)>1024*1024)return reply(503,{});
      return reply(200,{value:JSON.parse(value)});
    }catch{return reply(503,{});}
  });
  server.maxConnections=32;server.headersTimeout=3000;server.requestTimeout=3000;
  server.on('connection',s=>s.setTimeout(3000,()=>s.destroy()));
  const listen=()=>server.listen(path,()=>{try{chmodSync(path,0o600);}catch(e){server.close();server.emit('error',e);}});
  // A crashed listener can leave a socket file. Only remove the same inode after
  // confirming that no server accepts connections on it.
  try{
    const before=lstatSync(path);
    if(!before.isSocket())throw Error('ARC authorization path is not a socket');
    const probe=createConnection(path);
    probe.setTimeout(1500,()=>probe.destroy(Error('authorization socket probe timeout')));
    probe.once('connect',()=>{probe.destroy();server.emit('error',Error('ARC authorization socket already active'));});
    probe.once('error',e=>{
      try{
        if((e as NodeJS.ErrnoException).code!=='ECONNREFUSED')throw e;
        const after=lstatSync(path);
        if(after.dev!==before.dev||after.ino!==before.ino||!after.isSocket())throw Error('ARC authorization path changed');
        unlinkSync(path);listen();
      }catch(err){server.emit('error',err);}
    });
  }catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')listen();else throw e;}
  return server;
}
export function arcAuthClient(path:string) {
  return (op:ArcAuthOperation,...args:string[]):Promise<any>=>new Promise((resolve,reject)=>{
    const q={op,args};if(!validArcAuthQuery(q)){reject(Error('invalid ARC auth query'));return;}
    const body=JSON.stringify(q);const fail=()=>reject(Error('authorization_unavailable'));
    const req=request({socketPath:path,path:'/query',method:'POST',headers:{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body),'Connection':'close'}},res=>{
      let size=0;const chunks:Buffer[]=[];
      res.on('data',c=>{size+=c.length;if(size>1024*1024){res.destroy();fail();}else chunks.push(c);});
      res.on('error',fail);res.on('aborted',fail);
      res.on('end',()=>{try{if(res.statusCode!==200)return fail();const r=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(!Object.hasOwn(r,'value'))return fail();resolve(r.value);}catch{fail();}});
    });
    const timer=setTimeout(()=>req.destroy(Error('authorization_unavailable')),(op==='mumuNavigate'||op==='boundNavigate')?25000:3000);timer.unref();
    req.on('close',()=>clearTimeout(timer));req.on('error',fail);req.end(body);
  });
}
