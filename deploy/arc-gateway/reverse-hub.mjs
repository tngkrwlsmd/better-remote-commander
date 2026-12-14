import {mcpOriginAllowed,releasePending} from 'brc-shared/relay-transport';
import { createHash,randomUUID } from 'node:crypto';
import {openArcAccess} from './access-db.mjs';

const MAX_REPLY=16*1024*1024;
const sha=s=>createHash('sha256').update(s).digest('hex');
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const idOk=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,80}$/.test(s);
const tokenOk=/^Bearer (arc_dev_[A-Za-z0-9_-]{43})$/;
const reverseExists=db=>!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get();

export function createReverseHub({dbPath,WebSocketServer,publicBase,maxConnections=64,perUser=8,callTimeoutMs=120000,heartbeatMs=20000,authCheckMs=5000,query,hostNavigate}){
  const base=new URL(publicBase).origin;
  const wss=new WebSocketServer({noServer:true,maxPayload:MAX_REPLY,perMessageDeflate:false});
  const sessions=new Map();
  const hostActive=new Set();
  const lastSeen=new Map();
  const remember=s=>lastSeen.set(s.deviceId,s.lastSeen);
  let draining=false,closed=false;
  const dbRead=fn=>{
    const db=openArcAccess(dbPath);
    try{return reverseExists(db)?fn(db):null;}finally{db.close();}
  };
  const byToken=hash=>query?query('deviceToken',hash):dbRead(db=>db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.token_hash=? AND d.enabled=1').get(hash));
  const byId=(owner,id)=>query?query('device',owner,id):dbRead(db=>db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.user_id=? AND d.device_id=? AND d.enabled=1').get(owner,id));
  const status=row=>{
    const s=sessions.get(row.device_id);
    const online=!!(row.enabled&&s&&s.userId===row.user_id&&s.tokenHash===row.token_hash&&s.ws.readyState===1);
    return {device_id:row.device_id,name:row.name,enabled:!!row.enabled,online,lastSeen:lastSeen.get(row.device_id)??null};
  };
  const rows=owner=>query?query(owner===undefined?'allDevices':'devices',...(owner===undefined?[]:[owner])):dbRead(db=>owner===undefined?db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices').all():db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices WHERE user_id=? ORDER BY name,device_id').all(owner));
  const mapRows=(value,fn)=>value&&typeof value.then==='function'?value.then(fn):fn(value);
  const list=owner=>mapRows(rows(owner),r=>(r??[]).map(status));
  const statusSnapshot=()=>mapRows(rows(),r=>{
    if(!Array.isArray(r)||r.length>2000)throw Error('status unavailable');
    const ids=new Set(r.map(d=>d.device_id));
    for(const id of lastSeen.keys())if(!ids.has(id))lastSeen.delete(id);
    return r.map(row=>{const d=status(row);return {deviceId:d.device_id,online:d.online,lastSeen:d.lastSeen};});
  });
  const restoreLastSeen=devices=>{
    if(!Array.isArray(devices)||devices.length>2000)return;
    for(const d of devices)if(idOk(d?.deviceId)&&Number.isSafeInteger(d.lastSeen)&&d.lastSeen>=0&&d.lastSeen<=Date.now()&&!lastSeen.has(d.deviceId))lastSeen.set(d.deviceId,d.lastSeen);
  };
  const resolve=(owner,id)=>{
    if(!idOk(id))return null;
    return mapRows(byId(owner,id),row=>row?{deviceId:row.device_id,userId:row.user_id,reverse:true}:null);
  };
  const failPending=(s,reason)=>{
    if(!s.pending)return;
    const p=s.pending;s.pending=null;releasePending(p);p.reject(Error(reason));
  };
  const retire=(s,reason)=>{
    if(sessions.get(s.deviceId)===s)sessions.delete(s.deviceId);
    failPending(s,reason==='device_revoked'?'connection_lost':reason);
    s.ws.terminate();
  };
  const authorized=s=>mapRows(byId(s.userId,s.deviceId),row=>!!row&&row.token_hash===s.tokenHash);
  // Fixed global bound. Authentication is a single indexed lookup.
  let minute=0,attempts=0;
  const allowUpgrade=()=>{const n=Math.floor(Date.now()/60000);if(n!==minute){minute=n;attempts=0;}return ++attempts<=180;};
  const reject=(socket,status,reason)=>socket.end('HTTP/1.1 '+status+' '+reason+'\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  const onUpgrade=async(req,socket,head)=>{
    socket.on('error',()=>{});
    if(draining)return reject(socket,503,'Service Unavailable');
    if(req.url!=='/arc/connect')return reject(socket,404,'Not Found');
    if(!mcpOriginAllowed(req.headers.origin,base))return reject(socket,403,'Forbidden');
    if(!allowUpgrade())return reject(socket,429,'Too Many Requests');
    const match=typeof req.headers.authorization==='string'&&tokenOk.exec(req.headers.authorization);
    if(!match)return reject(socket,401,'Unauthorized');
    let row;
    try{row=await byToken(sha(match[1]));}catch{return reject(socket,503,'Service Unavailable');}
    if(draining||closed||socket.destroyed)return reject(socket,503,'Service Unavailable');
    if(!row)return reject(socket,401,'Unauthorized');
    // Never allow duplicate live credentials (including cloned emulators) to
    // displace a healthy session. Reconnection is allowed after its loss.
    if(sessions.has(row.device_id))return reject(socket,409,'Conflict');
    if(sessions.size>=maxConnections||[...sessions.values()].filter(s=>s.userId===row.user_id).length>=perUser)return reject(socket,503,'Service Unavailable');
    wss.handleUpgrade(req,socket,head,ws=>{
      const s={ws,deviceId:row.device_id,userId:row.user_id,tokenHash:row.token_hash,pending:null,alive:true,lastSeen:Date.now()};
      sessions.set(s.deviceId,s);remember(s);
      ws.on('pong',()=>{s.alive=true;s.lastSeen=Date.now();remember(s);});
      ws.on('error',()=>retire(s,'connection_lost'));
      ws.on('close',()=>{if(sessions.get(s.deviceId)===s)sessions.delete(s.deviceId);failPending(s,'connection_lost');});
      ws.on('message',(raw,isBinary)=>{
        if(isBinary)return retire(s,'invalid_response');
        let msg;try{msg=JSON.parse(raw.toString('utf8'));}catch{return retire(s,'invalid_response');}
        const p=s.pending;
        if(!p||!object(msg)||msg.id!==p.id||!['result','error'].includes(msg.type))return retire(s,'invalid_response');
        if(msg.type==='result'&&(!object(msg.result)||(!Array.isArray(msg.result.content)&&!object(msg.result.structuredContent))))return retire(s,'invalid_response');
        s.pending=null;releasePending(p);s.lastSeen=Date.now();remember(s);
        if(msg.type==='error')p.reject(Error('device_request_failed'));else p.resolve(msg.result);
      });
    });
  };
  const heartbeat=setInterval(()=>{
    for(const s of sessions.values()){
      if(!s.alive){retire(s,'heartbeat_timeout');continue;}
      s.alive=false;try{s.ws.ping();}catch{retire(s,'connection_lost');}
    }
  },heartbeatMs);
  let checking=false;
  const check=setInterval(async()=>{
    if(checking||closed)return;checking=true;
    try{for(const s of [...sessions.values()]){
      try{if(!await authorized(s))retire(s,'device_revoked');}
      catch{/* Keep existing transport during an auth outage; new calls still fail closed. */}
    }}finally{checking=false;}
  },authCheckMs);
  heartbeat.unref();check.unref();
  async function invoke(backend,name,args,authorization){
    if(draining)throw Error('relay_draining_not_dispatched');
    const s=sessions.get(backend.deviceId);
    if(!s||s.userId!==backend.userId||s.ws.readyState!==1)throw Error('device_offline');
    if(!await authorized(s)){retire(s,'device_revoked');throw Error('device_revoked');}
    if(draining||closed)throw Error('relay_draining_not_dispatched');
    if(sessions.get(s.deviceId)!==s||s.ws.readyState!==1)throw Error('device_offline');
    if(s.pending||hostActive.has(s.deviceId))throw Error('device_busy');
    if(hostNavigate&&['android_press_home','android_press_recents'].includes(name)){
      hostActive.add(s.deviceId);
      try{
        let result;
        try{result=await hostNavigate(backend,name,args,authorization,async(n,a)=>{
          if(draining||closed)throw Error('relay_draining_not_dispatched');
          if(sessions.get(s.deviceId)!==s||s.ws.readyState!==1)throw Error('connection_lost');
          if(!await authorized(s)){retire(s,'device_revoked');throw Error('device_revoked');}
          return sendNative(s,n,a);
        });}
        catch{throw Error('request_timeout_execution_unknown');}
        if(sessions.get(s.deviceId)!==s||s.ws.readyState!==1)throw Error('connection_lost');
        if(!await authorized(s)){retire(s,'device_revoked');throw Error('device_revoked');}
        if(result!==null&&result!==undefined)return result;
        if(draining||closed)throw Error('relay_draining_not_dispatched');
      }finally{hostActive.delete(s.deviceId);}
    }
    return sendNative(s,name,args);
  }
  function sendNative(s,name,args){
    if(s.pending)throw Error('device_busy');
    const id=randomUUID();
    const payload=JSON.stringify({type:'call',id,name,arguments:args});
    if(Buffer.byteLength(payload)>4*1024*1024)throw Error('request_too_large');
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>retire(s,'request_timeout_execution_unknown'),callTimeoutMs);
      timer.unref();
      s.pending={id,resolve,reject,timer};
      try{s.ws.send(payload,err=>{if(err)retire(s,'connection_lost');});}
      catch{retire(s,'connection_lost');}
    });
  }
  return {
    list,resolve,invoke,statusSnapshot,restoreLastSeen,connectionStatus:()=>[...sessions.values()].filter(s=>s.ws.readyState===1).map(s=>({deviceId:s.deviceId,lastSeen:s.lastSeen})),online:(owner,id)=>sessions.get(id)?.userId===owner,
    attach(server){server.on('upgrade',onUpgrade);server.once('close',()=>this.close());},
    beginDrain(){draining=true;},
    resume(){if(!closed)draining=false;},
    pendingCount(){return hostActive.size+[...sessions.values()].filter(s=>s.pending).length;},
    offlineCount(){return mapRows(rows(),r=>{if(!Array.isArray(r)||r.length>2000)throw Error("status unavailable");return r.filter(d=>d.enabled&&!sessions.has(d.device_id)).length;});},
    close(){if(closed)return;closed=true;draining=true;clearInterval(heartbeat);clearInterval(check);for(const s of sessions.values())retire(s,'gateway_closed_execution_unknown');for(const ws of wss.clients)ws.terminate();wss.close();}

  };
}
