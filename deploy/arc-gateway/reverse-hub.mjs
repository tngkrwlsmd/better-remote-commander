import { createHash,randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const MAX_REPLY=16*1024*1024;
const sha=s=>createHash('sha256').update(s).digest('hex');
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const idOk=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,80}$/.test(s);
const tokenOk=/^Bearer (arc_dev_[A-Za-z0-9_-]{43})$/;
const reverseExists=db=>!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get();

export function createReverseHub({dbPath,WebSocketServer,publicBase,maxConnections=64,perUser=8,callTimeoutMs=120000,heartbeatMs=20000,authCheckMs=5000}){
  const base=new URL(publicBase).origin;
  const wss=new WebSocketServer({noServer:true,maxPayload:MAX_REPLY,perMessageDeflate:false});
  const sessions=new Map();
  const lastSeen=new Map();
  const remember=s=>lastSeen.set(s.deviceId,s.lastSeen);
  let draining=false,closed=false;
  const dbRead=fn=>{
    const db=new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
    try{return reverseExists(db)?fn(db):null;}finally{db.close();}
  };
  const byToken=hash=>dbRead(db=>db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.token_hash=? AND d.enabled=1').get(hash));
  const byId=(owner,id)=>dbRead(db=>db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.user_id=? AND d.device_id=? AND d.enabled=1').get(owner,id));
  const status=row=>{
    const s=sessions.get(row.device_id);
    const online=!!(row.enabled&&s&&s.userId===row.user_id&&s.tokenHash===row.token_hash&&s.ws.readyState===1);
    return {device_id:row.device_id,name:row.name,enabled:!!row.enabled,online,lastSeen:lastSeen.get(row.device_id)??null};
  };
  const list=owner=>(dbRead(db=>db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices WHERE user_id=? ORDER BY name,device_id').all(owner))??[]).map(status);
  const statusSnapshot=()=>{
    const rows=dbRead(db=>db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices').all())??[];
    const ids=new Set(rows.map(d=>d.device_id));
    for(const id of lastSeen.keys())if(!ids.has(id))lastSeen.delete(id);
    return rows.map(row=>{const d=status(row);return {deviceId:d.device_id,online:d.online,lastSeen:d.lastSeen};});
  };
  const restoreLastSeen=devices=>{
    if(!Array.isArray(devices)||devices.length>2000)return;
    for(const d of devices)if(idOk(d?.deviceId)&&Number.isSafeInteger(d.lastSeen)&&d.lastSeen>=0&&d.lastSeen<=Date.now()&&!lastSeen.has(d.deviceId))lastSeen.set(d.deviceId,d.lastSeen);
  };
  const resolve=(owner,id)=>{
    if(!idOk(id))return null;
    const row=byId(owner,id);
    return row?{deviceId:row.device_id,userId:row.user_id,reverse:true}:null;
  };
  const failPending=(s,reason)=>{
    if(!s.pending)return;
    const p=s.pending;s.pending=null;clearTimeout(p.timer);p.reject(Error(reason));
  };
  const retire=(s,reason)=>{
    if(sessions.get(s.deviceId)===s)sessions.delete(s.deviceId);
    failPending(s,reason);
    s.ws.terminate();
  };
  const authorized=s=>{
    const row=byId(s.userId,s.deviceId);
    return !!row&&row.token_hash===s.tokenHash;
  };
  // Fixed global bound. Authentication is a single indexed lookup.
  let minute=0,attempts=0;
  const allowUpgrade=()=>{const n=Math.floor(Date.now()/60000);if(n!==minute){minute=n;attempts=0;}return ++attempts<=180;};
  const reject=(socket,status,reason)=>socket.end('HTTP/1.1 '+status+' '+reason+'\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  const onUpgrade=(req,socket,head)=>{
    socket.on('error',()=>{});
    if(draining)return reject(socket,503,'Service Unavailable');
    if(req.url!=='/arc/connect')return reject(socket,404,'Not Found');
    if(req.headers.origin&&req.headers.origin!==base)return reject(socket,403,'Forbidden');
    if(!allowUpgrade())return reject(socket,429,'Too Many Requests');
    const match=typeof req.headers.authorization==='string'&&tokenOk.exec(req.headers.authorization);
    if(!match)return reject(socket,401,'Unauthorized');
    let row;
    try{row=byToken(sha(match[1]));}catch{return reject(socket,503,'Service Unavailable');}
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
        s.pending=null;clearTimeout(p.timer);s.lastSeen=Date.now();remember(s);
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
  const check=setInterval(()=>{
    for(const s of sessions.values()){
      try{if(!authorized(s))retire(s,'device_revoked');}catch{retire(s,'authorization_unavailable');}
    }
  },authCheckMs);
  heartbeat.unref();check.unref();
  async function invoke(backend,name,args){
    if(draining)throw Error('relay_draining_not_dispatched');
    const s=sessions.get(backend.deviceId);
    if(!s||s.userId!==backend.userId||s.ws.readyState!==1)throw Error('device_offline');
    if(!authorized(s)){retire(s,'device_revoked');throw Error('device_revoked');}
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
    pendingCount(){return [...sessions.values()].filter(s=>s.pending).length;},
    offlineCount(){return (dbRead(db=>db.prepare("SELECT device_id FROM arc_reverse_devices WHERE enabled=1").all())??[]).filter(d=>!sessions.has(d.device_id)).length;},
    close(){if(closed)return;closed=true;draining=true;clearInterval(heartbeat);clearInterval(check);for(const s of sessions.values())retire(s,'gateway_closed_execution_unknown');for(const ws of wss.clients)ws.terminate();wss.close();}

  };
}
