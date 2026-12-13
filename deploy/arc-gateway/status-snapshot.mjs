import { DatabaseSync } from 'node:sqlite';
import { readFileSync,writeFileSync,renameSync,statSync } from 'node:fs';
export function publishArcStatus(dbPath,hub,path='/run/arc-status/status.json',interval=5000){
 let last=new Map(),warned=false;
 try{
  if(statSync(path).size<262144){
   const old=JSON.parse(readFileSync(path,'utf8'));
   for(const d of old.devices??[])if(typeof d.deviceId==='string'&&Number.isSafeInteger(d.lastSeen)&&d.lastSeen<=Date.now())last.set(d.deviceId,d.lastSeen);
  }
 }catch{}
 const publish=()=>{
  try{
   const db=new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
   let rows;
   try{rows=db.prepare('SELECT device_id,enabled FROM arc_reverse_devices').all();}finally{db.close();}
   const online=new Map(hub.connectionStatus().map(d=>[d.deviceId,d.lastSeen]));
   const next=new Map(),devices=rows.map(d=>{
    const seen=online.get(d.device_id)??last.get(d.device_id)??null;
    if(seen!==null)next.set(d.device_id,seen);
    return {deviceId:d.device_id,online:!!d.enabled&&online.has(d.device_id),lastSeen:seen};
   });
   const data=JSON.stringify({generatedAt:Date.now(),devices});
   if(Buffer.byteLength(data)>262144)throw Error('status_snapshot_too_large');
   writeFileSync(path+'.tmp',data,{mode:0o600});
   renameSync(path+'.tmp',path);
   last=next;warned=false;
  }catch{if(!warned){console.warn('ARC status snapshot unavailable');warned=true;}}
 };
 publish();
 const timer=setInterval(publish,interval);timer.unref();
 return ()=>clearInterval(timer);
}
