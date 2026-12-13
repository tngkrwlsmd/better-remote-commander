import { readFileSync,writeFileSync,renameSync,statSync } from 'node:fs';
export function publishArcStatus(_dbPath,hub,path='/run/arc-status/status.json',interval=5000){
 let warned=false;
 try{
  if(statSync(path).size<262144){
   const old=JSON.parse(readFileSync(path,'utf8'));
   hub.restoreLastSeen(old.devices);
  }
 }catch{}
 let busy=false,stopped=false;
 const publish=async()=>{
  if(busy||stopped)return;busy=true;
  try{
   const value=hub.statusSnapshot();
   const devices=value&&typeof value.then==="function"?await value:value;
   if(stopped)return;
   const data=JSON.stringify({generatedAt:Date.now(),devices});
   if(Buffer.byteLength(data)>262144)throw Error('status_snapshot_too_large');
   writeFileSync(path+'.tmp',data,{mode:0o600});
   renameSync(path+'.tmp',path);
   warned=false;
  }catch{if(!warned){console.warn('ARC status snapshot unavailable');warned=true;}}finally{busy=false;}
 };
 publish();
 const timer=setInterval(publish,interval);timer.unref();
 return ()=>{stopped=true;clearInterval(timer);};
}
