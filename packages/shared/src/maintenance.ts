import {createServer,type Socket} from 'node:net';
import {lstatSync,chmodSync} from 'node:fs';
import type {DeploymentCheck} from './lifecycle.js';

const LEASE_MS=120_000;
export function installMaintenanceControl(
  target:{prepareDeploy():Promise<DeploymentCheck>;resume():void},
  log:(level:string,msg:string)=>void,
  socketPath='/tmp/relay-maintenance.sock'
):()=>void{
  const connections=new Set<Socket>();
  let lease:NodeJS.Timeout|undefined;
  let preparing=false,stopping=false;
  const resume=()=>{if(lease)clearTimeout(lease);lease=undefined;target.resume();};
  // A container gets a private tmpfs. Never remove another instance's socket.
  try {lstatSync(socketPath);throw Error('maintenance path already exists');}
  catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT')throw e;}
  const server=createServer(socket=>{
    if(connections.size>=8){socket.destroy();return;}
    connections.add(socket);
    socket.once('close',()=>connections.delete(socket));
    socket.on('error',()=>socket.destroy());
    socket.setTimeout(8000,()=>socket.destroy());
    let input='',handled=false;
    const respond=(body:object)=>{if(!socket.destroyed)socket.end(JSON.stringify(body)+'\n');};
    socket.on('data',chunk=>{
      if(handled)return;
      input+=chunk.toString('utf8');
      if(input.length>64){socket.destroy();return;}
      if(!input.includes('\n'))return;
      handled=true;
      const command=input.trim();
      if(stopping||preparing){respond({ready:false,error:'maintenance_busy'});return;}
      if(command==='status'){respond({ready:!!lease,prepared:!!lease});return;}
      if(command==='resume'){resume();respond({ready:true});return;}
      if(command!=='prepare'){respond({ready:false,error:'invalid_command'});return;}
      if(lease){respond({ready:false,error:'already_prepared'});return;}
      preparing=true;
      void (async()=>{
        try{
          const result=await target.prepareDeploy();
          if(result.ready&&!stopping){
            lease=setTimeout(resume,LEASE_MS);lease.unref();
          }else if(!stopping)resume();
          respond(stopping?{ready:false,error:'shutdown'}:result);
        }catch{if(!stopping)resume();respond({ready:false,error:'preflight_failed'});}
        finally{preparing=false;}
      })();
    });
  });
  server.on('error',()=>log('error','maintenance control unavailable'));
  server.listen(socketPath,()=>{try{chmodSync(socketPath,0o600);}catch{server.close();log('error','maintenance socket permissions failed');}});
  return ()=>{if(stopping)return;stopping=true;if(lease)clearTimeout(lease);server.close();for(const s of connections)s.destroy();};
}
