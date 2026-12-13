import type { Server } from 'node:http';
import type { Socket } from 'node:net';

export interface DeploymentCheck {ready:boolean;pending:number;activeJobs:number;unknownDevices:number;offlineDevices?:number}

export function trackServerSockets(server:Server):Set<Socket>{
  const sockets=new Set<Socket>();
  server.on('connection',socket=>{sockets.add(socket);socket.once('close',()=>sockets.delete(socket));});
  return sockets;
}
export async function waitForIdle(count:()=>number,ms:number):Promise<void>{
  const until=Date.now()+ms;
  while(count()>0&&Date.now()<until) await new Promise<void>(r=>setTimeout(r,25));
}
export function closeTrackedServer(server:Server,sockets:Set<Socket>,ms=4500):Promise<void>{
  return new Promise(resolve=>{
    const finish=()=>{clearTimeout(timer);resolve();};
    // Node's closeAllConnections excludes upgraded sockets; track both kinds.
    const timer=setTimeout(()=>{for(const socket of sockets)socket.destroy();finish();},ms);
    server.close(()=>finish());
    server.closeIdleConnections();
  });
}
