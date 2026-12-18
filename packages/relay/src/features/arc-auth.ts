import type { DatabaseSync } from 'node:sqlite';
import { serveArcAuth } from 'brc-shared/arc-auth-rpc';
import { createArcAuthority } from 'brc-shared/arc-authority';
import type { ArcUserSyncOutbox } from './arc-user-sync.js';

// Legacy bridge: the same authorization logic can be hosted by a separate ARC
// database owner without copying policy or account-state checks.
export function startArcAuth(db:DatabaseSync,path:string,audience:string,navigate?:(hash:string,device:string,action:string)=>Promise<unknown>,onUnregisterComplete?:()=>void) {
  return serveArcAuth(path,createArcAuthority(db,audience,navigate,onUnregisterComplete));
}

/** Independent ARC can only ask BRC to perform a configured host navigation. */
export function startArcNavigationBridge(path:string,navigate:(owner:string,device:string,action:string)=>Promise<unknown>,userSync?:ArcUserSyncOutbox){
 return serveArcAuth(path,q=>{
  if(q.op==='ping')return true;
  if(q.op==='arcUsersPending')return userSync?userSync.pending():[];
  if(q.op==='arcUserAck'){if(!userSync||!userSync.ack(q.args[0],q.args[1]))throw Error('user sync ack failed');return true;}
  if(q.op!=='boundNavigate')throw Error('unsupported bridge query');
  return navigate(q.args[0],q.args[1],q.args[2]);
 });
}
