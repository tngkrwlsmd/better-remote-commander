import type { DatabaseSync } from 'node:sqlite';
import { serveArcAuth } from 'brc-shared/arc-auth-rpc';
import { createArcAuthority } from 'brc-shared/arc-authority';

// Legacy bridge: the same authorization logic can be hosted by a separate ARC
// database owner without copying policy or account-state checks.
export function startArcAuth(db:DatabaseSync,path:string,audience:string,navigate?:(hash:string,device:string,action:string)=>Promise<unknown>,onUnregisterComplete?:()=>void) {
  return serveArcAuth(path,createArcAuthority(db,audience,navigate,onUnregisterComplete));
}
