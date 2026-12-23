import type { DatabaseSync } from 'node:sqlite';
import type { ClientAccess } from 'brc-shared/client-access';
import type { ClientService } from 'brc-shared/service-auth-state';
export { clientServiceAccess, type ClientService } from 'brc-shared/service-auth-state';

export type ConnectionAccessDevice = { id: string; name: string };

export function createClientServiceAccessSchema(db:DatabaseSync):void{
  db.exec("CREATE TABLE IF NOT EXISTS security_service_access(client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE, service TEXT NOT NULL CHECK(service IN ('brc','arc')), mode TEXT NOT NULL CHECK(mode IN ('read','full')), device_ids TEXT, PRIMARY KEY(client_id,service))");
}
export function clientServices(db:DatabaseSync,clientId:string,origin:string):ClientService[]{
  const resources=new Set(db.prepare('SELECT resource FROM oauth_grants WHERE client_id=? UNION SELECT resource FROM tokens WHERE client_id=? AND resource IS NOT NULL').all(clientId,clientId).map(r=>r.resource));
  return (['brc','arc'] as const).filter(service=>resources.has(new URL(service==='arc'?'/arc/mcp':'/mcp',origin).toString()));
}
export function setClientServiceAccess(db:DatabaseSync,clientId:string,service:ClientService,mode:ClientAccess['mode'],ids:string[]|null):void{
  if(!['brc','arc'].includes(service)||!['read','full'].includes(mode)||(ids!==null&&(!Array.isArray(ids)||ids.length>100||ids.some(id=>typeof id!=='string'||!id||id.startsWith('arc:')!==(service==='arc')))))throw Error('Invalid service access policy');
  db.prepare('INSERT INTO security_service_access(client_id,service,mode,device_ids) VALUES(?,?,?,?) ON CONFLICT(client_id,service) DO UPDATE SET mode=excluded.mode,device_ids=excluded.device_ids').run(clientId,service,mode,ids===null?null:JSON.stringify([...new Set(ids)]));
}

/** Devices the given user may grant a client access to for this service (ARC ids carry the arc: prefix). */
export function clientAccessDevices(db:DatabaseSync,userId:string,service:ClientService):ConnectionAccessDevice[]{
  if(service==='brc')return (db.prepare('SELECT device_id,name FROM devices WHERE user_id=? ORDER BY created_at').all(userId) as unknown as {device_id:string;name:string}[]).map(d=>({id:d.device_id,name:d.name}));
  if(!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get())return [];
  return (db.prepare('SELECT device_id,name FROM arc_reverse_devices WHERE user_id=? ORDER BY name,device_id').all(userId) as unknown as {device_id:string;name:string}[]).map(d=>({id:'arc:'+d.device_id,name:d.name}));
}

/** A user may edit a client's policy only when no other user has a grant or token for it. */
export function clientIsSolelyOwned(db:DatabaseSync,clientId:string,userId:string):boolean{
  if(db.prepare('SELECT 1 FROM oauth_grants WHERE client_id=? AND user_id<>? LIMIT 1').get(clientId,userId))return false;
  return !db.prepare('SELECT 1 FROM tokens WHERE client_id=? AND user_id<>? LIMIT 1').get(clientId,userId);
}

/** True when an explicit policy row exists (service override or legacy client-wide row). */
export function hasExplicitClientAccess(db:DatabaseSync,clientId:string,service:ClientService):boolean{
  const hasServiceTable=!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_service_access'").get();
  if(hasServiceTable&&db.prepare('SELECT 1 FROM security_service_access WHERE client_id=? AND service=?').get(clientId,service))return true;
  return !!db.prepare('SELECT 1 FROM security_client_access WHERE client_id=?').get(clientId);
}
