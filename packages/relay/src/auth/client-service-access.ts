import type { DatabaseSync } from 'node:sqlite';
import { parseClientAccess, type ClientAccess } from 'brc-shared/client-access';

export type ClientService='brc'|'arc';
export function createClientServiceAccessSchema(db:DatabaseSync):void{
  db.exec("CREATE TABLE IF NOT EXISTS security_service_access(client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE, service TEXT NOT NULL CHECK(service IN ('brc','arc')), mode TEXT NOT NULL CHECK(mode IN ('read','full')), device_ids TEXT, PRIMARY KEY(client_id,service))");
}
export function clientServices(db:DatabaseSync,clientId:string,origin:string):ClientService[]{
  const resources=new Set(db.prepare('SELECT resource FROM oauth_grants WHERE client_id=? UNION SELECT resource FROM tokens WHERE client_id=? AND resource IS NOT NULL').all(clientId,clientId).map(r=>r.resource));
  return (['brc','arc'] as const).filter(service=>resources.has(new URL(service==='arc'?'/arc/mcp':'/mcp',origin).toString()));
}
export function clientServiceAccess(db:DatabaseSync,clientId:string,service:ClientService):ClientAccess{
  // Unmodified clients inherit the existing policy, including empty allowlists.
  const row=(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_service_access'").get()
    ? db.prepare('SELECT mode,device_ids FROM security_service_access WHERE client_id=? AND service=?').get(clientId,service):undefined)
    ??db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(clientId);
  const policy=parseClientAccess(row as {mode:unknown;device_ids:unknown}|undefined);
  return {...policy,deviceIds:policy.deviceIds===null?null:policy.deviceIds.filter(id=>id.startsWith('arc:')===(service==='arc'))};
}
export function setClientServiceAccess(db:DatabaseSync,clientId:string,service:ClientService,mode:ClientAccess['mode'],ids:string[]|null):void{
  if(!['brc','arc'].includes(service)||!['read','full'].includes(mode)||(ids!==null&&(!Array.isArray(ids)||ids.length>100||ids.some(id=>typeof id!=='string'||!id||id.startsWith('arc:')!==(service==='arc')))))throw Error('Invalid service access policy');
  db.prepare('INSERT INTO security_service_access(client_id,service,mode,device_ids) VALUES(?,?,?,?) ON CONFLICT(client_id,service) DO UPDATE SET mode=excluded.mode,device_ids=excluded.device_ids').run(clientId,service,mode,ids===null?null:JSON.stringify([...new Set(ids)]));
}
