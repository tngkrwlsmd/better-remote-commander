import type { DatabaseSync } from 'node:sqlite';
import type { ClientAccess } from 'brc-shared/client-access';
import type { ClientService } from 'brc-shared/service-auth-state';
export { clientServiceAccess, type ClientService } from 'brc-shared/service-auth-state';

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
