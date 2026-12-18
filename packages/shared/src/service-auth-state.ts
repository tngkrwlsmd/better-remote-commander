import type { DatabaseSync } from 'node:sqlite';
import { parseClientAccess, type ClientAccess } from './client-access.js';

export type AccountState='active'|'disabled'|'removing';
const has=(db:DatabaseSync,t:string)=>!!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(t);
export function accountState(db:DatabaseSync,id:string):AccountState{
 return (has(db,'account_restrictions')?db.prepare('SELECT state FROM account_restrictions WHERE user_id=?').get(id)?.state:undefined) as AccountState|undefined??'active';
}

export type ClientService='brc'|'arc';
export function clientServiceAccess(db:DatabaseSync,clientId:string,service:ClientService):ClientAccess{
  // Unmodified clients inherit the existing policy, including empty allowlists.
  const row=(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='security_service_access'").get()
    ? db.prepare('SELECT mode,device_ids FROM security_service_access WHERE client_id=? AND service=?').get(clientId,service):undefined)
    ??db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(clientId);
  const policy=parseClientAccess(row as {mode:unknown;device_ids:unknown}|undefined);
  return {...policy,deviceIds:policy.deviceIds===null?null:policy.deviceIds.filter(id=>id.startsWith('arc:')===(service==='arc'))};
}
