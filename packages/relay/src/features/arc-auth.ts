import type { DatabaseSync } from 'node:sqlite';
import { serveArcAuth, type ArcAuthQuery } from 'brc-shared/arc-auth-rpc';
export function startArcAuth(db:DatabaseSync,path:string,audience:string) {
  const query=(q:ArcAuthQuery)=>{
    switch(q.op){
      case 'ping':return true;
      case 'access': {
        // Only ARC access tokens, never refresh tokens or BRC credentials.
        const row=db.prepare("SELECT t.user_id,t.client_id,t.scopes,t.resource,t.expires_at,t.revoked FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='access' AND t.resource=?").get(q.args[0],audience);
        if(!row)return null;
        return {row,policy:db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(String(row.client_id))??null};
      }
      case 'deviceToken':return db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.token_hash=? AND d.enabled=1').get(q.args[0]);
      case 'device':return db.prepare('SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.user_id=? AND d.device_id=? AND d.enabled=1').get(...q.args);
      case 'devices':return db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices WHERE user_id=? AND user_id IN (SELECT id FROM users) ORDER BY name,device_id LIMIT 2001').all(q.args[0]);
      case 'allDevices':return db.prepare('SELECT device_id,name,user_id,enabled,token_hash FROM arc_reverse_devices WHERE user_id IN (SELECT id FROM users) LIMIT 2001').all();
    }
  };
  return serveArcAuth(path,query);
}
