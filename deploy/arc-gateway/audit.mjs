import { DatabaseSync } from 'node:sqlite';
import { chmodSync } from 'node:fs';
const DAY=86400000;
// Only metadata, never credentials, arguments or returned content. The main BRC DB remains read-only.
export function createArcAudit(path,clock=Date.now) {
 const db=new DatabaseSync(path,{timeout:200});
 chmodSync(path,0o600);
 db.exec('PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,user_id TEXT NOT NULL,device_id TEXT NOT NULL,client TEXT NOT NULL,tool TEXT NOT NULL,ok INTEGER NOT NULL,ms INTEGER,error TEXT); CREATE INDEX IF NOT EXISTS audit_owner_ts ON audit(user_id,ts);');
 const insert=db.prepare("INSERT INTO audit(ts,user_id,device_id,client,tool,ok,ms,error) VALUES(?,?,?,?,?,0,NULL,'execution_pending_or_unknown')");
 const finish=db.prepare('UPDATE audit SET ok=?,ms=?,error=? WHERE id=?');
 let nextPrune=0;
 return {
  begin(auth,deviceId,tool) {
   const now=clock();
   if(now>=nextPrune){
    db.prepare('DELETE FROM audit WHERE ts<?').run(now-7*DAY);
    nextPrune=now+60000;
   }
   const count=db.prepare('SELECT COUNT(*) AS n FROM audit').get().n;
   if(count>=10000)db.exec('DELETE FROM audit WHERE id IN (SELECT id FROM audit ORDER BY id LIMIT 100)');
   const id=insert.run(now,auth.userId,'arc:'+deviceId,auth.clientId,tool).lastInsertRowid;
   return (ok,error=null)=>finish.run(ok?1:0,Math.max(0,clock()-now),error,id);
  },
  close(){db.close();}
 };
}
