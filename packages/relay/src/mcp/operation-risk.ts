/** Historical request-classification records only. No new classifier or inserts. */
import type { DatabaseSync } from 'node:sqlite';
export const POLICY_VERSION = 2;
export const MAX_EVENTS = 10000;
const DAY = 86400000;
export class OperationObserver {
  errors=0; initialized=false;
  constructor(private db:DatabaseSync){
    try{
      db.exec(`CREATE TABLE IF NOT EXISTS operation_risk(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        tool TEXT NOT NULL, level INTEGER NOT NULL CHECK(level BETWEEN 0 AND 5), reasons TEXT NOT NULL,
        policy INTEGER NOT NULL, outcome INTEGER NOT NULL DEFAULT -1 CHECK(outcome BETWEEN -1 AND 1));
        CREATE INDEX IF NOT EXISTS operation_risk_ts ON operation_risk(ts);`);
      this.initialized=true;this.prune();
    }catch{this.errors++;}
  }
  prune(now=Date.now()):void{
    try{
      this.db.prepare('DELETE FROM operation_risk WHERE ts < ?').run(now-7*DAY);
      this.db.prepare('DELETE FROM operation_risk WHERE id <= (SELECT id FROM operation_risk ORDER BY id DESC LIMIT 1 OFFSET ?)').run(MAX_EVENTS);
    }catch{this.errors++;}
  }
  recent(){return this.db.prepare('SELECT r.id,r.ts,r.tool,r.level,r.reasons,r.policy,r.outcome,d.name AS device FROM operation_risk r JOIN devices d ON d.device_id=r.device_id WHERE r.ts >= ? ORDER BY r.id DESC LIMIT 100').all(Date.now()-7*DAY);}
  counts(){return this.db.prepare('SELECT level,count(*) AS n FROM operation_risk WHERE ts >= ? GROUP BY level ORDER BY level').all(Date.now()-7*DAY);}
}
